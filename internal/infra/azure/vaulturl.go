// Package azure adapts Azure Key Vault to the ports declared in internal/app.
package azure

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"sort"
	"strings"
)

// Cloud names the Azure environment a vault lives in.
type Cloud string

const (
	// CloudPublic is global Azure.
	CloudPublic Cloud = "AzurePublicCloud"
	// CloudUSGovernment is Azure Government.
	CloudUSGovernment Cloud = "AzureUSGovernmentCloud"
	// CloudChina is Azure operated by 21Vianet.
	CloudChina Cloud = "AzureChinaCloud"
)

var vaultSuffixes = map[Cloud]string{
	CloudPublic:       "vault.azure.net",
	CloudUSGovernment: "vault.usgovcloudapi.net",
	CloudChina:        "vault.azure.cn",
}

// ParseCloud validates a cloud name, treating empty as the public cloud.
//
// Resolving a bare vault name against the wrong cloud produces a URL that is
// syntactically fine and can never work, so the name is checked once at startup
// rather than turning into a DNS failure the sync controller classifies as
// retryable and backs off against forever.
func ParseCloud(value string) (Cloud, error) {
	if strings.TrimSpace(value) == "" {
		return CloudPublic, nil
	}
	cloud := Cloud(strings.TrimSpace(value))
	if _, ok := vaultSuffixes[cloud]; !ok {
		return "", fmt.Errorf("unknown Azure cloud %q; expected one of %s",
			value, strings.Join(KnownClouds(), ", "))
	}
	return cloud, nil
}

// KnownClouds lists the accepted cloud names, sorted so messages are stable.
func KnownClouds() []string {
	out := make([]string, 0, len(vaultSuffixes))
	for cloud := range vaultSuffixes {
		out = append(out, string(cloud))
	}
	sort.Strings(out)
	return out
}

// address is where a vault is said to be: https://<name>.<suffix>:<port>.
type address struct {
	name    string
	suffix  string // one of vaultSuffixes
	port    string // empty for 443
	hasUser bool   // the URL carries a user name
}

func (a address) String() string {
	out := "https://" + a.name + "." + a.suffix
	if a.port != "" {
		out += ":" + a.port
	}
	return out
}

// VaultURL resolves a vault name or an explicit URL into a base vault URL.
//
// Accepting a bare name keeps the common case terse while an explicit URL still
// covers sovereign clouds. The result has no path and no trailing slash, so
// callers can append paths without producing a double slash -- which matters
// because the versionless secret identifier is compared as a string by
// Application Gateway.
//
// It accepts addresses that no vault can have. --allowed-vaults is read with it,
// and an entry that matches nothing must neither stop the operator nor disappear,
// as an empty list allows every vault. ResourceVaultURL is for everything else.
func VaultURL(nameOrURL string, cloud Cloud) (string, error) {
	vault, err := parseAddress(nameOrURL, cloud)
	if err != nil {
		return "", err
	}
	return vault.String(), nil
}

// ResourceVaultURL is VaultURL for the address in a resource. It refuses what no
// vault can have, so that the resource says what is wrong instead of trying an
// address that never answers.
func ResourceVaultURL(nameOrURL string, cloud Cloud) (string, error) {
	vault, err := parseAddress(nameOrURL, cloud)
	switch {
	case err != nil:
		return "", err
	case vault.hasUser:
		// The URL is not repeated here, because it may hold a password.
		return "", errors.New("key vault URL must not contain a user name or password")
	case vault.port != "":
		return "", fmt.Errorf("key vault URL %q must not name a port other than 443", nameOrURL)
	}
	if err := validateVaultName(vault.name); err != nil {
		return "", err
	}
	return vault.String(), nil
}

func parseAddress(nameOrURL string, cloud Cloud) (address, error) {
	value := strings.TrimSpace(nameOrURL)
	if value == "" {
		return address{}, fmt.Errorf("key vault name or URL is required")
	}

	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil {
			return address{}, fmt.Errorf("parsing key vault URL %q: %w", value, err)
		}
		if parsed.Scheme != "https" || parsed.Host == "" {
			return address{}, fmt.Errorf("key vault URL %q must be an https URL with a host", value)
		}
		// The host has to actually be a Key Vault. Without this the field
		// accepts any https URL, so anyone able to write the resource could
		// aim the operator's Key Vault client at a host of their choosing.
		// Azure would still refuse to mint a token for it, but the connection
		// is made before that, and the failure then looks retryable.
		//
		// Every cloud's suffix is accepted rather than only the one named in
		// spec.cloud, because cloud describes how a bare *name* is resolved
		// and is not necessarily set alongside an explicit URL.
		name, suffix, ok := splitVaultHost(parsed.Hostname())
		if !ok {
			return address{}, fmt.Errorf(
				"key vault URL %q does not name a Key Vault host; expected one ending in %s",
				value, strings.Join(slices.Sorted(maps.Values(vaultSuffixes)), ", "))
		}
		port := parsed.Port()
		if port == "443" {
			port = ""
		}
		return address{name: name, suffix: suffix, port: port, hasUser: parsed.User != nil}, nil
	}

	if cloud == "" {
		cloud = CloudPublic
	}
	suffix, ok := vaultSuffixes[cloud]
	if !ok {
		return address{}, fmt.Errorf("unknown Azure cloud %q", cloud)
	}
	if err := validateVaultName(value); err != nil {
		return address{}, err
	}
	return address{name: value, suffix: suffix}, nil
}

// splitVaultHost finds the vault's name in a host name, and the suffix of its
// cloud.
//
// DNS knows a vault by two more names: <name>.vaultcore.<cloud>, and
// <name>.privatelink.vaultcore.<cloud> when it has a private endpoint. Both end
// up as <name>.vault.<cloud> here. The client compares the host with what the
// vault says about itself, and never logs in under one of the others. A private
// endpoint changes where the name leads to, not the name.
func splitVaultHost(host string) (name, suffix string, ok bool) {
	for _, suffix := range vaultSuffixes {
		core := strings.Replace(suffix, "vault.", "vaultcore.", 1)
		for _, known := range []string{suffix, "privatelink." + core, core} {
			// The dot matters: "notvault.azure.net" must not pass as
			// "vault.azure.net", and a bare suffix is not itself a vault.
			end := len(host) - len("."+known)
			if end >= 0 && strings.EqualFold(host[end:], "."+known) {
				return host[:end], suffix, true
			}
		}
	}
	return "", "", false
}

// validateVaultName applies Azure's vault naming rules: 3-24 characters of
// letters, digits and hyphens, beginning with a letter, ending with a letter or
// digit, and with no consecutive hyphens.
//
// These are checked here so a typo fails locally with a clear message rather
// than as a DNS error against a host that does not exist -- which the sync
// controller would classify as retryable and back off against forever.
func validateVaultName(name string) error {
	if len(name) < 3 || len(name) > 24 {
		return fmt.Errorf("key vault name %q must be 3-24 characters", name)
	}
	for _, r := range name {
		isLetter := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		isDigit := r >= '0' && r <= '9'
		if !isLetter && !isDigit && r != '-' {
			return fmt.Errorf("key vault name %q may only contain letters, digits and hyphens", name)
		}
	}
	if !isASCIILetter(rune(name[0])) {
		return fmt.Errorf("key vault name %q must begin with a letter", name)
	}
	if name[len(name)-1] == '-' {
		return fmt.Errorf("key vault name %q must end with a letter or digit", name)
	}
	if strings.Contains(name, "--") {
		return fmt.Errorf("key vault name %q must not contain consecutive hyphens", name)
	}
	return nil
}

func isASCIILetter(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}
