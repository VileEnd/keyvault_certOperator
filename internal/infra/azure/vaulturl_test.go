package azure_test

import (
	"strings"
	"testing"

	"github.com/VileEnd/keyvault_certOperator/internal/app"
	"github.com/VileEnd/keyvault_certOperator/internal/domain"
	"github.com/VileEnd/keyvault_certOperator/internal/infra/azure"
)

func TestVaultURL(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		input   string
		cloud   azure.Cloud
		want    string
		wantErr bool
	}{
		{"bare name defaults to public cloud", "my-vault", "", "https://my-vault.vault.azure.net", false},
		{"explicit public cloud", "my-vault", azure.CloudPublic, "https://my-vault.vault.azure.net", false},
		{"us government", "my-vault", azure.CloudUSGovernment, "https://my-vault.vault.usgovcloudapi.net", false},
		{"china", "my-vault", azure.CloudChina, "https://my-vault.vault.azure.cn", false},
		{"explicit URL passes through", "https://my-vault.vault.azure.net", "", "https://my-vault.vault.azure.net", false},
		{"trailing slash is trimmed", "https://my-vault.vault.azure.net/", "", "https://my-vault.vault.azure.net", false},
		// The client compares the host with what the vault says about itself, and
		// does not log in under any other name.
		{"private endpoint URL", "https://my-vault.privatelink.vaultcore.azure.net", "", "https://my-vault.vault.azure.net", false},
		{"private endpoint, us government", "https://my-vault.privatelink.vaultcore.usgovcloudapi.net", "", "https://my-vault.vault.usgovcloudapi.net", false},
		{"private endpoint, china", "https://my-vault.privatelink.vaultcore.azure.cn", "", "https://my-vault.vault.azure.cn", false},
		{"the other name in DNS", "https://my-vault.vaultcore.azure.net", "", "https://my-vault.vault.azure.net", false},
		{"port 443 is what https means", "https://my-vault.vault.azure.net:443/", "", "https://my-vault.vault.azure.net", false},
		// It is in the secret identifier, which must not change under a listener.
		{"case of the name is kept", "https://My-Vault.VAULT.azure.net", "", "https://My-Vault.vault.azure.net", false},
		// The address goes into a command that an administrator is told to run, so
		// nothing but the vault itself may come through. %3F turns the rest of the
		// path into a query, and Key Vault then answers as if it were not there.
		{"path is dropped", "https://my-vault.vault.azure.net/a/b", "", "https://my-vault.vault.azure.net", false},
		{"escaped path is dropped", "https://my-vault.vault.azure.net/%3Fx=;whoami;%23", "", "https://my-vault.vault.azure.net", false},
		{"query, fragment and user are dropped", "https://u:p@my-vault.vault.azure.net/?x=;whoami#y", "", "https://my-vault.vault.azure.net", false},
		{"empty", "", "", "", true},
		{"plaintext URL", "http://my-vault.vault.azure.net", "", "", true},
		{"name too short", "ab", "", "", true},
		{"illegal character", "my_vault", "", "", true},
		{"trailing hyphen", "my-vault-", "", "", true},
		{"unknown cloud", "my-vault", "AzureMoonCloud", "", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := azure.VaultURL(tc.input, tc.cloud)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("VaultURL: %v", err)
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestVaultURLProducesAUsableSecretIdentifier(t *testing.T) {
	t.Parallel()
	// The trailing slash matters: Application Gateway compares the configured
	// keyVaultSecretId as a string, and a doubled slash would not match.
	vaultURL, err := azure.VaultURL("https://my-vault.vault.azure.net/", azure.CloudPublic)
	if err != nil {
		t.Fatalf("VaultURL: %v", err)
	}
	ref := app.VaultRef{VaultURL: vaultURL, CertificateName: "wildcard-x-com"}

	const want = "https://my-vault.vault.azure.net/secrets/wildcard-x-com"
	if got := ref.SecretIdentifier(); got != want {
		t.Errorf("secret identifier = %q, want %q", got, want)
	}
}

// The field's only schema constraint is ^https://.+$, so without a host check
// anyone able to write the resource could aim the operator's Key Vault client
// at a host of their choosing.
func TestVaultURLRejectsHostsThatAreNotKeyVaults(t *testing.T) {
	t.Parallel()
	for _, target := range []string{
		"https://attacker.example.com",
		"https://10.0.0.5:8443/anything",
		"https://vault.azure.net",            // the bare suffix is not a vault
		"https://notvault.azure.net.evil.io", // suffix must be a real label boundary
	} {
		if got, err := azure.VaultURL(target, azure.CloudPublic); err == nil {
			t.Errorf("VaultURL(%q) = %q, want an error", target, got)
		}
	}
}

// A resource with one of these says what is wrong with it. --allowed-vaults is
// another matter: an entry that matches nothing must neither stop the operator nor
// disappear, as an empty list allows every vault.
func TestAnAddressThatIsNoVaultIsRefusedOnlyInAResource(t *testing.T) {
	t.Parallel()
	for _, target := range []string{
		"https://a.b.vault.azure.net",
		"https://.vault.azure.net",
		"https://ab.vault.azure.net",
		"https://a-name-of-more-than-24-chars.vault.azure.net",
		"https://m\u00fcnchen.vault.azure.net",
		"https://my-vault.vault.azure.net:8443",
	} {
		if _, err := azure.VaultURL(target, azure.CloudPublic); err != nil {
			t.Errorf("VaultURL(%q) returned %v, want it accepted", target, err)
		}
		if got, err := azure.ResourceVaultURL(target, azure.CloudPublic); err == nil {
			t.Errorf("ResourceVaultURL(%q) = %q, want an error", target, got)
		}
	}
}

// Everybody who may read the resource, its events or the log sees the error.
func TestNoErrorShowsAPasswordInAnAddress(t *testing.T) {
	t.Parallel()
	for _, target := range []string{
		"https://somebody:hunter2@my-vault.vault.azure.net:8443",
		"https://somebody:hunter2@my-vault.example.com",
		"https://my-vault.example.com/?password=hunter2",
		"http://somebody:hunter2@my-vault.vault.azure.net",
		"https://somebody:hunter2@",
		"https://somebody:hunter2@my-vault.vault.azure.net:port",
		"https://somebody:hunter2/@my-vault.vault.azure.net",
	} {
		if _, err := azure.ResourceVaultURL(target, azure.CloudPublic); err == nil {
			t.Errorf("ResourceVaultURL(%q) succeeded, want an error", target)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the error shows the password in the URL: %v", err)
		}
	}
}

func TestAResourceMayWriteTheAddressInEveryWayThatNamesAVault(t *testing.T) {
	t.Parallel()
	const want = "https://my-vault.vault.azure.net"
	entry, err := azure.VaultURL("my-vault", azure.CloudPublic)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{
		"my-vault",
		"https://my-vault.vault.azure.net",
		"https://my-vault.vault.azure.net/",
		"https://my-vault.vault.azure.net:443",
		"https://my-vault.vault.azure.net/certificates",
		"https://somebody:hunter2@my-vault.vault.azure.net",
		"https://my-vault.vaultcore.azure.net",
		"https://my-vault.privatelink.vaultcore.azure.net",
	} {
		got, err := azure.ResourceVaultURL(target, azure.CloudPublic)
		if err != nil || got != want {
			t.Errorf("ResourceVaultURL(%q) = %q, %v; want %q", target, got, err, want)
		}
		if !(domain.VaultAllowlist{entry}).Permits(got) {
			t.Errorf("the allowlist entry my-vault does not permit %q", target)
		}
	}
}

func TestVaultURLAcceptsEveryCloudsVaultHost(t *testing.T) {
	t.Parallel()
	// Accepted regardless of the cloud argument: cloud describes how a bare
	// name is resolved and is not necessarily set alongside an explicit URL.
	for _, target := range []string{
		"https://v.vault.azure.net",
		"https://v.vault.usgovcloudapi.net",
		"https://v.vault.azure.cn",
	} {
		if _, err := azure.VaultURL(target, azure.CloudPublic); err != nil {
			t.Errorf("VaultURL(%q) returned %v, want it accepted", target, err)
		}
	}
}

func TestVaultNameRulesMatchAzure(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		"9abc", // must begin with a letter
		"a--b", // no consecutive hyphens
		"ab",   // too short
		"-abc", // must begin with a letter
		"abc-", // must end with a letter or digit
	} {
		if got, err := azure.VaultURL(name, azure.CloudPublic); err == nil {
			t.Errorf("VaultURL(%q) = %q, want an error", name, got)
		}
	}
	for _, name := range []string{"abc", "a-b-c", "my-vault9"} {
		if _, err := azure.VaultURL(name, azure.CloudPublic); err != nil {
			t.Errorf("VaultURL(%q) returned %v, want it accepted", name, err)
		}
	}
}

func TestParseCloud(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		value string
		want  azure.Cloud
		fails bool
	}{
		{name: "empty means the public cloud", value: "", want: azure.CloudPublic},
		{name: "government", value: "AzureUSGovernmentCloud", want: azure.CloudUSGovernment},
		{name: "china", value: "AzureChinaCloud", want: azure.CloudChina},
		{name: "surrounding space is tolerated", value: " AzureChinaCloud ", want: azure.CloudChina},
		// Rejected at startup rather than silently resolving bare names against
		// a suffix that does not exist.
		{name: "a typo is rejected", value: "AzurePublic", fails: true},
		{name: "an SDK-style name is rejected", value: "AzureCloud", fails: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := azure.ParseCloud(tc.value)
			if tc.fails {
				if err == nil {
					t.Fatalf("ParseCloud(%q) = %q, want an error", tc.value, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseCloud(%q): %v", tc.value, err)
			}
			if got != tc.want {
				t.Errorf("ParseCloud(%q) = %q, want %q", tc.value, got, tc.want)
			}
		})
	}
}

func TestVaultURLResolvesBareNamesPerCloud(t *testing.T) {
	t.Parallel()
	// The suffix is what an allowlist entry is compared on, so resolving a bare
	// name against the wrong cloud produces an entry no resource can ever match.
	want := map[azure.Cloud]string{
		azure.CloudPublic:       "https://kvname.vault.azure.net",
		azure.CloudUSGovernment: "https://kvname.vault.usgovcloudapi.net",
		azure.CloudChina:        "https://kvname.vault.azure.cn",
	}
	for cloud, expected := range want {
		got, err := azure.VaultURL("kvname", cloud)
		if err != nil {
			t.Fatalf("VaultURL(kvname, %q): %v", cloud, err)
		}
		if got != expected {
			t.Errorf("VaultURL(kvname, %q) = %q, want %q", cloud, got, expected)
		}
	}
}
