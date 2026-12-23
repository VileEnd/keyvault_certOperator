package azure_test

import (
	"testing"

	"github.com/VileEnd/keyvault_certOperator/internal/app"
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
		// The address goes into a command that an administrator is told to run, so
		// nothing but the vault itself may come through. %3F turns the rest of the
		// path into a query, and Key Vault then answers as if it were not there.
		{"path is dropped", "https://my-vault.vault.azure.net/a/b", "", "https://my-vault.vault.azure.net", false},
		{"escaped path is dropped", "https://my-vault.vault.azure.net/%3Fx=;whoami;%23", "", "https://my-vault.vault.azure.net", false},
		{"query, fragment and user are dropped", "https://u:p@my-vault.vault.azure.net/?x=;whoami#y", "", "https://my-vault.vault.azure.net", false},
		{"private endpoint URL", "https://my-vault.privatelink.vaultcore.azure.net", "", "https://my-vault.privatelink.vaultcore.azure.net", false},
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

func TestVaultURLAcceptsEveryCloudsVaultHost(t *testing.T) {
	t.Parallel()
	// Accepted regardless of the cloud argument: cloud describes how a bare
	// name is resolved and is not necessarily set alongside an explicit URL.
	for _, target := range []string{
		"https://v.vault.azure.net",
		"https://v.vault.usgovcloudapi.net",
		"https://v.vault.azure.cn",
		// Private endpoints are addressed through the privatelink zone, which
		// is a different host from the public one -- not merely a different IP.
		"https://v.privatelink.vaultcore.azure.net",
		"https://v.privatelink.vaultcore.usgovcloudapi.net",
		"https://v.privatelink.vaultcore.azure.cn",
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
