package hack_test

import (
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// azStub stands in for the Azure CLI, and for sleep. What exists in Azure is in
// files in the current directory. It changes them the way Azure would, and writes
// down every command that can change something.
const azStub = `#!/bin/bash
option() {
  want="$1"; shift
  while [ $# -gt 1 ]; do
    if [ "$1" = "$want" ]; then printf %s "$2"; return; fi
    shift
  done
}
fail() { echo "ERROR: $*" >&2; exit 1; }
name="$(option --name "$@")"

case "${0##*/} $*" in
  "sleep "*) echo "$1" >> sleeps ;;

  "az account set "*) ;;
  "az account show "*tenantId*) echo tenant ;;
  "az keyvault show "*) echo /vaults/"$name" ;;

  "az aks show "*issuerUrl*) if grep -q true aks; then echo "https://issuer/$name/"; fi ;;
  "az aks show "*"oidcIssuerProfile.enabled && securityProfile.workloadIdentity.enabled"*) cat aks ;;
  "az aks update "*) echo "$*" >> changes; echo true > aks ;;

  "az identity list "*) cat identities ;;
  "az identity show "*clientId*) echo client-of-"$name" ;;
  "az identity show "*principalId*) echo principal-of-"$name" ;;
  "az identity create "*) echo "$*" >> changes; echo "$name" >> identities ;;

  "az identity federated-credential list "*) cat credentials ;;
  "az identity federated-credential create "*)
    echo "$*" >> changes
    trust="$(printf '%s\t%s' "$(option --issuer "$@")" "$(option --subject "$@")")"
    # A name that exists is overwritten. The same trust under another name is refused.
    grep -v "^$name	" credentials > others
    cut -f 2- others | grep -qxF "$trust" && fail "Issuer and subject combination already exists for this Managed Identity."
    { cat others; printf '%s\t%s\n' "$name" "$trust"; } > credentials ;;

  "az role definition list "*) if grep -qxF "$name" roles; then echo "id-of-$name"; fi ;;
  "az role definition create "*)
    echo "$*" >> changes
    [ ! -e no-right-to-create-roles ] || fail "(AuthorizationFailed) roleDefinitions/write"
    definition="$(option --role-definition "$@")"
    if [ -e "$definition" ]; then definition="$(cat "$definition")"; fi
    sed -n 's/.*"Name": "\(.*\)".*/\1/p' <<< "$definition" >> roles ;;

  "az role assignment list "*"principalId=='principal-of-"*) cat assignments ;;
  "az role assignment create "*)
    echo "$*" >> changes
    role="$(option --role "$@")"
    if grep -qxF "$role" assignments; then exit; fi
    # A role that was just created is not there for the first calls.
    left="$(cat role-appears-after)"
    if [ "$left" -gt 0 ]; then echo $((left - 1)) > role-appears-after; fail "Role doesn't exist."; fi
    grep -qxF "$role" roles || fail "Role doesn't exist."
    echo "$role" >> assignments ;;

  *) fail "unexpected call: $*" ;;
esac
`

const (
	officer  = "Key Vault Certificates Officer"
	importer = "Key Vault Certificate Importer"
	chartSA  = "system:serviceaccount:keyvault-certoperator-system:keyvault-certoperator"
)

// azure is what exists there, see azStub.
type azure struct {
	t   *testing.T
	dir string
	env []string
}

// lines returns the lines of a file. A file that was never written has none.
func (a azure) lines(name string) []string {
	a.t.Helper()
	content, err := os.ReadFile(filepath.Join(a.dir, name))
	if err != nil && !os.IsNotExist(err) {
		a.t.Fatal(err)
	}
	return strings.FieldsFunc(string(content), func(r rune) bool { return r == '\n' })
}

// setup runs the script. Later settings win over earlier ones.
func (a azure) setup(env ...string) (string, error) {
	a.t.Helper()
	script, err := filepath.Abs("../config/azure/setup.sh")
	if err != nil {
		a.t.Fatal(err)
	}
	cmd := exec.Command("bash", script)
	cmd.Dir = a.dir
	cmd.Env = append(slices.Clone(a.env), env...)
	out, err := cmd.CombinedOutput()
	a.t.Cleanup(func() {
		if a.t.Failed() {
			a.t.Logf("the script said:\n%s", out)
		}
	})
	return string(out), err
}

// newAzure returns a function that prepares a subscription where the operator was
// never set up, apart from the given files. Call it before t.Parallel: nothing else
// runs then, see TestConfirmCluster for why that matters.
func newAzure(t *testing.T) func(*testing.T, map[string]string) azure {
	t.Helper()
	bin := t.TempDir()
	stub := filepath.Join(bin, "az")
	if err := os.WriteFile(stub, []byte(azStub), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(stub, filepath.Join(bin, "sleep")); err != nil {
		t.Fatal(err)
	}

	return func(t *testing.T, given map[string]string) azure {
		t.Helper()
		dir := t.TempDir()
		files := map[string]string{
			"aks":                "false\n",
			"identities":         "some-other-identity\n",
			"credentials":        "",
			"roles":              officer + "\n",
			"assignments":        "",
			"role-appears-after": "0\n",
		}
		maps.Copy(files, given)
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return azure{t: t, dir: dir, env: append(os.Environ(),
			"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"SUBSCRIPTION_ID=sub", "RESOURCE_GROUP=rg", "CLUSTER_NAME=blue", "KEYVAULT_NAME=my-vault")}
	}
}

// existing is what an earlier version of the script left behind.
func existing(role string) map[string]string {
	return map[string]string{
		"aks":         "true\n",
		"identities":  "keyvault-certoperator\n",
		"credentials": "fic-keyvault-certoperator\thttps://issuer/blue/\t" + chartSA + "\n",
		"roles":       officer + "\n" + importer + "\n",
		"assignments": role + "\n",
	}
}

func TestSetupAzure(t *testing.T) {
	prepare := newAzure(t)
	t.Parallel()

	tests := []struct {
		name        string
		azure       map[string]string
		env         []string
		credentials []string // all of them, afterwards
		assignments []string // all of them, afterwards
		unchanged   bool
		says        string
	}{
		{
			name:        "for the first time",
			credentials: []string{"fic-keyvault-certoperator-blue\thttps://issuer/blue/\t" + chartSA},
			assignments: []string{importer},
			says:        "--set 'azure.allowedVaults={my-vault}'",
		},
		{
			name:        "again",
			azure:       existing(importer),
			credentials: []string{"fic-keyvault-certoperator\thttps://issuer/blue/\t" + chartSA},
			assignments: []string{importer},
			unchanged:   true,
		},
		{
			name:  "for a second cluster",
			azure: existing(importer),
			env:   []string{"CLUSTER_NAME=green"},
			credentials: []string{
				"fic-keyvault-certoperator\thttps://issuer/blue/\t" + chartSA,
				"fic-keyvault-certoperator-green\thttps://issuer/green/\t" + chartSA,
			},
			assignments: []string{importer},
		},
		{
			// The name that is trusted starts with the chart's, and is not the same.
			name: "for the chart, after the kustomize manifests",
			azure: map[string]string{
				"identities":  "keyvault-certoperator\n",
				"credentials": "fic-keyvault-certoperator\thttps://issuer/blue/\t" + chartSA + "-controller-manager\n",
			},
			credentials: []string{
				"fic-keyvault-certoperator\thttps://issuer/blue/\t" + chartSA + "-controller-manager",
				"fic-keyvault-certoperator-blue\thttps://issuer/blue/\t" + chartSA,
			},
			assignments: []string{importer},
		},
		{
			name: "when the name of the credential is taken",
			azure: map[string]string{
				"identities":  "keyvault-certoperator\n",
				"credentials": "fic-keyvault-certoperator-blue\thttps://issuer/before-it-was-recreated/\t" + chartSA + "\n",
			},
			credentials: []string{
				"fic-keyvault-certoperator-blue\thttps://issuer/before-it-was-recreated/\t" + chartSA,
				"fic-keyvault-certoperator-blue-2\thttps://issuer/blue/\t" + chartSA,
			},
			assignments: []string{importer},
		},
		{
			name:        "where the broad role is assigned",
			azure:       existing(officer),
			credentials: []string{"fic-keyvault-certoperator\thttps://issuer/blue/\t" + chartSA},
			assignments: []string{officer, importer},
			says:        "az role assignment delete --assignee principal-of-keyvault-certoperator",
		},
		{
			name:        "with the broad role on request",
			env:         []string{"USE_CUSTOM_ROLE=0"},
			credentials: []string{"fic-keyvault-certoperator-blue\thttps://issuer/blue/\t" + chartSA},
			assignments: []string{officer},
		},
		{
			name:        "with an unclear answer about the role",
			env:         []string{"USE_CUSTOM_ROLE=true"},
			credentials: []string{"fic-keyvault-certoperator-blue\thttps://issuer/blue/\t" + chartSA},
			assignments: []string{importer},
		},
		{
			name:        "with another name for the role",
			env:         []string{"CUSTOM_ROLE_NAME=Certificate Importer (R&D)"},
			credentials: []string{"fic-keyvault-certoperator-blue\thttps://issuer/blue/\t" + chartSA},
			assignments: []string{"Certificate Importer (R&D)"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a := prepare(t, tt.azure)
			out, err := a.setup(tt.env...)
			if err != nil {
				t.Fatal(err)
			}
			if got := a.lines("credentials"); !slices.Equal(got, tt.credentials) {
				t.Errorf("credentials:\n%q\nwant:\n%q", got, tt.credentials)
			}
			if got := a.lines("assignments"); !slices.Equal(got, tt.assignments) {
				t.Errorf("assigned roles: %q, want %q", got, tt.assignments)
			}
			if got := a.lines("changes"); tt.unchanged && len(got) > 0 {
				t.Errorf("it changed something:\n%s", strings.Join(got, "\n"))
			}
			if !strings.Contains(out, tt.says) {
				t.Errorf("it does not say %q", tt.says)
			}
		})
	}
}

// What cannot be read must not count as empty: a credential would then get a name
// that is taken, and that cuts off whoever uses it.
func TestSetupAzureCannotListCredentials(t *testing.T) {
	a := newAzure(t)(t, existing(importer))
	t.Parallel()
	if err := os.Remove(filepath.Join(a.dir, "credentials")); err != nil {
		t.Fatal(err)
	}

	if _, err := a.setup("CLUSTER_NAME=green"); err == nil {
		t.Error("it reports success")
	}
	if got := a.lines("changes"); len(got) > 0 {
		t.Errorf("it changed something:\n%s", strings.Join(got, "\n"))
	}
}

// Without the right to create the narrow role, the operator must not end up with
// the broad one: not by itself, and not because the script talks you into it.
func TestSetupAzureCannotCreateRole(t *testing.T) {
	a := newAzure(t)(t, map[string]string{"no-right-to-create-roles": ""})
	t.Parallel()

	out, err := a.setup()
	if err == nil {
		t.Error("it went on")
	}
	if got := a.lines("assignments"); len(got) > 0 {
		t.Errorf("assigned roles: %q, want none", got)
	}
	if !strings.Contains(out, "AuthorizationFailed") {
		t.Error("it does not show what Azure said")
	}
	if strings.Contains(out, "USE_CUSTOM_ROLE") {
		t.Error("it suggests the broad role")
	}

	// Somebody else can create the role with the command that it prints.
	_, command, _ := strings.Cut(out, "\naz role definition create --role-definition '")
	definition, _, _ := strings.Cut(command, "'\n")
	var role struct {
		Name                                   string
		Actions, DataActions, AssignableScopes []string
	}
	if err := json.Unmarshal([]byte(definition), &role); err != nil {
		t.Fatalf("no usable command: %v", err)
	}
	if role.Name != importer || !slices.Equal(role.AssignableScopes, []string{"/subscriptions/sub"}) {
		t.Errorf("the command creates %q in %q", role.Name, role.AssignableScopes)
	}
	if want := []string{
		"Microsoft.KeyVault/vaults/certificates/read",
		"Microsoft.KeyVault/vaults/certificates/import/action",
	}; len(role.Actions) > 0 || !slices.Equal(role.DataActions, want) {
		t.Errorf("the role allows %q and %q, want only %q", role.Actions, role.DataActions, want)
	}
}

func TestSetupAzureWaitsForNewRole(t *testing.T) {
	prepare := newAzure(t)
	t.Parallel()

	t.Run("until it appears", func(t *testing.T) {
		t.Parallel()
		a := prepare(t, map[string]string{"role-appears-after": "3\n"})
		if _, err := a.setup(); err != nil {
			t.Fatal(err)
		}
		if got := a.lines("assignments"); !slices.Equal(got, []string{importer}) {
			t.Errorf("assigned roles: %q", got)
		}
		if got := len(a.lines("sleeps")); got != 3 {
			t.Errorf("it waited %d times, want 3", got)
		}
	})

	t.Run("but not forever", func(t *testing.T) {
		t.Parallel()
		a := prepare(t, map[string]string{"role-appears-after": "1000\n"})
		if _, err := a.setup(); err == nil {
			t.Error("it reports success")
		}
	})

	t.Run("and not at all for one that exists", func(t *testing.T) {
		t.Parallel()
		files := existing(officer)
		files["role-appears-after"] = "1000\n"
		a := prepare(t, files)
		if _, err := a.setup(); err == nil {
			t.Error("it reports success")
		}
		if got := a.lines("sleeps"); len(got) > 0 {
			t.Errorf("it waited %d times", len(got))
		}
	})
}
