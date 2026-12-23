package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testImage  = "registry.example/operator:1.2.3"
	deployment = "---\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n      - name: manager\n        image: " + testImage + "\n"
	helmCRD    = "---\nkind: CustomResourceDefinition\nmetadata:\n  name: a\n  annotations:\n    helm.sh/resource-policy: keep\n"
	fluxCRD    = "---\nkind: CustomResourceDefinition\nmetadata:\n  name: b\n  annotations:\n    kustomize.toolkit.fluxcd.io/prune: disabled\n"
	readOnly   = "  verbs:\n  - get\n  - list\n  - watch\n"
	secrets    = "- apiGroups:\n  - \"\"\n  resources:\n  - secrets\n"
)

// The templates share the rules by resource. One without any, for a URL, would be in none
// of them, and nothing else would notice that it is missing.
func TestRulesFromRefusesARuleThatNoTemplateTakes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "role.yaml")
	role := "kind: ClusterRole\nmetadata:\n  name: any\nrules:\n" + secrets + readOnly + "- nonResourceURLs:\n  - /metrics\n" + readOnly
	if err := os.WriteFile(path, []byte(role), 0o600); err != nil {
		t.Fatal(err)
	}
	src := source{file: path, kind: "ClusterRole", name: "any", takes: func(string) bool { return true }}
	if rules, err := rulesFrom(src); err == nil || !strings.Contains(err.Error(), "/metrics") {
		t.Errorf("rulesFrom = %v, %v; want an error that names /metrics", rules, err)
	}
}

// Each of these reaches a user as an operator that does not start, cannot read
// what it needs, may do more than it should, or takes every policy with it when it
// is removed.
func TestCheck(t *testing.T) {
	t.Chdir("../..") // the rules are read from config/rbac
	read := func(name string) string {
		t.Helper()
		content, err := os.ReadFile("config/rbac/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return "---\n" + string(content)
	}
	role, leader := read("role.yaml"), read("leader_election_role.yaml")
	bound := read("service_account.yaml") + read("role_binding.yaml")
	good := role + leader + bound + deployment + helmCRD + fluxCRD

	tests := []struct {
		name     string
		manifest string
		want     string // part of the error; empty means it passes
	}{
		{name: "complete", manifest: good},
		{name: "without leader election", manifest: strings.Replace(good, leader, "", 1)},
		{
			name:     "rules cut into other pieces",
			manifest: strings.Replace(good, "  - namespaces\n  - secrets\n"+readOnly, "  - namespaces\n"+readOnly+secrets+readOnly, 1),
		},
		{
			name: "a permission is missing", manifest: strings.Replace(good, "  - gateways\n", "", 1),
			want: `does not grant "ClusterRole: get gateway.networking.k8s.io/gateways"`,
		},
		{
			name: "a permission too many", manifest: strings.Replace(good, "  - secrets\n", "  - secrets\n  - configmaps\n", 1),
			want: `it grants "ClusterRole: get core/configmaps"`,
		},
		{
			name: "every URL", manifest: strings.Replace(good, "\nrules:\n", "\nrules:\n- nonResourceURLs:\n  - '*'\n"+readOnly, 1),
			want: `it grants "ClusterRole: get *"`,
		},
		{
			name: "every lease instead of one", manifest: strings.Replace(good, `  resourceNames: ["keyvault-certoperator.certsync.vileend.io"]`+"\n", "", 1),
			want: `it grants "Role: update coordination.k8s.io/leases"`,
		},
		{
			name:     "every namespace instead of one",
			manifest: strings.Replace(good, "kind: Role\nmetadata:\n  name: leader-election-role", "kind: ClusterRole\nmetadata:\n  name: leader-election-role", 1),
			want:     `it grants "ClusterRole: create coordination.k8s.io/leases"`,
		},
		{name: "no roles", manifest: deployment + helmCRD + fluxCRD, want: `does not grant "ClusterRole: get core/secrets"`},
		{
			name: "a role from elsewhere", manifest: strings.Replace(good, "  name: manager-role\nsubjects:", "  name: cluster-admin\nsubjects:", 1),
			want: "ClusterRoleBinding manager-rolebinding grants ClusterRole cluster-admin",
		},
		{
			name: "everybody instead of the operator", manifest: strings.Replace(good, bound, strings.Replace(bound, "- kind: ServiceAccount\n  name: controller-manager\n", "- kind: Group\n  name: system:serviceaccounts\n", 1), 1),
			want: "ClusterRoleBinding manager-rolebinding is for Group system:serviceaccounts",
		},
		{name: "another tag", manifest: strings.Replace(good, ":1.2.3", ":v1.2.3", 1), want: `it runs ["registry.example/operator:v1.2.3"]`},
		{name: "one more image", manifest: good + strings.Replace(deployment, testImage, "other", 1), want: `"other"`},
		{name: "no image", manifest: role + helmCRD + fluxCRD, want: "it runs []"},
		{name: "a CRD that goes with the chart", manifest: strings.Replace(good, "policy: keep", "policy: delete", 1), want: "CRD a would be deleted"},
		{name: "a CRD that Flux prunes", manifest: strings.Replace(good, "prune: disabled", "prune: enabled", 1), want: "CRD b would be deleted"},
		{name: "a CRD is missing", manifest: role + deployment + helmCRD, want: "it holds 1 CRDs"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "manifest.yaml")
			if err := os.WriteFile(path, []byte(tc.manifest), 0o600); err != nil {
				t.Fatal(err)
			}
			err := check(path, testImage)
			if tc.want == "" {
				if err != nil {
					t.Errorf("check = %v, want no error", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("check = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}
