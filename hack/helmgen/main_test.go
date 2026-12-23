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
)

// Each of these reaches a user as an operator that does not start, cannot read
// what it needs, or takes every policy with it when it is removed.
func TestCheck(t *testing.T) {
	t.Chdir("../..") // the rules are read from config/rbac
	role, err := os.ReadFile("config/rbac/role.yaml")
	if err != nil {
		t.Fatal(err)
	}
	good := string(role) + deployment + helmCRD + fluxCRD

	tests := []struct {
		name     string
		manifest string
		want     string // part of the error; empty means it passes
	}{
		{name: "complete", manifest: good},
		{name: "a permission is missing", manifest: strings.Replace(good, "- gateways\n", "", 1), want: "does not grant this rule"},
		{name: "no roles", manifest: deployment + helmCRD + fluxCRD, want: "does not grant this rule"},
		{name: "another tag", manifest: strings.Replace(good, ":1.2.3", ":v1.2.3", 1), want: `it runs ["registry.example/operator:v1.2.3"]`},
		{name: "one more image", manifest: good + strings.Replace(deployment, testImage, "other", 1), want: `"other"`},
		{name: "no image", manifest: string(role) + helmCRD + fluxCRD, want: "it runs []"},
		{name: "a CRD that goes with the chart", manifest: strings.Replace(good, "policy: keep", "policy: delete", 1), want: "CRD a would be deleted"},
		{name: "a CRD that Flux prunes", manifest: strings.Replace(good, "prune: disabled", "prune: enabled", 1), want: "CRD b would be deleted"},
		{name: "a CRD is missing", manifest: string(role) + deployment + helmCRD, want: "it holds 1 CRDs"},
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
