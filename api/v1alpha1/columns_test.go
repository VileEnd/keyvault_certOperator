package v1alpha1_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"sigs.k8s.io/yaml"
)

// kubectl shows a date as the time that has passed since then, and one that is still
// to come as "<invalid>". So every valid certificate had an invalid expiry.
func TestColumns(t *testing.T) {
	t.Parallel()
	want := map[string][]string{
		"certsync.vileend.io_keyvaultcertificatesyncs.yaml": {"Vault Certificate", "Ready", "Not After", "Age", "Reason"},
		"certsync.vileend.io_wildcardcertificatepolicies.yaml": {
			"Zones", "Certificates", "Hosts", "Ready", "Age", "Certs Ready", "Reason", "Skipped",
		},
	}
	files, err := filepath.Glob("../../config/crd/bases/*.yaml")
	if err != nil || len(files) != 2 {
		t.Fatalf("found %v, %v; want the CRDs of both kinds", files, err)
	}
	for _, file := range files {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var crd struct {
			Spec struct {
				Versions []struct {
					AdditionalPrinterColumns []struct{ Name, Type, JSONPath string }
				}
			}
		}
		if err := yaml.Unmarshal(content, &crd); err != nil {
			t.Fatal(err)
		}
		for _, version := range crd.Spec.Versions {
			var names []string
			for _, column := range version.AdditionalPrinterColumns {
				names = append(names, column.Name)
				if column.Type == "date" && column.JSONPath != ".metadata.creationTimestamp" {
					t.Errorf("%s: column %q shows %s as a date", filepath.Base(file), column.Name, column.JSONPath)
				}
			}
			if want := want[filepath.Base(file)]; !slices.Equal(names, want) {
				t.Errorf("%s has the columns %q, want %q", filepath.Base(file), names, want)
			}
		}
	}
}
