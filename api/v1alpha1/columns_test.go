package v1alpha1_test

import (
	"os"
	"path/filepath"
	"testing"

	"sigs.k8s.io/yaml"
)

// kubectl shows a date as the time that has passed since then, and one that is still
// to come as "<invalid>". So every valid certificate had an invalid expiry.
func TestColumnsShowOnlyThePastAsAge(t *testing.T) {
	t.Parallel()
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
			if len(version.AdditionalPrinterColumns) == 0 {
				t.Errorf("%s has no columns", file)
			}
			for _, column := range version.AdditionalPrinterColumns {
				if column.Type == "date" && column.JSONPath != ".metadata.creationTimestamp" {
					t.Errorf("%s: column %q shows %s as a date", filepath.Base(file), column.Name, column.JSONPath)
				}
			}
		}
	}
}
