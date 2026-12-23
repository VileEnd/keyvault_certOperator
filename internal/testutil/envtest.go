package testutil

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// EnvtestAssets finds the API server that "make setup-envtest" installs. Tests
// that need one skip without it, so that "go test ./..." works on a bare
// checkout. The caller's package has to be two levels below the repository.
func EnvtestAssets() (string, error) {
	if assets := os.Getenv("KUBEBUILDER_ASSETS"); assets != "" {
		return assets, nil
	}
	// Mirror the kubebuilder scaffold's fallback so the suite runs from an IDE.
	base := filepath.Join("..", "..", "bin", "k8s")
	entries, err := os.ReadDir(base)
	if err != nil {
		return "", fmt.Errorf("KUBEBUILDER_ASSETS is unset and %s is unreadable: %w", base, err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return filepath.Join(base, entry.Name()), nil
		}
	}
	return "", fmt.Errorf("no envtest binaries found under %s", base)
}

// ModuleDir finds the sources of a module. Projects ship their CRDs with them, so
// what a test installs always fits the version in go.mod.
func ModuleDir(module string) (string, error) {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", module).Output()
	if err != nil {
		return "", fmt.Errorf("looking for the module %s: %w", module, err)
	}
	return strings.TrimSpace(string(out)), nil
}
