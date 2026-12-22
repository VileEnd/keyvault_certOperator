package hack_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// goStub reads versions from go.mod like the real one, and installs a program
// that prints the version it was asked for.
const goStub = `#!/bin/sh
file=go.mod
if [ "$1" = -C ]; then file="$2/go.mod"; shift 2; fi
for last; do :; done
case "$1" in
  list) awk -v module="$last" '$1 == module && $2 ~ /^v/ { print $2 }' "$file" ;;
  install) printf '#!/bin/sh\necho %s\n' "${last#*@}" > "$GOBIN/tool"; chmod +x "$GOBIN/tool" ;;
esac
`

// CI keeps bin/ between runs. A new version in go.mod or tools/go.mod has to win
// over the program that is already there, or an update looks tested and is not.
func TestANewVersionReplacesTheTool(t *testing.T) {
	t.Parallel()

	tests := []struct{ tool, file, module string }{
		{"controller-gen", "tools/go.mod", "sigs.k8s.io/controller-tools"},
		{"golangci-lint", "tools/go.mod", "github.com/golangci/golangci-lint/v2"},
		{"govulncheck", "tools/go.mod", "golang.org/x/vuln"},
		{"helm", "tools/go.mod", "helm.sh/helm/v4"},
		{"helm3", "tools/go.mod", "helm.sh/helm/v3"},
		{"kustomize", "tools/go.mod", "sigs.k8s.io/kustomize/kustomize/v5"},
		{"setup-envtest", "go.mod", "sigs.k8s.io/controller-runtime"},
	}

	// Written once, before anything runs, see TestConfirmCluster.
	stubs := t.TempDir()
	if err := os.WriteFile(filepath.Join(stubs, "go"), []byte(goStub), 0o700); err != nil {
		t.Fatal(err)
	}

	for _, tc := range tests {
		t.Run(tc.tool, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "tools"), 0o700); err != nil {
				t.Fatal(err)
			}
			copied := map[string]string{}
			for _, name := range []string{"Makefile", "go.mod", "tools/go.mod"} {
				content, err := os.ReadFile(filepath.Join("..", name))
				if err != nil {
					t.Fatal(err)
				}
				copied[name] = string(content)
				if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			installed := func() string {
				t.Helper()
				cmd := exec.Command("make", tc.tool)
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "MAKEFLAGS=", "PATH="+stubs+string(os.PathListSeparator)+os.Getenv("PATH"))
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("make %s: %v\n%s", tc.tool, err, out)
				}
				out, err := exec.Command(filepath.Join(dir, "bin", tc.tool)).Output()
				if err != nil {
					t.Fatal(err)
				}
				return strings.TrimSpace(string(out))
			}

			line := regexp.MustCompile(`(?m)^(\s*` + regexp.QuoteMeta(tc.module) + ` )(v\S+)`)
			now := line.FindStringSubmatch(copied[tc.file])
			if now == nil {
				t.Fatalf("%s does not name %s", tc.file, tc.module)
			}
			if got := installed(); got != now[2] {
				t.Errorf("installed %q, but %s says %s", got, tc.file, now[2])
			}
			updated := line.ReplaceAllString(copied[tc.file], "${1}v99.0.0")
			if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(updated), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := installed(); got != "v99.0.0" {
				t.Errorf("after the update to v99.0.0, bin/%s is still %q", tc.tool, got)
			}
		})
	}
}
