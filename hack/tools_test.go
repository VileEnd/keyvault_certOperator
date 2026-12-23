package hack_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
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
	programs := stubs(t, map[string]string{"go": goStub})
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
				cmd.Env = append(withStubs(programs), "MAKEFLAGS=")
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

// curlStub takes the file from $DOWNLOADS instead of the internet.
const curlStub = `#!/bin/sh
for last; do :; done
while [ "$1" != -o ]; do shift; done
cp "$DOWNLOADS/${last##*/}" "$2"
`

// pack returns an archive that holds one program.
func pack(t *testing.T, archive, program, content string) []byte {
	t.Helper()
	var packed bytes.Buffer
	if filepath.Ext(archive) == ".zip" {
		zipped := zip.NewWriter(&packed)
		file, err := zipped.Create(program)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprint(file, content)
		zipped.Close()
		return packed.Bytes()
	}
	compressed := gzip.NewWriter(&packed)
	files := tar.NewWriter(compressed)
	if err := files.WriteHeader(&tar.Header{Name: program, Mode: 0o700, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(files, content)
	files.Close()
	compressed.Close()
	return packed.Bytes()
}

// These two come as finished programs. One that is not what its project published must
// not get into bin/, where CI would keep it.
func TestADownloadedToolHasToMatchItsChecksum(t *testing.T) {
	programs := stubs(t, map[string]string{"curl": curlStub})
	t.Parallel()

	tests := []struct{ tool, version, archive, program, checksums string }{
		{
			"promtool", "PROMETHEUS_VERSION",
			"prometheus-99.0.0.linux-amd64.tar.gz", "prometheus-99.0.0.linux-amd64/promtool", "sha256sums.txt",
		},
		{
			"terraform", "TERRAFORM_VERSION",
			"terraform_99.0.0_linux_amd64.zip", "terraform", "terraform_99.0.0_SHA256SUMS",
		},
	}

	for _, tc := range tests {
		t.Run(tc.tool, func(t *testing.T) {
			t.Parallel()
			downloads, bin, temp := t.TempDir(), t.TempDir(), t.TempDir()
			published := pack(t, tc.archive, tc.program, "#!/bin/sh\necho 99.0.0\n")
			other := pack(t, tc.archive, tc.program, "#!/bin/sh\necho changed\n")
			sum := fmt.Sprintf("%x  %s\n", sha256.Sum256(published), tc.archive)
			if err := os.WriteFile(filepath.Join(downloads, tc.checksums), []byte(sum), 0o600); err != nil {
				t.Fatal(err)
			}
			install := func(archive []byte) error {
				t.Helper()
				if err := os.WriteFile(filepath.Join(downloads, tc.archive), archive, 0o600); err != nil {
					t.Fatal(err)
				}
				// make 3.81, as on macOS, does not know .SHELLFLAGS and runs bash without -e.
				// The recipe has to stop at an error there as well.
				cmd := exec.Command("make", "-C", "..", tc.tool, "LOCALBIN="+bin, tc.version+"=99.0.0", ".SHELLFLAGS=-c")
				cmd.Env = append(withStubs(programs), "MAKEFLAGS=", "DOWNLOADS="+downloads, "TMPDIR="+temp)
				out, err := cmd.CombinedOutput()
				t.Logf("%s", out)
				return err
			}

			if err := install(other); err == nil {
				t.Error("an archive with another checksum was installed")
			}
			if files, _ := os.ReadDir(bin); len(files) != 0 {
				t.Errorf("it left %v", files)
			}
			if err := install(published); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(filepath.Join(bin, tc.tool)).Output(); err != nil || string(out) != "99.0.0\n" {
				t.Errorf("bin/%s prints %q, %v", tc.tool, out, err)
			}
		})
	}
}
