package hack_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// versioned holds every form a version may stand in, as "@", beside versions
// that belong to a sentence about the past or to another product.
var versioned = map[string]string{
	"charts/keyvault-certoperator/Chart.yaml": "apiVersion: v2\nversion: @\nappVersion: \"@\"\n",
	"config/manager/kustomization.yaml":       "images:\n- name: controller\n  newTag: v@\n",
	"terraform/examples/aks/variables.tf":     "variable \"chart_version\" {\n  default     = \"@\"\n}\n",
	"terraform/README.md":                     "source = \"github.com/o/r//terraform?ref=v@\"\n  version    = \"@\"\n  version = \">= 4.65.0\"\n",
	"README.md":                               "helm install x --version @ \\\n.../releases/download/v@/install.yaml\nSince v0.1.1 the CRDs are templates.\n",
	"docs/install.md":                         "      version: @\n    tag: @\n    tag: v@\n    tag: \"@\"   # comment\nWe ignored 0.1.3 and v0.1.3.\n  version: v1.21.3\n",
}

func versionedAt(version string) map[string]string {
	out := make(map[string]string, len(versioned))
	for name, content := range versioned {
		out[name] = strings.ReplaceAll(content, "@", version)
	}
	return out
}

// checkout is a directory with the script and the files it works on.
type checkout struct {
	t    *testing.T
	root string
	path string // searched for commands before PATH
}

func newCheckout(t *testing.T, version string) checkout {
	t.Helper()
	script, err := os.ReadFile("version.sh")
	if err != nil {
		t.Fatal(err)
	}
	c := checkout{t: t, root: t.TempDir()}
	c.put("hack/version.sh", string(script))
	for name, content := range versionedAt(version) {
		c.put(name, content)
	}
	return c
}

func (c checkout) put(name, content string) {
	c.t.Helper()
	path := filepath.Join(c.root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		c.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		c.t.Fatal(err)
	}
}

func (c checkout) expect(want map[string]string) {
	c.t.Helper()
	for name, content := range want {
		got, err := os.ReadFile(filepath.Join(c.root, name))
		if err != nil {
			c.t.Fatal(err)
		}
		if string(got) != content {
			c.t.Errorf("%s:\n%s\nwant:\n%s", name, got, content)
		}
	}
}

// run starts the script from another directory, and through bash because the
// copy is not executable.
func (c checkout) run(args ...string) (string, error) {
	cmd := exec.Command("bash", append([]string{"../hack/version.sh"}, args...)...)
	cmd.Dir = filepath.Join(c.root, "docs")
	cmd.Env = append(os.Environ(), "PATH="+c.path+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestVersionScript(t *testing.T) {
	t.Parallel()

	c := newCheckout(t, "0.1.4")
	c.put("config/manager/kustomization.yaml", "images:\n- name: controller\n  newTag: latest\n")
	if out, err := c.run("check"); err == nil || !strings.Contains(out, "newTag: latest") {
		t.Errorf("check with newTag: latest = %v, want it reported\n%s", err, out)
	}

	// The second step starts from a pre-release, whose suffix has to go again.
	for _, version := range []string{"0.2.0-rc.1", "10.20.30"} {
		if out, err := c.run("set", version); err != nil {
			t.Fatalf("set %s: %v\n%s", version, err, out)
		}
		c.expect(versionedAt(version))
		if out, err := c.run("check"); err != nil {
			t.Errorf("check after set %s: %v\n%s", version, err, out)
		}
		if out, err := c.run("print"); err != nil || strings.TrimSpace(out) != version {
			t.Errorf("print = %q, %v, want %s", out, err, version)
		}
	}

	for _, bad := range []string{"", "v1.2.3", "1.2", "1.2.3 4", "1.2.3#;p"} {
		if out, err := c.run("set", bad); err == nil {
			t.Errorf("set %q was accepted\n%s", bad, out)
		}
	}
	c.expect(versionedAt("10.20.30"))

	for name, old := range versionedAt("0.1.4") {
		if name == "charts/keyvault-certoperator/Chart.yaml" {
			old = "version: 10.20.30\nappVersion: \"0.1.4\"\n"
		}
		c.put(name, old)
		if out, err := c.run("check"); err == nil || !strings.Contains(out, name) {
			t.Errorf("an old version in %s = %v, want it reported\n%s", name, err, out)
		}
		c.put(name, versionedAt("10.20.30")[name])
	}
}

func TestReleases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, version, tags, upgradeFrom, newest string
	}{
		{"the first upgrade", "0.1.4", "v0.1.1 v0.1.2 v0.1.3", "v0.1.3", "v0.1.3"},
		{"the oldest and the last", "0.2.0", "v0.1.2 v0.1.3 v0.1.4", "v0.1.3 v0.1.4", "v0.1.4"},
		{"by number, not by letter", "0.11.0", "v0.10.0 v0.2.0 v0.9.0", "v0.1.3 v0.10.0", "v0.10.0"},
		{"never from itself or a later one", "0.2.0", "v0.1.4 v0.2.0 v0.3.0", "v0.1.3 v0.1.4", "v0.3.0"},
		{"other tags do not count", "0.2.0", "v0.1.4 v0.1.9-rc.1 v1 vault", "v0.1.3 v0.1.4", "v0.1.4"},
		{"a copy without tags", "0.2.0", "", "v0.1.3", ""},
	}
	// Written once, before anything runs, see TestConfirmCluster. It answers from
	// a file in the checkout and fails without one, like a remote that is gone.
	stubs := t.TempDir()
	if err := os.WriteFile(filepath.Join(stubs, "git"), []byte("#!/bin/sh\ncat tags\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newCheckout(t, tc.version)
			c.path = stubs
			var tags strings.Builder
			for _, tag := range strings.Fields(tc.tags) {
				tags.WriteString("0123abcd\trefs/tags/" + tag + "\n")
			}
			c.put("tags", tags.String())

			out, err := c.run("upgrade-from")
			if got := strings.Join(strings.Fields(out), " "); err != nil || got != tc.upgradeFrom {
				t.Errorf("upgrade-from = %q, %v, want %q", got, err, tc.upgradeFrom)
			}
			// No release at all is an error, or the weekly scan would look at main.
			out, err = c.run("newest")
			if got := strings.TrimSpace(out); got != tc.newest || (err != nil) != (tc.newest == "") {
				t.Errorf("newest = %q, %v, want %q", got, err, tc.newest)
			}
		})
	}

	// Without an answer, the upgrade test would only cover the oldest release and
	// pass, and the scan would find nothing.
	c := newCheckout(t, "0.2.0")
	c.path = stubs
	for _, command := range []string{"upgrade-from", "newest"} {
		if out, err := c.run(command); err == nil {
			t.Errorf("%s without a remote = %q, want it to fail", command, out)
		}
	}
}
