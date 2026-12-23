package hack_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// ghStub answers the two questions the script asks and writes down what it would
// change. The answers go through the script's own filters. A missing file makes the
// question fail, like GitHub on a bad day.
const ghStub = `#!/bin/sh
case "$*" in
  "api --paginate repos/O/Repo/pulls/7/files --jq "*) jq -r "$5" "$ANSWERS/files" ;;
  "api repos/O/Repo/pulls/7 --jq "*) jq -r "$4" "$ANSWERS/pull" ;;
  *) echo "$*" >> "$ANSWERS/calls" ;;
esac
`

func TestDependabotAutomerge(t *testing.T) {
	t.Parallel()

	const (
		patch = "version-update:semver-patch"
		minor = "version-update:semver-minor"
		major = "version-update:semver-major"

		merge   = "pr merge --auto --merge --match-head-commit abc https://github.com/O/Repo/pull/7"
		disable = "pr merge --disable-auto https://github.com/O/Repo/pull/7"
		assign  = "api repos/O/Repo/issues/7/assignees -f assignees[]=O --silent"
	)
	type changes map[string]string // the diff of each file
	hunk := func(lines ...string) string { return "@@ -5,7 +5,7 @@ require (\n" + strings.Join(lines, "\n") }

	tests := []struct {
		name            string
		ecosystem, kind string
		changes         changes
		merging         bool   // auto-merge was switched on by an earlier run
		waits           string // part of the reason; empty means it merges
	}{
		{name: "a patch", ecosystem: "go_modules", kind: patch,
			changes: changes{"go.mod": hunk("-\tk8s.io/api v0.37.3", "+\tk8s.io/api v0.37.4"), "go.sum": "@@"}},
		{name: "a minor", ecosystem: "go_modules", kind: minor,
			changes: changes{"go.mod": hunk("-\tgolang.org/x/net v0.63.0", "+\tgolang.org/x/net v0.65.0")}},
		{name: "a new Go", ecosystem: "docker", kind: minor, changes: changes{"Dockerfile": "@@"}},
		{name: "an image that was built again", ecosystem: "docker", changes: changes{"Dockerfile": "@@"}},
		{name: "a provider", ecosystem: "terraform", kind: minor, changes: changes{"terraform/versions.tf": "@@"}},

		{name: "a major", ecosystem: "go_modules", kind: major, waits: "semver-major"},
		{name: "a new major image", ecosystem: "docker", kind: major, waits: "semver-major"},
		{name: "no type", ecosystem: "go_modules", waits: "'go_modules:'"},
		{name: "an action", ecosystem: "github_actions", kind: patch, waits: "'github_actions:"},
		{name: "something new", ecosystem: "npm_and_yarn", kind: patch, waits: "'npm_and_yarn:"},
		{name: "nothing known about it", waits: "':'"},

		{name: "a patch of controller-runtime", ecosystem: "go_modules", kind: patch,
			changes: changes{"go.mod": hunk("-\tsigs.k8s.io/controller-runtime v0.25.3", "+\tsigs.k8s.io/controller-runtime v0.25.4")}},
		{name: "a minor of controller-runtime", ecosystem: "go_modules", kind: minor,
			changes: changes{"go.mod": hunk("-\tsigs.k8s.io/controller-runtime v0.25.3", "+\tsigs.k8s.io/controller-runtime v0.26.0")},
			waits:   "sigs.k8s.io/controller-runtime from v0.25.3 to v0.26.0"},
		// Dependabot calls this one a patch of cert-manager and mentions nothing else.
		{name: "a minor of controller-runtime behind a patch", ecosystem: "go_modules", kind: patch,
			changes: changes{"go.mod": hunk(
				"-\tgithub.com/cert-manager/cert-manager v1.21.3", "+\tgithub.com/cert-manager/cert-manager v1.21.4",
				"-\tsigs.k8s.io/controller-runtime v0.25.3", "+\tsigs.k8s.io/controller-runtime v0.26.0")},
			waits: "sigs.k8s.io/controller-runtime from v0.25.3 to v0.26.0"},
		{name: "a minor of go-pkcs12", ecosystem: "go_modules", kind: minor,
			changes: changes{"go.mod": hunk("-\tsoftware.sslmate.com/src/go-pkcs12 v0.7.4", "+\tsoftware.sslmate.com/src/go-pkcs12 v0.8.0")},
			waits:   "software.sslmate.com/src/go-pkcs12 from v0.7.4 to v0.8.0"},
		{name: "on a line of its own", ecosystem: "go_modules", kind: minor,
			changes: changes{"go.mod": hunk("-require sigs.k8s.io/controller-runtime v0.25.3", "+require sigs.k8s.io/controller-runtime v0.26.0")},
			waits:   "sigs.k8s.io/controller-runtime from v0.25.3 to v0.26.0"},
		{name: "controller-runtime is new", ecosystem: "go_modules", kind: minor,
			changes: changes{"go.mod": hunk("+\tsigs.k8s.io/controller-runtime v0.26.0 // indirect")},
			waits:   "sigs.k8s.io/controller-runtime from nothing to v0.26.0"},
		{name: "a module with a longer name", ecosystem: "go_modules", kind: minor,
			changes: changes{"go.mod": hunk("-\tsigs.k8s.io/controller-runtime/tools v0.25.3", "+\tsigs.k8s.io/controller-runtime/tools v0.26.0")}},
		{name: "a diff that is too large", ecosystem: "go_modules", kind: patch,
			changes: changes{"go.mod": ""}, waits: "does not show what changes"},

		{name: "a tool", ecosystem: "go_modules", kind: minor,
			changes: changes{"tools/go.mod": hunk("-\thelm.sh/helm/v4 v4.3.3 // indirect", "+\thelm.sh/helm/v4 v4.4.0 // indirect",
				// Helm uses it, we do not.
				"-\tsigs.k8s.io/controller-runtime v0.25.2 // indirect", "+\tsigs.k8s.io/controller-runtime v0.26.0 // indirect")}},
		{name: "controller-gen", ecosystem: "go_modules", kind: patch,
			changes: changes{"tools/go.mod": hunk("-\tsigs.k8s.io/controller-tools v0.23.0 // indirect", "+\tsigs.k8s.io/controller-tools v0.23.1 // indirect")},
			waits:   "controller-gen v0.23.1"},

		{name: "it was fine before", ecosystem: "go_modules", kind: major, merging: true, waits: "semver-major"},
		{name: "it still is", ecosystem: "go_modules", kind: patch, merging: true},
	}

	// Written once, before anything runs, see TestConfirmCluster.
	stubs := t.TempDir()
	if err := os.WriteFile(filepath.Join(stubs, "gh"), []byte(ghStub), 0o700); err != nil {
		t.Fatal(err)
	}
	run := func(answers, ecosystem, kind string) (string, []string, error) {
		cmd := exec.Command("bash", "dependabot-automerge.sh")
		cmd.Env = append(os.Environ(), "PATH="+stubs+string(os.PathListSeparator)+os.Getenv("PATH"),
			"ANSWERS="+answers, "PR=7", "HEAD=abc", "ECOSYSTEM="+ecosystem, "UPDATE_TYPE="+kind,
			"GITHUB_SERVER_URL=https://github.com", "GITHUB_REPOSITORY=O/Repo", "GITHUB_REPOSITORY_OWNER=O",
			"GITHUB_STEP_SUMMARY="+filepath.Join(answers, "summary"))
		out, err := cmd.CombinedOutput()
		calls, readErr := os.ReadFile(filepath.Join(answers, "calls"))
		if readErr != nil && !os.IsNotExist(readErr) {
			t.Error(readErr)
		}
		return string(out), strings.FieldsFunc(string(calls), func(r rune) bool { return r == '\n' }), err
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			type file struct {
				Filename string  `json:"filename"`
				Patch    *string `json:"patch,omitempty"`
			}
			files := []file{}
			for name, patch := range tc.changes {
				f := file{Filename: name}
				if patch != "" {
					f.Patch = &patch
				}
				files = append(files, f)
			}
			pull := map[string]any{"auto_merge": nil}
			if tc.merging {
				pull["auto_merge"] = map[string]string{"merge_method": "merge"}
			}
			answers := t.TempDir()
			for name, answer := range map[string]any{"files": files, "pull": pull} {
				content, err := json.Marshal(answer)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(answers, name), content, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			out, calls, err := run(answers, tc.ecosystem, tc.kind)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			want := []string{merge}
			if tc.waits != "" {
				want = []string{assign}
			}
			if tc.merging {
				want = append([]string{disable}, want...)
			}
			if strings.Join(calls, "\n") != strings.Join(want, "\n") {
				t.Errorf("calls:\n%s\nwant:\n%s\n%s", strings.Join(calls, "\n"), strings.Join(want, "\n"), out)
			}
			if !strings.Contains(out, tc.waits) {
				t.Errorf("reason = %q, want it to contain %q", out, tc.waits)
			}
		})
	}

	// Not knowing what changes must not look like "nothing to worry about", and an
	// earlier decision must not outlive it.
	if out, calls, err := run(t.TempDir(), "go_modules", patch); err == nil || strings.Join(calls, "\n") != disable {
		t.Errorf("GitHub did not answer, and the script did %q (%v)\n%s", calls, err, out)
	}
}
