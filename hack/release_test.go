package hack_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// releaseStub stands in for every command that release.sh reaches the world with.
// It is linked as curl, docker, gh, git, helm and make, answers from files in the
// current directory, and writes down everything that would publish something.
const releaseStub = `#!/bin/sh
name="${0##*/}"
case "$name $*" in
  "make -s print-IMAGE") echo ghcr.io/o/operator ;;
  "make -s print-CHARTS") echo oci://ghcr.io/o/charts ;;
  "make -s print-CHART_LINT_FLAGS") echo --set a=b ;;

  "git ls-remote "*) cat tag ;;
  "git cat-file "*) ;;
  "git show "*) cat "${2#*:}" ;;

  "curl "*ghcr.io/token*) echo '{"token":"t"}' ;;
  "curl "*ghcr.io/v2/*)
    # A manifest is a file in registry/. "down" makes the registry fail.
    out="$3" url="$(printf '%s\n' "$@" | tail -n 1)"
    file="registry/$(echo "${url#https://ghcr.io/v2/}" | sed 's|/manifests/|:|; s|/|_|g')"
    if [ -e registry/down ]; then printf 503
    elif [ -e "$file" ]; then cat "$file" > "$out"; printf 200
    else printf 404; fi ;;
  "curl "*/install.yaml) cat published/install.yaml ;;

  "docker login "* | "helm registry login "*) cat > /dev/null ;;
  "docker buildx create "*) ;;
  "docker buildx build "*)
    echo "$name $*" >> calls
    printf '{"annotations":{"org.opencontainers.image.revision":"new"}}' |
      tee registry/o_operator:v1.2.3 > registry/o_operator:1.2.3 ;;
  "docker run "*) echo "$name $*" >> calls ;;
  "helm template "*) cat published/chart.yaml ;;
  "gh api --paginate "*) cat drafts ;;
  "gh api "*/git/tags*) echo "$name $*" >> calls; echo tagobject ;;
  "gh release create "*)
    echo "$name $*" >> calls
    while [ "$1" != --notes-file ]; do shift; done
    cp "$2" notes ;;
  *) echo "$name $*" >> calls ;;
esac
`

type release struct {
	t         *testing.T
	dir, path string
}

// newReleases returns a function that prepares a checkout of version 1.2.3, where
// everything up to 0.1.3 is published.
func newReleases(t *testing.T) func(*testing.T) release {
	t.Helper()
	script, err := os.ReadFile("release.sh")
	if err != nil {
		t.Fatal(err)
	}
	// Written once, before anything runs, see TestConfirmCluster.
	bin := t.TempDir()
	stub := filepath.Join(bin, "stub")
	if err := os.WriteFile(stub, []byte(releaseStub), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"curl", "docker", "gh", "git", "helm", "make"} {
		if err := os.Symlink(stub, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}

	return func(t *testing.T) release {
		t.Helper()
		r := release{t: t, dir: t.TempDir(), path: bin}
		for name, content := range map[string]string{
			"hack/release.sh":                         string(script),
			"charts/keyvault-certoperator/Chart.yaml": "name: x\nversion: 1.2.3\n",
			"CHANGELOG.md":                            "# Changelog\n\n## 1.2.3\n\nBetter.\n\n## 1.2.2\n\nOlder.\n",
			"tag":                                     "",
			"drafts":                                  "",
			"calls":                                   "",
			"dist/install.yaml":                       "installer\n",
			"dist/chart-rendered.yaml":                "chart\n",
			"published/install.yaml":                  "installer\n",
			"published/chart.yaml":                    "chart\n",
			"registry/o_operator:v0.1.1":              "{}",
			"registry/o_operator:v0.1.2":              "{}",
			"registry/o_operator:v0.1.3":              "{}",
			"registry/o_operator:0.1.1":               "{}",
			"registry/o_operator:0.1.2":               "{}",
			"registry/o_operator:0.1.3":               "{}",
			"registry/o_operator:latest":              "{}",
		} {
			r.put(name, content)
		}
		if err := os.Mkdir(filepath.Join(r.dir, "bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(stub, filepath.Join(r.dir, "bin", "helm")); err != nil {
			t.Fatal(err)
		}
		return r
	}
}

func (r release) put(name, content string) {
	r.t.Helper()
	path := filepath.Join(r.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r release) read(name string) string {
	r.t.Helper()
	content, err := os.ReadFile(filepath.Join(r.dir, name))
	if err != nil {
		r.t.Fatal(err)
	}
	return string(content)
}

func (r release) run(step string, env ...string) (string, error) {
	cmd := exec.Command("bash", "hack/release.sh", step)
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(), "PATH="+r.path+string(os.PathListSeparator)+os.Getenv("PATH"),
		"TAG=v1.2.3", "COMMIT=new", "GH_TOKEN=secret", "GITHUB_ACTOR=me", "GITHUB_REPOSITORY=O/Repo",
		"DEFAULT_BRANCH=main", "GITHUB_REF=refs/heads/main", "GITHUB_SHA=new",
		"GITHUB_OUTPUT="+filepath.Join(r.dir, "output"), "GITHUB_STEP_SUMMARY="+filepath.Join(r.dir, "summary"))
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

const (
	builtFromNew = `{"annotations":{"org.opencontainers.image.revision":"new"}}`
	builtFromOld = `{"annotations":{"org.opencontainers.image.revision":"old"}}`
)

func TestReleasePlan(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		files   map[string]string
		env     []string
		commit  string
		stopped string // part of the reason; empty means the release goes on
	}{
		{name: "a new version", commit: "new"},
		{name: "an existing tag is released from its own commit",
			files: map[string]string{"tag": "0bject\trefs/tags/v1.2.3\nold\trefs/tags/v1.2.3^{}\n"}, commit: "old"},
		{name: "a tag without a message",
			files: map[string]string{"tag": "old\trefs/tags/v1.2.3\n"}, commit: "old"},
		{name: "a pushed tag",
			files: map[string]string{"tag": "old\trefs/tags/v1.2.3\n"},
			env:   []string{"GITHUB_REF=refs/tags/v1.2.3"}, commit: "old"},
		{name: "to finish a release",
			files: map[string]string{"registry/o_operator:v1.2.3": builtFromNew}, commit: "new"},

		{name: "from another branch", env: []string{"GITHUB_REF=refs/heads/try"}, stopped: "from main"},
		{name: "no v", env: []string{"TAG=1.2.3"}, stopped: "look like v1.2.3"},
		{name: "a command", env: []string{"TAG=v1.2.3;id"}, stopped: "look like v1.2.3"},
		{name: "the chart has another version", env: []string{"TAG=v1.2.4"}, stopped: "has version 1.2.3"},
		{name: "no section in the changelog",
			files: map[string]string{"CHANGELOG.md": "## 1.2.30\n\nOther.\n"}, stopped: "no section '## 1.2.3'"},
		{name: "the image was built from another commit",
			files: map[string]string{"registry/o_operator:1.2.3": builtFromOld}, stopped: "was built from old, not from new"},
		{name: "the image was built by something else",
			files: map[string]string{"registry/o_operator:v1.2.3": "{}"}, stopped: "was built from an unknown commit"},
		{name: "the registry is down",
			files: map[string]string{"registry/down": ""}, stopped: "ghcr.io answered 503"},
	}

	prepare := newReleases(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := prepare(t)
			for name, content := range tc.files {
				r.put(name, content)
			}

			out, err := r.run("plan", tc.env...)
			if tc.stopped != "" {
				if err == nil || !strings.Contains(out, tc.stopped) {
					t.Fatalf("plan = %v, want it stopped with %q\n%s", err, tc.stopped, out)
				}
				return
			}
			if err != nil {
				t.Fatalf("plan: %v\n%s", err, out)
			}
			if got := r.read("output"); got != "commit="+tc.commit+"\n" {
				t.Errorf("output = %q, want commit %q", got, tc.commit)
			}
			if calls := r.read("calls"); calls != "" {
				t.Errorf("plan published something:\n%s", calls)
			}
		})
	}
}

func TestReleasePublish(t *testing.T) {
	t.Parallel()

	const (
		// Without the annotation, plan cannot tell who built a half-finished release.
		build = "docker buildx build --push --platform linux/amd64,linux/arm64 --provenance=mode=max --sbom=true " +
			"--annotation index:org.opencontainers.image.revision=new "
		chart   = "helm push dist/keyvault-certoperator-1.2.3.tgz oci://ghcr.io/o/charts"
		tag     = "gh api repos/O/Repo/git/tags "
		ref     = "gh api repos/O/Repo/git/refs -f ref=refs/tags/v1.2.3 -f sha=tagobject"
		create  = "gh release create v1.2.3 dist/install.yaml --verify-tag --prerelease "
		addName = "docker buildx imagetools create --tag ghcr.io/o/operator:"
		tagged  = "0bject\trefs/tags/v1.2.3\nnew\trefs/tags/v1.2.3^{}\n"
	)
	// What a finished release looks like.
	complete := map[string]string{
		"registry/o_operator:v1.2.3": builtFromNew, "registry/o_operator:1.2.3": builtFromNew,
		"registry/o_charts_keyvault-certoperator:1.2.3": "{}", "tag": tagged, "drafts": "false\n",
	}
	without := func(names ...string) map[string]string {
		files := make(map[string]string)
		for name, content := range complete {
			files[name] = content
		}
		for _, name := range names {
			delete(files, name)
		}
		return files
	}

	tests := []struct {
		name    string
		files   map[string]string
		missing []string // removed from the registry
		calls   []string
		stopped string
	}{
		// The order is the point: Flux may deploy a chart or a tag at once.
		{name: "a new version", calls: []string{build, chart, tag, ref, create}},
		{name: "again after it was published", files: complete},
		{name: "the second image name is missing", files: without("registry/o_operator:1.2.3"),
			calls: []string{addName + "1.2.3 ghcr.io/o/operator:v1.2.3"}},
		{name: "the first image name is missing", files: without("registry/o_operator:v1.2.3"),
			calls: []string{addName + "v1.2.3 ghcr.io/o/operator:1.2.3"}},
		{name: "the chart is missing", files: without("registry/o_charts_keyvault-certoperator:1.2.3"),
			calls: []string{chart}},
		{name: "the tag was pushed by hand", files: map[string]string{"tag": tagged},
			calls: []string{build, chart, create}},
		{name: "a draft was left behind", files: func() map[string]string {
			files := without()
			files["drafts"] = "true\n"
			return files
		}(), calls: []string{
			"gh release upload v1.2.3 dist/install.yaml --clobber", "gh release edit v1.2.3 --draft=false"}},
		{name: "old images without their second name", files: complete,
			missing: []string{"registry/o_operator:0.1.1", "registry/o_operator:0.1.2", "registry/o_operator:0.1.3"},
			calls: []string{
				addName + "0.1.1 ghcr.io/o/operator:v0.1.1",
				addName + "0.1.2 ghcr.io/o/operator:v0.1.2",
				addName + "0.1.3 ghcr.io/o/operator:v0.1.3",
			}},

		{name: "the tag points elsewhere", files: map[string]string{"tag": "old\trefs/tags/v1.2.3\n"},
			stopped: "points to old"},
		{name: "the registry is down", files: map[string]string{"registry/down": ""}, stopped: "ghcr.io answered 503"},
		{name: "two releases", files: func() map[string]string {
			files := without()
			files["drafts"] = "true\nfalse\n"
			return files
		}(), stopped: "more than one GitHub release"},
	}

	prepare := newReleases(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := prepare(t)
			for name, content := range tc.files {
				r.put(name, content)
			}
			for _, name := range tc.missing {
				if err := os.Remove(filepath.Join(r.dir, name)); err != nil {
					t.Fatal(err)
				}
			}

			out, err := r.run("publish")
			calls := strings.Split(strings.TrimSpace(r.read("calls")), "\n")
			if tc.stopped != "" {
				if err == nil || !strings.Contains(out, tc.stopped) {
					t.Fatalf("publish = %v, want it stopped with %q\n%s", err, tc.stopped, out)
				}
				if len(calls) != 1 || calls[0] != "" {
					t.Errorf("it published something before it stopped:\n%s", strings.Join(calls, "\n"))
				}
				return
			}
			if err != nil {
				t.Fatalf("publish: %v\n%s", err, out)
			}
			if len(tc.calls) == 0 {
				tc.calls = []string{""}
			}
			if len(calls) != len(tc.calls) {
				t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(calls, "\n"), strings.Join(tc.calls, "\n"))
			}
			for i, want := range tc.calls {
				if !strings.HasPrefix(calls[i], want) {
					t.Errorf("call %d = %q, want %q", i+1, calls[i], want)
				}
				if strings.Contains(calls[i], "latest") || strings.Contains(calls[i], "secret") {
					t.Errorf("call %d touches latest or shows the token: %s", i+1, calls[i])
				}
			}
		})
	}
}

// The notes are the section of the changelog. Its links are relative to the
// repository, and on the page of a release they would lead nowhere.
func TestReleaseNotes(t *testing.T) {
	t.Parallel()
	r := newReleases(t)(t)
	r.put("CHANGELOG.md", "# Changelog\n\n## 1.2.3\n\nSee [the guide](docs/install.md#upgrade) and [Go](https://go.dev/x).\n\n## 1.2.2\n\nOlder.\n")
	if out, err := r.run("publish"); err != nil {
		t.Fatalf("publish: %v\n%s", err, out)
	}
	notes := r.read("notes")
	want := "See [the guide](https://github.com/O/Repo/blob/v1.2.3/docs/install.md#upgrade) and [Go](https://go.dev/x).\n"
	if !strings.Contains(notes, want) || strings.Contains(notes, "Older") {
		t.Errorf("notes:\n%s\nwant only the section of this version, with\n%s", notes, want)
	}
}

func TestReleaseVerify(t *testing.T) {
	t.Parallel()

	good := map[string]string{
		"registry/o_operator:v1.2.3": builtFromNew, "registry/o_operator:1.2.3": builtFromNew,
		"tag": "0bject\trefs/tags/v1.2.3\nnew\trefs/tags/v1.2.3^{}\n",
	}
	tests := []struct {
		name  string
		files map[string]string
		fails bool
	}{
		{name: "as tested"},
		{name: "no tag", files: map[string]string{"tag": ""}, fails: true},
		{name: "two different images", files: map[string]string{"registry/o_operator:1.2.3": builtFromOld}, fails: true},
		{name: "another chart", files: map[string]string{"published/chart.yaml": "other\n"}, fails: true},
		{name: "another installer", files: map[string]string{"published/install.yaml": "other\n"}, fails: true},
	}

	prepare := newReleases(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := prepare(t)
			for _, files := range []map[string]string{good, tc.files} {
				for name, content := range files {
					r.put(name, content)
				}
			}

			out, err := r.run("verify", "GH_TOKEN=")
			if tc.fails != (err != nil) {
				t.Fatalf("verify = %v, want failure %v\n%s", err, tc.fails, out)
			}
			if !tc.fails && !strings.Contains(r.read("summary"), "v1.2.3 is published") {
				t.Errorf("no summary: %s", out)
			}
		})
	}
}
