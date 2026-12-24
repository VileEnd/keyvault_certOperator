package hack_test

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// releaseStub stands in for every command that release.sh reaches the world with.
// It plays curl, docker, gh, git, helm and make, answers from files in the current
// directory, and writes down everything that would publish something.
const releaseStub = `#!/bin/sh
name="${0##*/}"
# Every line of "late" is a program that gets a "not found" once, for something that the
# registry has already accepted.
late() {
  [ "$(head -n 1 late)" = "$name" ] && tail -n +2 late > rest && mv rest late &&
    echo "$name: not found" >&2
}
case "$name $*" in
  "make -s print-IMAGE") echo ghcr.io/o/operator ;;
  "make -s print-CHARTS") echo oci://ghcr.io/o/charts ;;
  "make -s print-CHART_LINT_FLAGS") echo --set a=b ;;

  "git ls-remote "*) cat tag ;;
  # A directory named like a commit holds the files that were different in it.
  "git show "*) cat "${2%%:*}/${2#*:}" 2>/dev/null || cat "${2#*:}" ;;

  "curl "*ghcr.io/token*) echo '{"token":"t"}' ;;
  "curl "*ghcr.io/v2/*)
    # A manifest is a file in registry/. "down" makes the registry fail.
    out="$3" url="$(printf '%s\n' "$@" | tail -n 1)"
    file="registry/$(echo "${url#https://ghcr.io/v2/}" | sed 's|/manifests/|:|; s|/|_|g')"
    if [ -e registry/down ]; then printf 503
    elif [ -e "$file" ] && ! late; then cat "$file" > "$out"; printf 200
    else printf 404; fi ;;
  "curl "*/install.yaml) cat published/install.yaml ;;

  "docker login "* | "helm registry login "*) cat > /dev/null ;;
  "docker buildx create "*) ;;
  "docker buildx build "*)
    echo "$name $*" >> calls
    while [ "$1" != --metadata-file ]; do shift; done
    cp build.json "$2" ;;
  "docker buildx imagetools create "*)
    echo "$name $*" >> calls
    if late; then exit 1; fi
    cp built "registry/o_operator:${5##*:}" ;;
  "docker run "*) echo "$name $*" >> calls ;;
  "helm template "*) cat published/chart.yaml ;;
  "helm push "*)
    echo "$name $*" >> calls
    if late; then exit 1; fi ;;
  "sleep "*) ;;
  "gh api --paginate "*) cat drafts ;;
  "gh api "*/git/tags*) echo "$name $*" >> calls; echo tagobject ;;
  "gh attestation verify "*) ! late && echo "$*" | cmp - signature ;;
  "gh release create "*)
    echo "$name $*" >> calls
    while [ "$1" != --notes-file ]; do shift; done
    cp "$2" notes ;;
  *) echo "$name $*" >> calls ;;
esac
`

type release struct {
	t             *testing.T
	dir, programs string
}

// newReleases returns a function that prepares a checkout of version 1.2.3, of
// which nothing is published yet. Call it before t.Parallel, see stubs.
func newReleases(t *testing.T) func(*testing.T) release {
	t.Helper()
	script, err := os.ReadFile("release.sh")
	if err != nil {
		t.Fatal(err)
	}
	programs := map[string]string{}
	for _, name := range []string{"curl", "docker", "gh", "git", "helm", "make", "sleep"} {
		programs[name] = releaseStub
	}
	dir := stubs(t, programs)

	return func(t *testing.T) release {
		t.Helper()
		r := release{t: t, dir: t.TempDir(), programs: dir}
		for name, content := range map[string]string{
			"hack/release.sh":                         string(script),
			"charts/keyvault-certoperator/Chart.yaml": "name: x\nversion: 1.2.3\n",
			"CHANGELOG.md":                            "# Changelog\n\n## 1.2.3\n\nBetter.\n\n## 1.2.2\n\nOlder.\n",
			"tag":                                     "",
			"drafts":                                  "",
			"calls":                                   "",
			"late":                                    "",
			"dist/install.yaml":                       "installer\n",
			"dist/chart-rendered.yaml":                "chart\n",
			"published/install.yaml":                  "installer\n",
			"published/chart.yaml":                    "chart\n",
			"registry/o_operator:latest":              "{}",
			"build.json":                              `{"containerimage.digest":"` + digestOf(ours) + `"}`,
			"built":                                   ours,
			// The only question that gets a yes: this image, from our workflow and commit.
			"signature": "attestation verify oci://ghcr.io/o/operator@" + digestOf(ours) +
				" --repo O/Repo --signer-workflow O/Repo/.github/workflows/release.yaml --source-digest new\n",
		} {
			r.put(name, content)
		}
		if err := os.Mkdir(filepath.Join(r.dir, "bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dir, "helm"), filepath.Join(r.dir, "bin", "helm")); err != nil {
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
	r.t.Helper()
	cmd := exec.Command("bash", "hack/release.sh", step)
	cmd.Dir = r.dir
	// These GitHub always sets.
	cmd.Env = append(withStubs(r.programs), "GITHUB_ACTOR=me", "GITHUB_REPOSITORY=O/Repo",
		"GITHUB_REF=refs/heads/main", "GITHUB_SHA=new",
		"GITHUB_OUTPUT="+filepath.Join(r.dir, "output"), "GITHUB_STEP_SUMMARY="+filepath.Join(r.dir, "summary"))
	// The others are there only if the workflow hands them over.
	values := map[string]string{
		"TAG": "v1.2.3", "COMMIT": "new", "DIGEST": digestOf(ours), "GH_TOKEN": "secret", "DEFAULT_BRANCH": "main",
	}
	for name := range releaseEnv(r.t, step) {
		cmd.Env = append(cmd.Env, name+"="+values[name])
	}
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// releaseEnv returns the variables that the Release workflow sets for a step of release.sh.
func releaseEnv(t *testing.T, step string) map[string]string {
	t.Helper()
	var release workflow
	readYAML(t, "../.github/workflows/release.yaml", &release)
	for _, job := range release.Jobs {
		for _, have := range job.Steps {
			if have.Run == "hack/release.sh "+step {
				env := maps.Clone(release.Env)
				maps.Copy(env, have.Env)
				return env
			}
		}
	}
	t.Fatalf("the Release workflow has no step %q", step)
	return nil
}

// The manifests of two images: the one that this workflow builds, and one that somebody
// else put into the registry, with everything copied that can be copied.
const (
	ours    = `{"annotations":{"org.opencontainers.image.revision":"new"},"manifests":["ours"]}`
	foreign = `{"annotations":{"org.opencontainers.image.revision":"new"},"manifests":["foreign"]}`
)

func digestOf(manifest string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(manifest)))
}

func TestReleasePlan(t *testing.T) {
	prepare := newReleases(t)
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

		{name: "from another branch", env: []string{"GITHUB_REF=refs/heads/try"}, stopped: "from main"},
		{name: "no v", env: []string{"TAG=1.2.3"}, stopped: "look like v1.2.3"},
		{name: "a command", env: []string{"TAG=v1.2.3;id"}, stopped: "look like v1.2.3"},
		{name: "the chart has another version", env: []string{"TAG=v1.2.4"}, stopped: "has version 1.2.3"},
		{name: "no section in the changelog",
			files: map[string]string{"CHANGELOG.md": "## 1.2.30\n\nOther.\n"}, stopped: "no section '## 1.2.3'"},
		// The workflow would call a step that the script of that commit does not have.
		{name: "a tag from before this workflow", files: map[string]string{
			"tag": "old\trefs/tags/v1.2.3\n", "old/hack/release.sh": "publish() {\n",
		}, stopped: "older than this workflow"},
	}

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

// The next job signs the digest that this step prints. It must never be the one of an
// image that somebody else pushed.
func TestReleaseBuild(t *testing.T) {
	prepare := newReleases(t)
	t.Parallel()

	const (
		found = "image=ghcr.io/o/operator\n"
		built = "unsigned=true\n" + found
	)
	tests := []struct {
		name    string
		files   map[string]string
		env     []string
		output  string
		stopped string
	}{
		{name: "a new version", output: built},
		{name: "again after it was published",
			files: map[string]string{"registry/o_operator:v1.2.3": ours, "registry/o_operator:1.2.3": ours}, output: found},
		{name: "one name is missing",
			files: map[string]string{"registry/o_operator:1.2.3": ours}, output: found},

		{name: "somebody else pushed the first name",
			files: map[string]string{"registry/o_operator:v1.2.3": foreign}, stopped: "operator:v1.2.3 exists, and this workflow did not build it"},
		{name: "somebody else pushed the second name",
			files:   map[string]string{"registry/o_operator:v1.2.3": ours, "registry/o_operator:1.2.3": foreign},
			stopped: "operator:1.2.3 exists, and this workflow did not build it"},
		{name: "the image was built from another commit",
			files: map[string]string{"registry/o_operator:v1.2.3": ours}, env: []string{"COMMIT=newer", "GITHUB_SHA=newer"},
			stopped: "did not build it from newer"},
		{name: "an old tag from a branch", env: []string{"COMMIT=old"}, stopped: "choose the tag"},
		{name: "a build without a digest", files: map[string]string{"build.json": "{}"}, stopped: "named no digest"},
		{name: "the registry is down", files: map[string]string{"registry/down": ""}, stopped: "ghcr.io answered 503"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := prepare(t)
			r.put("output", "")
			for name, content := range tc.files {
				r.put(name, content)
			}

			out, err := r.run("build", tc.env...)
			if tc.stopped != "" {
				if err == nil || !strings.Contains(out, tc.stopped) {
					t.Fatalf("build = %v, want it stopped with %q\n%s", err, tc.stopped, out)
				}
				if got := r.read("output"); strings.Contains(got, "digest") {
					t.Errorf("there is something to sign: %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("build: %v\n%s", err, out)
			}
			if got, want := r.read("output"), tc.output+"digest="+digestOf(ours)+"\n"; got != want {
				t.Errorf("output = %q, want %q", got, want)
			}
			calls := r.read("calls")
			if tc.output == found {
				if calls != "" {
					t.Errorf("it built an image that exists: %s", calls)
				}
				return
			}
			// It has no name here. It gets its names after it was signed.
			const build = "docker buildx build --platform linux/amd64,linux/arm64 --provenance=mode=max --sbom=true " +
				"--annotation index:org.opencontainers.image.revision=new " +
				"--annotation index:org.opencontainers.image.version=1.2.3 " +
				"--annotation index:org.opencontainers.image.source=https://github.com/O/Repo " +
				"--output type=image,name=ghcr.io/o/operator,push-by-digest=true,name-canonical=true,push=true " +
				"--metadata-file "
			rest, ok := strings.CutPrefix(calls, build)
			if !ok || strings.Count(rest, "\n") != 1 || !strings.HasSuffix(rest, "/build.json .\n") {
				t.Errorf("calls = %q\nwant only %q", calls, build)
			}
		})
	}
}

func TestReleasePublish(t *testing.T) {
	prepare := newReleases(t)
	t.Parallel()

	var (
		first  = "docker buildx imagetools create --tag ghcr.io/o/operator:v1.2.3 ghcr.io/o/operator@" + digestOf(ours)
		second = "docker buildx imagetools create --tag ghcr.io/o/operator:1.2.3 ghcr.io/o/operator@" + digestOf(ours)
	)
	const (
		chart  = "helm push dist/keyvault-certoperator-1.2.3.tgz oci://ghcr.io/o/charts"
		tag    = "gh api repos/O/Repo/git/tags "
		ref    = "gh api repos/O/Repo/git/refs -f ref=refs/tags/v1.2.3 -f sha=tagobject"
		create = "gh release create v1.2.3 dist/install.yaml --verify-tag --prerelease "
		tagged = "0bject\trefs/tags/v1.2.3\nnew\trefs/tags/v1.2.3^{}\n"
	)
	// What a finished release looks like.
	complete := map[string]string{
		"registry/o_operator:v1.2.3": ours, "registry/o_operator:1.2.3": ours,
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
		calls   []string
		stopped string
	}{
		// The order is the point: Flux may deploy a chart or a tag at once.
		{name: "a new version", calls: []string{first, second, chart, tag, ref, create}},
		{name: "again after it was published", files: complete},
		{name: "the second image name is missing", files: without("registry/o_operator:1.2.3"),
			calls: []string{second}},
		{name: "the first image name is missing", files: without("registry/o_operator:v1.2.3"),
			calls: []string{first}},
		{name: "the chart is missing", files: without("registry/o_charts_keyvault-certoperator:1.2.3"),
			calls: []string{chart}},
		{name: "the tag was pushed by hand", files: map[string]string{"tag": tagged},
			calls: []string{first, second, chart, create}},
		// It stopped the release of 0.1.4 half-way.
		{name: "the registry needs a moment for everything", files: map[string]string{"late": "gh\ndocker\ncurl\nhelm\n"},
			calls: []string{first, first, second, chart, chart, tag, ref, create}},
		{name: "the registry needs a moment for the chart", files: map[string]string{"late": "helm\nhelm\n"},
			calls: []string{first, second, chart, chart, chart, tag, ref, create}},
		{name: "the registry never finds the chart", files: map[string]string{"late": strings.Repeat("helm\n", 9)},
			calls: []string{first, second, chart, chart, chart, chart, chart}, stopped: "helm: not found"},
		{name: "a draft was left behind", files: func() map[string]string {
			files := without()
			files["drafts"] = "true\n"
			return files
		}(), calls: []string{
			"gh release upload v1.2.3 dist/install.yaml --clobber", "gh release edit v1.2.3 --draft=false"}},

		// GitHub calls a job that ran into its time limit cancelled, not failed, and goes on.
		{name: "no signature", files: map[string]string{"signature": ""}, stopped: "is not signed"},
		{name: "the tag points elsewhere", files: map[string]string{"tag": "old\trefs/tags/v1.2.3\n"},
			stopped: "points to old"},
		{name: "somebody else pushed the image since it was signed",
			files:   map[string]string{"registry/o_operator:v1.2.3": foreign, "registry/o_operator:1.2.3": foreign},
			stopped: "operator:v1.2.3 is not the image that was signed"},
		{name: "the registry is down", files: map[string]string{"registry/down": ""}, stopped: "ghcr.io answered 503"},
		{name: "two releases", files: func() map[string]string {
			files := without()
			files["drafts"] = "true\nfalse\n"
			return files
		}(), stopped: "more than one GitHub release"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := prepare(t)
			for name, content := range tc.files {
				r.put(name, content)
			}

			out, err := r.run("publish")
			if (err != nil) != (tc.stopped != "") || !strings.Contains(out, tc.stopped) {
				t.Fatalf("publish = %v, want it stopped with %q\n%s", err, tc.stopped, out)
			}
			calls := strings.Split(strings.TrimSpace(r.read("calls")), "\n")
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
	r := newReleases(t)(t)
	t.Parallel()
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
	prepare := newReleases(t)
	t.Parallel()

	good := map[string]string{
		"registry/o_operator:v1.2.3": ours, "registry/o_operator:1.2.3": ours,
		"tag": "0bject\trefs/tags/v1.2.3\nnew\trefs/tags/v1.2.3^{}\n",
	}
	tests := []struct {
		name  string
		files map[string]string
		fails bool
	}{
		{name: "as tested"},
		{name: "no tag", files: map[string]string{"tag": ""}, fails: true},
		{name: "another image under one name", files: map[string]string{"registry/o_operator:1.2.3": foreign}, fails: true},
		{name: "another image under both names",
			files: map[string]string{"registry/o_operator:v1.2.3": foreign, "registry/o_operator:1.2.3": foreign}, fails: true},
		{name: "another chart", files: map[string]string{"published/chart.yaml": "other\n"}, fails: true},
		{name: "another installer", files: map[string]string{"published/install.yaml": "other\n"}, fails: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := prepare(t)
			for _, files := range []map[string]string{good, tc.files} {
				for name, content := range files {
					r.put(name, content)
				}
			}

			out, err := r.run("verify")
			if tc.fails != (err != nil) {
				t.Fatalf("verify = %v, want failure %v\n%s", err, tc.fails, out)
			}
			if !tc.fails && !strings.Contains(r.read("summary"), "v1.2.3 is published") {
				t.Errorf("no summary: %s", out)
			}
		})
	}
}
