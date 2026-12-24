package hack_test

import (
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// workflow holds what the tests look at in a workflow.
type workflow struct {
	Permissions map[string]string `json:"permissions"`
	Env         map[string]string `json:"env"`
	Jobs        map[string]job    `json:"jobs"`
}

type job struct {
	Needs           names             `json:"needs"`
	If              string            `json:"if"`
	ContinueOnError any               `json:"continue-on-error"`
	Permissions     map[string]string `json:"permissions"`
	CacheMode       string            `json:"cache-mode"`
	Env             map[string]string `json:"env"`
	Outputs         map[string]string `json:"outputs"`
	Uses            string            `json:"uses"` // another workflow, instead of steps
	With            map[string]any    `json:"with"`
	Steps           []step            `json:"steps"`
}

type step struct {
	If              any               `json:"if"`
	ContinueOnError any               `json:"continue-on-error"`
	Uses            string            `json:"uses"`
	Run             string            `json:"run"`
	Env             map[string]string `json:"env"`
	With            map[string]any    `json:"with"`
}

func (s step) isCheckout() bool { return strings.HasPrefix(s.Uses, "actions/checkout@") }

func (s step) keepsToken() bool { return s.isCheckout() && s.With["persist-credentials"] != false }

// names is a list, which may also be written as a single name.
type names []string

func (n *names) UnmarshalJSON(content []byte) error {
	var one string
	if json.Unmarshal(content, &one) == nil {
		*n = names{one}
		return nil
	}
	return json.Unmarshal(content, (*[]string)(n))
}

// permissionsOf returns what a job may do. Its own list replaces the one of the workflow.
func (w workflow) permissionsOf(j job) map[string]string {
	if j.Permissions != nil {
		return j.Permissions
	}
	return w.Permissions
}

func mayWrite(permissions map[string]string) bool {
	return slices.Contains(slices.Collect(maps.Values(permissions)), "write")
}

func readYAML(t *testing.T, name string, into any) {
	t.Helper()
	content, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(content, into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func glob(t *testing.T, pattern string) []string {
	t.Helper()
	names, err := filepath.Glob(pattern)
	if err != nil || len(names) == 0 {
		t.Fatalf("%s matches %q, %v", pattern, names, err)
	}
	return names
}

// A tag like v7 can be moved to other code at any time, a commit cannot. The
// version behind it is what a person reads and what Dependabot updates.
func TestActionsArePinned(t *testing.T) {
	t.Parallel()

	uses := regexp.MustCompile(`(?m)^[\s-]*uses:\s*(.*)$`)
	pinned := regexp.MustCompile(`^(\./.*|[\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+)$`)

	for _, name := range append(glob(t, "../.github/workflows/*"), glob(t, "../.github/actions/*/*")...) {
		content, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, use := range uses.FindAllStringSubmatch(string(content), -1) {
			if !pinned.MatchString(use[1]) {
				t.Errorf("%s uses %s, want owner/name@<commit> # v1.2.3", name, use[1])
			}
		}
	}
}

// Without permissions of its own, a workflow gets what the repository's settings
// say, and that may be everything. A job that has to write says so itself.
func TestWorkflowsStartWithoutWriteAccess(t *testing.T) {
	t.Parallel()

	for _, name := range glob(t, "../.github/workflows/*") {
		var workflow workflow
		readYAML(t, name, &workflow)
		if workflow.Permissions == nil {
			t.Errorf("%s sets no permissions", name)
		}
		for scope, access := range workflow.Permissions {
			if access == "write" {
				t.Errorf("%s gives %s: write to all of its jobs", name, scope)
			}
		}
	}
}

// A permission that is missing stops a release half-way, and nobody notices one that is
// not needed.
func TestJobsHaveThePermissionsOfTheirSteps(t *testing.T) {
	t.Parallel()

	// Every step that is not here gets by without any.
	needs := map[string]map[string]string{
		"actions/checkout@":            {"contents": "read"},
		"actions/attest@":              {"id-token": "write", "attestations": "write"},
		"hack/release.sh build":        {"packages": "write", "attestations": "read"},
		"hack/release.sh publish":      {"contents": "write", "packages": "write", "attestations": "read"},
		"hack/dependabot-automerge.sh": {"contents": "write", "pull-requests": "write"},
		"/assignees":                   {"pull-requests": "write"},
	}

	for _, name := range glob(t, "../.github/workflows/*") {
		var file workflow
		readYAML(t, name, &file)
		for id, job := range file.Jobs {
			want := map[string]string{}
			need := func(permissions map[string]string) {
				for scope, access := range permissions {
					if want[scope] != "write" {
						want[scope] = access
					}
				}
			}
			for _, step := range job.Steps {
				for command, permissions := range needs {
					if strings.Contains(step.Uses+step.Run, command) {
						need(permissions)
					}
				}
			}
			if job.Uses != "" {
				var called workflow
				readYAML(t, filepath.Join("..", job.Uses), &called)
				for _, inner := range called.Jobs {
					need(called.permissionsOf(inner))
				}
			}
			got := file.permissionsOf(job)
			if !maps.Equal(got, want) {
				t.Errorf("%s gives the job %q the permissions %v, want %v", name, id, got, want)
			}
			// The token would lie in .git/config, for every program that a later step runs.
			if mayWrite(got) && slices.ContainsFunc(job.Steps, step.keepsToken) {
				t.Errorf("%s: the checkout in the job %q keeps a token that may write", name, id)
			}
		}
	}
}

// A published version stays for good, so nothing is written before CI has passed. And the
// signature proves that this workflow built the image, so what can publish cannot sign.
func TestReleaseJobsWaitForEachOther(t *testing.T) {
	t.Parallel()

	const file = "../.github/workflows/release.yaml"
	var release workflow
	readYAML(t, file, &release)
	var waits func(id, other string) bool
	waits = func(id, other string) bool {
		return slices.ContainsFunc(release.Jobs[id].Needs, func(need string) bool { return need == other || waits(need, other) })
	}

	for id, job := range release.Jobs {
		if mayWrite(job.Permissions) && !waits(id, "ci") {
			t.Errorf("the job %q may write, and does not wait for CI", id)
		}
		if job.Permissions["id-token"] == "write" && (job.Permissions["packages"] == "write" || job.Permissions["contents"] == "write") {
			t.Errorf("the job %q can publish and sign", id)
		}
		want := ""
		if id == "sign" {
			want = "needs.image.outputs.unsigned == 'true'"
		} else if waits(id, "sign") {
			// GitHub skips every job that waits for a skipped one. This condition prevents
			// that, and still stops after a failed job.
			want = "${{ !failure() && !cancelled() }}"
		}
		if job.If != want {
			t.Errorf("the job %q runs if %q, want %q", id, job.If, want)
		}
	}
	for id, other := range map[string]string{"publish": "sign", "verify": "publish"} {
		if !waits(id, other) {
			t.Errorf("the job %q does not wait for %q", id, other)
		}
	}

	// GitHub puts nothing in the place of an output that the job cannot see.
	var text struct {
		Jobs map[string]json.RawMessage `json:"jobs"`
	}
	readYAML(t, file, &text)
	outputs := regexp.MustCompile(`needs\.(\w+)\.outputs\.(\w+)`)
	for id, content := range text.Jobs {
		for _, used := range outputs.FindAllStringSubmatch(string(content), -1) {
			if !slices.Contains(release.Jobs[id].Needs, used[1]) || release.Jobs[used[1]].Outputs[used[2]] == "" {
				t.Errorf("the job %q uses %s, and there is no such output", id, used[0])
			}
		}
	}
}

// What gets published is built from the commit that CI has tested, and from nothing else.
// No step may be left out or fail, because the next one would go on without it. That goes
// for the steps of CI as well.
func TestReleasePublishesWhatCITested(t *testing.T) {
	t.Parallel()

	const commit = "${{ needs.plan.outputs.commit }}"
	values := map[string]string{
		"COMMIT": commit, "DIGEST": "${{ needs.image.outputs.digest }}", "GH_TOKEN": "${{ github.token }}",
		"DEFAULT_BRANCH": "${{ github.event.repository.default_branch }}",
	}
	var release workflow
	readYAML(t, "../.github/workflows/release.yaml", &release)

	if want := map[string]string{"TAG": "${{ inputs.tag || github.ref_name }}"}; !maps.Equal(release.Env, want) {
		t.Errorf("every job gets %v, want %v", release.Env, want)
	}
	if ci := release.Jobs["ci"]; ci.Uses != "./.github/workflows/ci.yaml" || ci.With["ref"] != commit {
		t.Errorf("%s tests %v, want CI for %s", ci.Uses, ci.With["ref"], commit)
	}
	var ci workflow
	readYAML(t, "../.github/workflows/ci.yaml", &ci)
	for id, job := range ci.Jobs {
		if job.If != "" || job.ContinueOnError != nil || slices.ContainsFunc(job.Steps, func(s step) bool {
			return s.ContinueOnError != nil || s.If != nil && s.If != "failure()" || s.isCheckout() && s.With["ref"] != "${{ inputs.ref }}"
		}) {
			t.Errorf("the job %q of CI may fail or be left out, or tests another commit", id)
		}
	}
	if !slices.ContainsFunc(ci.Jobs["test"].Steps, func(s step) bool { return s.Run == "make test-race" }) {
		t.Error("CI does not run the tests")
	}

	oneCommand := regexp.MustCompile(`^(make|hack/release\.sh) \w+$`)
	for id, job := range release.Jobs {
		if job.ContinueOnError != nil || job.Env != nil {
			t.Errorf("the job %q may fail, or gives variables to all of its steps", id)
		}
		if slices.Contains([]string{"package", "image", "publish"}, id) && job.CacheMode != "none" {
			t.Errorf("the job %q takes files that another run left in a cache", id)
		}
		for _, step := range job.Steps {
			what := id + ": " + step.Uses + step.Run
			if step.If != nil || step.ContinueOnError != nil {
				t.Errorf("%s: may be left out or fail", what)
			}
			if step.Run != "" && !oneCommand.MatchString(step.Run) {
				t.Errorf("%s: is not just one command of ours", what)
			}
			if id != "plan" && step.isCheckout() && step.With["ref"] != commit {
				t.Errorf("%s: takes %v, want %s", what, step.With["ref"], commit)
			}
			for name, value := range step.Env {
				if value != values[name] || !strings.HasPrefix(step.Run, "hack/release.sh ") {
					t.Errorf("%s: gets %s = %q, want %q, and only for release.sh", what, name, value, values[name])
				}
			}
		}
	}
}

// Whoever has run all that the README lists should not be surprised by CI.
func TestReadmeListsTheChecksOfCI(t *testing.T) {
	t.Parallel()
	readme, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	var ci workflow
	readYAML(t, "../.github/workflows/ci.yaml", &ci)
	for _, job := range ci.Jobs {
		for _, step := range job.Steps {
			check, ok := strings.CutPrefix(step.Run, "make ")
			if ok && !regexp.MustCompile(`(?m)^make (\S+ )*`+check+`( |$)`).Match(readme) {
				t.Errorf("CI runs make %s, and the README does not list it", check)
			}
		}
	}
}

// Dependabot only looks where it is told to, and what it does not look at grows
// old without anybody noticing.
func TestDependabotLooksEverywhere(t *testing.T) {
	t.Parallel()

	var config struct {
		Updates []struct {
			Ecosystem   string   `json:"package-ecosystem"`
			Directory   string   `json:"directory"`
			Directories []string `json:"directories"`
		} `json:"updates"`
	}
	readYAML(t, "../.github/dependabot.yml", &config)
	covered := map[string]bool{}
	for _, update := range config.Updates {
		for _, dir := range append(update.Directories, update.Directory) {
			covered[update.Ecosystem+" in "+dir] = true
		}
	}

	// With the files that are not committed yet.
	files, err := exec.Command("git", "ls-files", "-co", "--exclude-standard", "--full-name", ":/").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range strings.Fields(string(files)) {
		ecosystem, dir := "", path.Join("/", path.Dir(file))
		switch base := path.Base(file); {
		case base == "go.mod":
			ecosystem = "gomod"
		case base == "Dockerfile":
			ecosystem = "docker"
		case base == "action.yml" || base == "action.yaml":
			ecosystem = "github-actions"
		case dir == "/.github/workflows":
			ecosystem, dir = "github-actions", "/"
		// The tests name old versions on purpose.
		case path.Ext(base) == ".tf" && !strings.Contains(dir+"/", "/tests/"):
			content, err := os.ReadFile(filepath.Join("..", file))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(content), "required_providers") {
				continue
			}
			ecosystem = "terraform"
		default:
			continue
		}
		if want := ecosystem + " in " + dir; !covered[want] {
			t.Errorf("%s: .github/dependabot.yml does not look for %s", file, want)
		}
	}
}
