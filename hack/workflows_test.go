package hack_test

import (
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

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
		var workflow struct {
			Permissions map[string]string `json:"permissions"`
		}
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
