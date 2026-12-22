package hack_test

import (
	"os"
	"os/exec"
	"path"
	"path/filepath"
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
