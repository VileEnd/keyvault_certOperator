package hack_test

import (
	"os"
	"path/filepath"
	"testing"
)

// stubs writes programs that answer in place of the real ones, and returns their
// directory. Call it before t.Parallel, because nothing else runs until then. A
// process that another test starts at the same moment would hold the file open
// for writing, and running it fails with "text file busy".
func stubs(t *testing.T, programs map[string]string) string {
	t.Helper()
	// The scripts are looked at here, so that Go does not reuse a result from before
	// one of them changed.
	for _, script := range append(glob(t, "*.sh"), glob(t, "../config/azure/*")...) {
		if _, err := os.Stat(script); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	for name, program := range programs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(program), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// withStubs is an environment in which the programs in dir win over the real ones.
// Nothing else comes from the shell that runs the tests, because the scripts and the
// Makefile take settings from there.
func withStubs(dir string) []string {
	return []string{
		"PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
	}
}
