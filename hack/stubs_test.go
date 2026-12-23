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
	dir := t.TempDir()
	for name, program := range programs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(program), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// withStubs is the environment in which the programs in dir win over the real ones.
func withStubs(dir string) []string {
	return append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}
