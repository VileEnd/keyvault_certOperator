package testutil

import "testing"

func TestDestructiveWord(t *testing.T) {
	t.Parallel()
	for message, want := range map[string]string{
		"delete it":                           "delete",
		"Purge the certificate":               "Purge",
		"Do not delete it, purge it":          "purge",
		"Do not delete it":                    "",
		"the certificate may be soft-deleted": "",
	} {
		if got := destructiveWord(message); got != want {
			t.Errorf("destructiveWord(%q) = %q, want %q", message, got, want)
		}
	}
}
