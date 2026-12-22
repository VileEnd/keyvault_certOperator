package testutil

import (
	"regexp"
	"testing"
)

// Whole words only: saying that a certificate is soft-deleted is a diagnosis,
// not advice.
var destructiveAdvice = regexp.MustCompile(`(?i)\b(delete|purge)\b`)

// NoDestructiveAdvice fails when a message tells people to delete or purge a
// vault certificate. That takes the listener reading it down, so no text may
// name it as a way out.
func NoDestructiveAdvice(t *testing.T, message string) {
	t.Helper()
	if word := destructiveAdvice.FindString(message); word != "" {
		t.Errorf("the message says %q about a certificate a listener may be serving: %s", word, message)
	}
}
