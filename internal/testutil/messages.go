package testutil

import (
	"regexp"
	"testing"
)

// Whole words only: saying that a certificate is soft-deleted is a diagnosis,
// not advice.
var (
	destructiveAdvice = regexp.MustCompile(`(?i)\b(delete|purge)\b`)
	warnsAgainstIt    = regexp.MustCompile(`(?i)\bdo not (delete|purge)\b`)
)

// NoDestructiveAdvice fails when a message tells people to delete or purge a
// vault certificate. That takes the listener reading it down, so no text may
// name it as a way out. A text may warn against it.
func NoDestructiveAdvice(t *testing.T, message string) {
	t.Helper()
	if word := destructiveWord(message); word != "" {
		t.Errorf("the message says %q about a certificate a listener may be serving: %s", word, message)
	}
}

func destructiveWord(message string) string {
	return destructiveAdvice.FindString(warnsAgainstIt.ReplaceAllString(message, ""))
}
