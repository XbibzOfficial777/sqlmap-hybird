package cli

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The check must always answer with a sentence and never hang; a sandbox without
// network is a valid outcome.
func TestCheckInternetAlwaysAnswers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	msg, ok := CheckInternet(ctx)
	if strings.TrimSpace(msg) == "" {
		t.Fatal("empty explanation")
	}
	if !ok && !strings.Contains(msg, "no outbound") {
		t.Errorf("a failed check must explain itself: %q", msg)
	}
}
