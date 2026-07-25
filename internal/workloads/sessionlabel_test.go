package workloads

import (
	"regexp"
	"strings"
	"testing"
)

// k8s label value: [a-z0-9A-Z] separated by -_. , max 63 chars. Our labels are
// lowercase base32 with an "s-" prefix, so this is the effective validity check.
var labelRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

func TestSessionLabelValidAndCollisionResistant(t *testing.T) {
	cases := []string{
		"1719000000.123456",              // Slack thread ts (dot)
		"conn-abc123:my-session",         // connector key (colon — was invalid before)
		"spaces and Ünïcödé 🎉",           // junk / unicode
		strings.Repeat("a", 200) + ":x1", // very long, prefix-shared with the next
		strings.Repeat("a", 200) + ":x2",
		"",
	}
	seen := map[string]string{}
	for _, in := range cases {
		got := SessionLabel(in)
		if len(got) > 63 {
			t.Errorf("label for %q too long: %d", in, len(got))
		}
		if !labelRE.MatchString(got) {
			t.Errorf("label for %q is not a valid k8s label value: %q", in, got)
		}
		if prev, ok := seen[got]; ok {
			t.Errorf("collision: %q and %q both → %q", prev, in, got)
		}
		seen[got] = in
	}

	// Deterministic — create and lookup must agree.
	if SessionLabel("conn:sess") != SessionLabel("conn:sess") {
		t.Fatal("SessionLabel is not deterministic")
	}
	// The two 200-char prefix-sharing ids (differ only in the last char) must NOT
	// collide — the pre-fix truncation bug would have mapped both to the same 63.
	if SessionLabel(strings.Repeat("a", 200)+":x1") == SessionLabel(strings.Repeat("a", 200)+":x2") {
		t.Fatal("long shared-prefix session ids collided")
	}
}
