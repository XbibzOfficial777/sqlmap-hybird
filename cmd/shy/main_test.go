package main

import (
	"strings"
	"testing"
)

// The presets are the whole point of shy, so they are pinned by tests: a bare
// URL must become a full scan, an enumeration flag must switch the preset, and
// --quick must strip the expensive stages.
func TestBuildArgsPresets(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "bare url",
			in:   []string{"https://t/?id=1"},
			want: []string{"--auto", "--batch", "--level", "2", "--risk", "2", "--escalate", "2", "-u", "https://t/?id=1"},
		},
		{
			name: "enumeration switches preset",
			in:   []string{"https://t/?id=1", "--dbs"},
			want: []string{"--batch", "--level", "2", "--risk", "2", "--dbs", "-u", "https://t/?id=1"},
		},
		{
			name: "quick",
			in:   []string{"--quick", "-u", "https://t/?id=1"},
			want: []string{"--batch", "--level", "1", "--risk", "1", "--technique", "B", "-u", "https://t/?id=1"},
		},
		{
			name: "flags are never swallowed",
			in:   []string{"-u", "https://t/?id=1", "--tamper=struct:spaces", "--threads=4"},
			want: []string{"--auto", "--batch", "--level", "2", "--risk", "2", "--escalate", "2", "-u", "https://t/?id=1", "--tamper=struct:spaces", "--threads=4"},
		},
	}
	for _, c := range cases {
		got := buildArgs(c.in)
		if strings.Join(got, " ") != strings.Join(c.want, " ") {
			t.Errorf("%s:\n got %v\nwant %v", c.name, got, c.want)
		}
	}
}

// shy must not add capability: an os-command request needs the acknowledgement
// and shy passes the flags through unchanged so the engine can enforce it.
func TestBuildArgsForwardsOSFlagsVerbatim(t *testing.T) {
	got := strings.Join(buildArgs([]string{"-u", "https://t/?id=1", "--os-cmd=id"}), " ")
	if !strings.Contains(got, "--os-cmd=id") {
		t.Fatal("--os-cmd was dropped")
	}
	if strings.Contains(got, "--i-am-authorized") {
		t.Fatal("shy must never add the acknowledgement on the user's behalf")
	}
}

// F-12: an explicit --risk/--level must beat the preset. A user who copied
// `--risk=1` from an audit brief must not silently get risk 2.
func TestExplicitFlagsBeatThePreset(t *testing.T) {
	got := strings.Join(buildArgs([]string{"-u", "https://t/?id=1", "--risk=1", "--level=1"}), " ")
	if strings.Contains(got, "--risk 2") || strings.Contains(got, "--level 2") {
		t.Fatalf("preset overrode the explicit flags: %s", got)
	}
	if !strings.Contains(got, "--risk=1") || !strings.Contains(got, "--level=1") {
		t.Fatalf("explicit flags were dropped: %s", got)
	}
}
