package cli

import (
	"os"
	"testing"
)

func TestParseBasic(t *testing.T) {
	o, err := Parse([]string{"-u", "http://t.test/a.php?id=1", "--batch", "--level", "3"})
	if err != nil {
		t.Fatal(err)
	}
	if o.URL != "http://t.test/a.php?id=1" || !o.Batch || o.Level != 3 {
		t.Fatalf("unexpected: %+v", o)
	}
}

func TestParseInlineValues(t *testing.T) {
	o, err := Parse([]string{"--url=http://x.test/?a=1", "--threads=32", "--tamper=space2comment,randomcase"})
	if err != nil {
		t.Fatal(err)
	}
	if o.URL != "http://x.test/?a=1" || o.Threads != 32 {
		t.Fatalf("inline values not parsed: %+v", o)
	}
	if len(o.Tamper) != 2 || o.Tamper[1] != "randomcase" {
		t.Fatalf("tamper list wrong: %v", o.Tamper)
	}
}

func TestParseHeadersRepeatable(t *testing.T) {
	o, err := Parse([]string{"-u", "http://x.test/?a=1", "-H", "X-A: 1", "-H", "X-B: 2"})
	if err != nil {
		t.Fatal(err)
	}
	if o.Headers["X-A"] != "1" || o.Headers["X-B"] != "2" {
		t.Fatalf("headers not merged: %v", o.Headers)
	}
}

func TestDataImpliesPost(t *testing.T) {
	o, err := Parse([]string{"-u", "http://x.test/p", "--data", "id=1&name=a"})
	if err != nil {
		t.Fatal(err)
	}
	if o.Method != "POST" {
		t.Fatalf("method should flip to POST, got %s", o.Method)
	}
}

func TestUnknownFlagFails(t *testing.T) {
	if _, err := Parse([]string{"--nope"}); err == nil {
		t.Fatal("expected an error for an unknown flag")
	}
}

func TestRangeValidation(t *testing.T) {
	if _, err := Parse([]string{"-u", "http://x.test/?a=1", "--level", "9"}); err == nil {
		t.Fatal("level 9 should be rejected")
	}
	if _, err := Parse([]string{"-u", "http://x.test/?a=1", "--technique", "Z"}); err == nil {
		t.Fatal("bad technique should be rejected")
	}
}

func TestAutoImpliesBatchAndSpider(t *testing.T) {
	o, err := Parse([]string{"-u", "http://x.test/?a=1", "--auto"})
	if err != nil {
		t.Fatal(err)
	}
	if !o.Batch || !o.Spider || !o.WAFDetect {
		t.Fatalf("--auto should enable batch/spider/waf: %+v", o)
	}
	if o.Level < 2 {
		t.Fatalf("--auto should raise level, got %d", o.Level)
	}
}

func TestNoTargetFails(t *testing.T) {
	if _, err := Parse([]string{"--batch"}); err == nil {
		t.Fatal("expected an error when no target is given")
	}
}

func TestHelpFlagShortCircuits(t *testing.T) {
	o, err := Parse([]string{"--help"})
	if err != nil {
		t.Fatal(err)
	}
	if !o.ShowHelp {
		t.Fatal("--help should set ShowHelp")
	}
	if Help() == "" {
		t.Fatal("Help() should not be empty")
	}
}

func TestPositionalTargets(t *testing.T) {
	o, err := Parse([]string{"http://a.test/?x=1", "http://b.test/?y=2"})
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Targets()) != 2 {
		t.Fatalf("expected 2 targets, got %v", o.Targets())
	}
}

func TestMain(m *testing.M) {
	os.Exit(m.Run())
}

// The acknowledgement invariant is enforced in one place, so no combination of
// flags can reach the os-engine without it.
func TestCommandExecutionRequiresAcknowledgementInBatch(t *testing.T) {
	if _, err := Parse([]string{"-u", "http://t/?id=1", "--batch", "--os-cmd=id"}); err == nil {
		t.Fatal("--batch + --os-cmd without --i-am-authorized was accepted")
	}
	if _, err := Parse([]string{"-u", "http://t/?id=1", "--batch", "--os-shell"}); err == nil {
		t.Fatal("--batch + --os-shell without --i-am-authorized was accepted")
	}
	o, err := Parse([]string{"-u", "http://t/?id=1", "--batch", "--os-cmd=id", "--i-am-authorized"})
	if err != nil || !o.Authorized {
		t.Fatalf("the acknowledged form must parse: %v", err)
	}
	// a dry run sends nothing, so it needs no acknowledgement
	if _, err := Parse([]string{"-u", "http://t/?id=1", "--batch", "--os-cmd=id", "--dry-run-os"}); err != nil {
		t.Fatalf("--dry-run-os must not require an acknowledgement: %v", err)
	}
}

// --auto is a convenience mode: it must not turn on command execution.
func TestAutoDoesNotEnableCommandExecution(t *testing.T) {
	o, err := Parse([]string{"-u", "http://t/?id=1", "--auto"})
	if err != nil {
		t.Fatal(err)
	}
	if o.OSCmd != "" || o.OSShell || o.Authorized {
		t.Fatalf("--auto enabled command execution: %+v", o)
	}
	if !o.Auto || !o.Batch || o.Level < 2 {
		t.Fatalf("--auto should still enable the full pipeline: %+v", o)
	}
}

// --os-channel must reject anything that is not a known channel.
func TestOSChannelValidation(t *testing.T) {
	if _, err := Parse([]string{"-u", "http://t/?id=1", "--os-channel=smtp"}); err == nil {
		t.Fatal("unknown channel accepted")
	}
	o, err := Parse([]string{"-u", "http://t/?id=1", "--os-channel=WEB", "--os-path=/tmp/x.php"})
	if err != nil {
		t.Fatal(err)
	}
	if o.OSChannel != "web" || o.OSPath != "/tmp/x.php" {
		t.Fatalf("channel not normalised: %+v", o)
	}
}
