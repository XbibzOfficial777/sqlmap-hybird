package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestWizardFillsTheMissingTarget(t *testing.T) {
	var out bytes.Buffer
	o := Defaults()
	in := strings.NewReader("http://127.0.0.1:8080/product?id=1\nn\n4\n2\nBEU\n")
	if err := o.RunWizard(in, &out); err != nil {
		t.Fatal(err)
	}
	if o.URL != "http://127.0.0.1:8080/product?id=1" {
		t.Errorf("url = %q", o.URL)
	}
	if o.Level != 4 || o.Risk != 2 || o.Technique != "BEU" {
		t.Errorf("level=%d risk=%d technique=%q", o.Level, o.Risk, o.Technique)
	}
	if !strings.Contains(out.String(), "Target URL") {
		t.Errorf("the wizard asked nothing:\n%s", out.String())
	}
}

func TestWizardKeepsDefaultsOnEmptyAnswers(t *testing.T) {
	var out bytes.Buffer
	o := Defaults()
	if err := o.RunWizard(strings.NewReader("http://127.0.0.1/x?id=1\n\n\n\n\n"), &out); err != nil {
		t.Fatal(err)
	}
	if o.Level != 1 || o.Risk != 1 || o.Technique != "BEUSTQ" {
		t.Errorf("defaults changed: %+v", o)
	}
}

func TestWizardRejectsAnEmptyTarget(t *testing.T) {
	o := Defaults()
	if err := o.RunWizard(strings.NewReader("\n"), &bytes.Buffer{}); err == nil {
		t.Fatal("a wizard without a target must fail")
	}
}

func TestWizardRejectsAnOutOfRangeLevel(t *testing.T) {
	var out bytes.Buffer
	o := Defaults()
	if err := o.RunWizard(strings.NewReader("http://127.0.0.1/x?id=1\nn\n9\n\n\n"), &out); err != nil {
		t.Fatal(err)
	}
	if o.Level != 1 {
		t.Errorf("an out-of-range answer must keep the default, got %d", o.Level)
	}
}
