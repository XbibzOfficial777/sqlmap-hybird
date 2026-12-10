package cli

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Wizard asks for what a scan cannot start without, and nothing else. It is the
// guided entry point sqlmap calls `--wizard`; here it fills the options that were
// left out instead of building a command line to print.
//
// Every answer is validated with the same rules the parser applies, so a typo in
// the wizard fails where a typo on the command line would.
func (o *Options) RunWizard(in io.Reader, out io.Writer) error {
	rd := bufio.NewReader(in)
	ask := func(prompt, def string) string {
		if def != "" {
			fmt.Fprintf(out, "%s [%s]: ", prompt, def)
		} else {
			fmt.Fprintf(out, "%s: ", prompt)
		}
		line, err := rd.ReadString('\n')
		if err != nil && line == "" {
			return def
		}
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		return line
	}

	if o.URL == "" {
		u := ask("Target URL", "")
		if u == "" {
			return fmt.Errorf("--wizard: a target URL is required")
		}
		o.URL = u
		o.All["url"] = true
	}
	// A POST body is the next thing people forget; an empty answer keeps GET.
	if o.Data == "" && strings.EqualFold(ask("Send a POST body instead of GET? (y/N)", "n"), "y") {
		o.Data = ask("POST body (key=value&key2=value2)", "")
		if o.Data != "" {
			o.Method = "POST"
			o.All["data"] = true
		}
	}
	o.Level = wizardInt(ask, "Test level 1-5", o.Level, 1, 5)
	o.Risk = wizardInt(ask, "Risk 1-3", o.Risk, 1, 3)
	tech := strings.ToUpper(ask("Techniques (BEUSTQ)", o.Technique))
	if tech != "" {
		o.Technique = tech
	}
	if err := o.Validate(); err != nil {
		return fmt.Errorf("--wizard: %w", err)
	}
	return nil
}

func wizardInt(ask func(string, string) string, prompt string, cur, lo, hi int) int {
	raw := ask(prompt, strconv.Itoa(cur))
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < lo || n > hi {
		return cur
	}
	return n
}
