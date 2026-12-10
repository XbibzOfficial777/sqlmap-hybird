package report

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// BarePayload returns the payload of a documented example, e.g.
// `sqlmap -u "http://x/?id=1" --dbs` → `--dbs`. `--google-page` and
// `--offline` both need this: the interesting part of a pasted command is the
// switch that was used against the target.
func BarePayload(example string) string {
	fields := strings.Fields(example)
	for i := 0; i < len(fields); i++ {
		tok := strings.Trim(fields[i], `"'`)
		if !strings.HasPrefix(tok, "-") || tok == "-" || tok == "--" {
			continue
		}
		// The switch that builds the request is not the interesting one: the
		// payload asked for (-u/--url, -d/--data, -p/--param ...) is.
		if takesValue[tok] || strings.Contains(tok, "=") {
			i++
			continue
		}
		if metaSwitch[tok] || strings.HasPrefix(tok, "-v") && len(tok) == 3 && tok[2] >= '0' && tok[2] <= '6' {
			continue
		}
		return tok
	}
	return ""
}

// metaSwitch lists the switches that describe the run itself, not the action.
var metaSwitch = map[string]bool{
	"--offline": true, "--batch": true, "--purge": true, "--flush-session": true,
	"--smart": true, "--wizard": true, "--cleanup": true, "--beep": true,
	"-v": true, "--verbose": true,
}

// takesValue lists the switches whose next argument is a value, not a payload.
var takesValue = map[string]bool{
	"-u": true, "--url": true, "-d": true, "--data": true, "-p": true,
	"--param": true, "-r": true, "--request-file": true, "-c": true,
	"--cookie": true, "-H": true, "--header": true, "-A": true,
	"--user-agent": true, "--level": true, "--risk": true, "-v": true,
	"--threads": true, "-T": true, "-D": true, "-C": true, "-t": true,
}

// OfflineNote is the stub a run without a target writes: `--offline` exists so a
// pentest report can be drafted from the command that *would* run.
func OfflineNote(o OfflineOpts) string {
	var b strings.Builder
	b.WriteString("offline mode: no request will be sent\n")
	if o.URL != "" {
		fmt.Fprintf(&b, "target: %s\n", o.URL)
	}
	fmt.Fprintf(&b, "method: %s\n", orDefault(o.Method, "GET"))
	if o.Payload != "" {
		fmt.Fprintf(&b, "payload: %s\n", o.Payload)
	}
	if o.Description != "" {
		fmt.Fprintf(&b, "description: %s\n", o.Description)
	}
	return b.String()
}

// OfflineOpts is what --offline records.
type OfflineOpts struct {
	URL         string
	Method      string
	Payload     string
	Description string
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// GooglePageContext extracts the search context from a saved result page: the
// dork and the result URLs. It is a parser, not a fetcher — the page is supplied,
// so --google-page does not touch the network.
type GoogleContext struct {
	Dork    string
	Results []string
}

// ParseGooglePage reads a saved Google results page (the HTML a browser saves)
// and pulls out the "q=" of the links and the result hrefs.
func ParseGooglePage(html string) GoogleContext {
	var ctx GoogleContext
	for _, m := range findAll(html, `href="/url?q=`) {
		rest := html[m+len(`href="/url?q=`):]
		if i := strings.IndexAny(rest, `&"`); i > 0 {
			u := rest[:i]
			// Google percent-encodes the query part of the URL; the scanner needs
			// it decoded or every parameter looks like a single opaque value.
			if dec, err := url.QueryUnescape(u); err == nil {
				u = dec
			}
			if u = strings.TrimSuffix(u, "/"); u != "" && !containsStr(ctx.Results, u) {
				ctx.Results = append(ctx.Results, u)
			}
		}
	}
	for _, m := range findAll(html, `name="q" value="`) {
		rest := html[m+len(`name="q" value="`):]
		if i := strings.Index(rest, `"`); i > 0 {
			ctx.Dork = rest[:i]
			break
		}
	}
	if ctx.Dork == "" {
		// Modern pages put the query in the search box as an attribute-less input.
		for _, m := range findAll(html, `value="`) {
			rest := html[m+len(`value="`):]
			if i := strings.Index(rest, `"`); i > 0 && strings.Contains(rest[:i], " inurl:") {
				ctx.Dork = rest[:i]
				break
			}
		}
	}
	return ctx
}

func findAll(s, sub string) []int {
	var out []int
	for off := 0; ; {
		i := strings.Index(s[off:], sub)
		if i < 0 {
			return out
		}
		out = append(out, off+i)
		off += i + len(sub)
	}
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// MSFPath validates --msf-path: it must be a directory that exists, because the
// value is handed to Metasploit rather than executed directly.
func MSFPath(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", nil
	}
	st, err := os.Stat(p)
	if err != nil {
		return "", fmt.Errorf("--msf-path: %w", err)
	}
	if !st.IsDir() {
		return "", fmt.Errorf("--msf-path: %s is not a directory", p)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return abs, nil
}

// ForceDNSPar declares which parameter the resolver must be forced through
// (`--force-dns=NUM`): sqlmap uses it when a DNS-exfiltration channel needs the
// query to travel inside a parameter of an out-of-band host.
func ForceDNSPar(raw, fallback string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	return raw
}
