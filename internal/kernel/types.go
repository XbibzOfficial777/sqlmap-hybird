package kernel

import (
	"fmt"
	"strings"
)

// Types shared by the cgo binding and the no-cgo stub. They live in their own
// file so the degraded build (CGO_ENABLED=0) compiles: previously these were
// declared inside bind.go, which is not built without cgo, and `make portable`
// failed.
//
// Keep them in sync with the JSON the kernel emits (see kernel/src/os.rs).

// OsStep is one statement of a command-execution plan.
type OsStep struct {
	Intent string  `json:"intent"`
	SQL    string  `json:"sql"`
	Undo   *string `json:"undo"`
	Probe  bool    `json:"probe"`
}

// Readback carries the markers a stitched channel wraps results in.
type Readback struct {
	Prefix string `json:"prefix"`
	Suffix string `json:"suffix"`
}

// OsPlan is the kernel's answer to "how would this dialect run a command".
type OsPlan struct {
	DBMS         string    `json:"dbms"`
	Readback     *Readback `json:"readback"`
	Channel      string    `json:"channel"`
	Unsupported  *string   `json:"unsupported"`
	Steps        []OsStep  `json:"steps"`
	ExecTemplate *string   `json:"exec_template"`
	Caveats      []string  `json:"caveats"`
}

// OsCapability reports whether a dialect has a documented primitive.
type OsCapability struct {
	DBMS      string  `json:"dbms"`
	Channel   string  `json:"channel"`
	Supported bool    `json:"supported"`
	Reason    *string `json:"reason"`
}

// RenderOsPlan renders a plan the same way the kernel does, for the Go side's
// narrowed variants. Kept in one place so the two never drift.
func RenderOsPlan(p *OsPlan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "-- os plan for %s (%s)\n", p.DBMS, p.Channel)
	if p.Unsupported != nil {
		fmt.Fprintf(&b, "-- UNSUPPORTED: %s\n", *p.Unsupported)
		return b.String()
	}
	for i, s := range p.Steps {
		fmt.Fprintf(&b, "-- %d. %s\n%s%s\n", i+1, s.Intent, s.SQL, Term(s.SQL))
		if s.Undo != nil {
			fmt.Fprintf(&b, "-- undo: %s%s\n", *s.Undo, Term(*s.Undo))
		}
	}
	if p.ExecTemplate != nil {
		fmt.Fprintf(&b, "-- run: %s\n", *p.ExecTemplate)
	}
	for _, c := range p.Caveats {
		fmt.Fprintf(&b, "-- caveat: %s\n", c)
	}
	return b.String()
}

func Term(s string) string {
	if strings.HasSuffix(s, ";") {
		return ""
	}
	return ";"
}
