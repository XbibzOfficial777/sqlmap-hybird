package main

// A tiny emulated MySQL back end: enough state to make the command-execution
// engine's write → use → clean-up cycle observable. It is not a SQL engine; it
// recognises the handful of statement shapes the engine emits, which is exactly
// what a test double should do.

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
)

type backendState struct {
	mu       sync.Mutex
	udfs     map[string]string // name -> soname
	plugins  map[string]int    // path -> size
	tables   map[string][]string
	settings map[string]string
}

var backend = &backendState{
	udfs:     map[string]string{},
	plugins:  map[string]int{},
	tables:   map[string][]string{},
	settings: map[string]string{"xp_cmdshell": "0", "Ole Automation Procedures": "0"},
}

var (
	reCreateFn = regexp.MustCompile(`(?is)^CREATE\s+FUNCTION\s+(\w+)\s+RETURNS\s+\w+\s+SONAME\s+'([^']+)'$`)
	reDropFn   = regexp.MustCompile(`(?is)^DROP\s+FUNCTION\s+(?:IF\s+EXISTS\s+)?(\w+)$`)
	// The engine writes either a quoted path or CONCAT(@@plugin_dir, '/x.so');
	// both are valid MySQL, so both must be understood here.
	reDumpfile = regexp.MustCompile(`(?is)^SELECT\s+0x([0-9a-f]+)\s+INTO\s+DUMPFILE\s+(.+)$`)
	reSelectFn = regexp.MustCompile(`(?is)^SELECT\s+(\w+)\('((?:[^']|'')*)'\)$`)
	reConcat   = regexp.MustCompile(`(?is)^SELECT\s+'([^']*)'\s*\|\|\s*COALESCE\(\((.*)\),''\)\s*\|\|\s*'([^']*)'$`)
)

// pathBase returns the last element of a '/'-separated path.
func pathBase(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// expandPath resolves the right-hand side of `INTO DUMPFILE`. The engine writes
// `CONCAT(@@plugin_dir, '/xqlmap_udf.so')`, which is what MySQL accepts; the
// emulator has no server variables, so it splices the literals together and
// substitutes the one variable the plan relies on.
func expandPath(expr string) string {
	expr = strings.TrimSpace(expr)
	if strings.HasPrefix(strings.ToUpper(expr), "CONCAT(") {
		var b strings.Builder
		inQuote := false
		for i := 0; i < len(expr); i++ {
			switch c := expr[i]; {
			case c == '\'':
				inQuote = !inQuote
			case inQuote:
				b.WriteByte(c)
			}
		}
		expr = b.String()
	} else if len(expr) >= 2 && expr[0] == '\'' && expr[len(expr)-1] == '\'' {
		expr = expr[1 : len(expr)-1]
	}
	return strings.ReplaceAll(expr, "@@plugin_dir", "/usr/lib/mysql/plugin")
}

// splitSQL splits on semicolons that are not inside a quoted literal.
func splitSQL(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'':
			// a doubled quote inside a literal is an escape, not a terminator
			if inQuote && i+1 < len(s) && s[i+1] == '\'' {
				cur.WriteByte(c)
				cur.WriteByte(s[i+1])
				i++
				continue
			}
			inQuote = !inQuote
			cur.WriteByte(c)
		case c == ';' && !inQuote:
			if st := strings.TrimSpace(cur.String()); st != "" {
				out = append(out, st)
			}
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	if st := strings.TrimSpace(cur.String()); st != "" {
		out = append(out, st)
	}
	return out
}

// Exec runs one statement and returns its rendered result.
func (b *backendState) Exec(stmt string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.execLocked(stmt)
}

func (b *backendState) execLocked(stmt string) (string, error) {
	stmt = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(stmt), ";"))

	switch {
	case reCreateFn.MatchString(stmt):
		m := reCreateFn.FindStringSubmatch(stmt)
		name, soname := m[1], m[2]
		// SONAME is matched by base name: the file was written to a full path.
		_, ok := b.plugins[soname]
		if !ok {
			_, ok = b.plugins[pathBase(soname)]
		}
		if !ok {
			return "", fmt.Errorf("Can't open shared library '%s' (errno: 2)", soname)
		}
		b.udfs[name] = soname
		return "", nil

	case reDropFn.MatchString(stmt):
		b.udfs[reDropFn.FindStringSubmatch(stmt)[1]] = ""
		delete(b.udfs, reDropFn.FindStringSubmatch(stmt)[1])
		return "", nil

	case reDumpfile.MatchString(stmt):
		m := reDumpfile.FindStringSubmatch(stmt)
		path := expandPath(m[2])
		b.plugins[path] = len(m[1]) / 2
		if strings.HasSuffix(path, ".so") {
			// the file name is what CREATE FUNCTION SONAME refers to
			parts := strings.Split(path, "/")
			b.plugins[parts[len(parts)-1]] = len(m[1]) / 2
		}
		return fmt.Sprintf("%d bytes written to %s", len(m[1])/2, path), nil

	case strings.HasPrefix(strings.ToUpper(stmt), "SELECT @@PLUGIN_DIR"):
		return "/usr/lib/mysql/plugin | NULL | app@localhost", nil

	case reSelectFn.MatchString(stmt):
		m := reSelectFn.FindStringSubmatch(stmt)
		fn := strings.ToLower(m[1])
		arg := strings.ReplaceAll(m[2], "''", "'")
		if fn == "sys_eval" || fn == "sys_exec" {
			if _, ok := b.udfs[m[1]]; !ok {
				return "", fmt.Errorf("FUNCTION %s does not exist", m[1])
			}
			return sysEval(arg), nil
		}
		return "", fmt.Errorf("FUNCTION %s does not exist", m[1])

	case strings.HasPrefix(strings.ToUpper(stmt), "CREATE TABLE"):
		name := "xqlmap_out"
		b.tables[name] = []string{}
		return "", nil

	case strings.HasPrefix(strings.ToUpper(stmt), "DROP TABLE"):
		for k := range b.tables {
			delete(b.tables, k)
		}
		return "", nil

	case reConcat.MatchString(stmt):
		// `SELECT 'a'||COALESCE((<expr>),'')||'b'` — evaluate the inner statement
		// and concatenate, which is what MySQL does for a stitched result.
		m := reConcat.FindStringSubmatch(stmt)
		inner, err := b.execLocked(m[2])
		if err != nil {
			return "", err
		}
		return m[1] + inner + m[3], nil

	case strings.HasPrefix(strings.ToUpper(stmt), "SELECT "):
		// a plain projection: return its literal, stripping quotes
		v := strings.TrimSpace(stmt[7:])
		if strings.HasPrefix(v, "'") {
			return strings.Trim(strings.TrimSuffix(v, "'"), "'"), nil
		}
		return v, nil
	}
	return "", nil
}
