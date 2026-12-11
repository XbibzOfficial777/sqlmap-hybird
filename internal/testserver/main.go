// Command testserver is a deliberately vulnerable local target used by the
// integration tests. It emulates a MySQL-backed product page with four classic
// injection behaviours:
//
//	?  product?id=1
//	   AND 1=1      -> normal page (3 rows)
//	   AND 1=2      -> empty page
//	   '            -> MySQL syntax error text
//	   UNION SELECT -> marker reflected when the column count is 3
//	   SLEEP(n)     -> response delayed by n seconds
//
// Never run this on a public interface: it exists to verify the engine.
package main

import (
	"fmt"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// MySQL treats /*!50000KEYWORD*/ as an *executable* comment: the contents are
// part of the statement. Emulating that here lets the inline-query engine be
// tested for real instead of being taken on trust.
var (
	reVersioned = regexp.MustCompile(`/\*!\d*([^*]*?)\*/`)
	reBlockCmt  = regexp.MustCompile(`/\*[^*]*\*/`)
)

func mysqlExpand(in string) string {
	out := reVersioned.ReplaceAllString(in, "$1 ")
	return reBlockCmt.ReplaceAllString(out, " ")
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/product", product)
	mux.HandleFunc("/clean", clean)
	mux.HandleFunc("/broken", broken)
	mux.HandleFunc("/", clean)
	// Port 0 is rejected: the integration tests poll a fixed address, so the
	// test needs a predictable port. TEST_TARGET_ADDR overrides it when 8099 is
	// taken (parallel jobs on the same runner).
	addr := os.Getenv("TEST_TARGET_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8099"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("test target cannot listen on %s: %v", addr, err)
	}
	log.Printf("vulnerable test target listening on %s", ln.Addr())
	log.Fatal(http.Serve(ln, mux))
}

func page(title, body string) string {
	return fmt.Sprintf(`<html><head><title>%s</title></head><body>
<h1>Acme Shop</h1><div class="nav">home | products | about | login</div>
<div class="content">%s</div>
<div class="footer">(c) 2026 Acme Shop — all rights reserved</div></body></html>`, title, body)
}

// jitter adds the small, random latency real HTTP back ends have. Without it a
// detection test passes on a fast laptop and flakes on a shared CI runner.
func jitter() {
	if v := os.Getenv("TEST_TARGET_JITTER_MS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			time.Sleep(time.Duration(rand.Intn(n)) * time.Millisecond)
		}
	}
}

func product(w http.ResponseWriter, r *http.Request) {
	jitter()
	id := r.URL.Query().Get("id")
	if id == "" {
		id = "1"
	}
	id = mysqlExpand(id)

	// Stacked queries: the driver executes every statement after the first and
	// the app renders the last single-column result. That is enough for the
	// command-execution engine to register a UDF, use it and drop it again.
	if i := strings.Index(strings.ToUpper(id), "'; "); i >= 0 {
		rest := id[i+3:]
		rest = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "--"))
		if j := strings.Index(rest, "--"); j >= 0 {
			rest = rest[:j]
		}
		// split on unquoted semicolons
		var out []string
		for _, stmt := range splitSQL(rest) {
			v, err := backend.Exec(stmt)
			if err != nil {
				w.WriteHeader(500)
				fmt.Fprint(w, page("Database error", "<b>"+err.Error()+"</b>"))
				return
			}
			out = append(out, v)
		}
		val := ""
		if len(out) > 0 {
			val = out[len(out)-1]
		}
		if strings.Contains(strings.ToUpper(val), "SLEEP") {
			time.Sleep(3 * time.Second)
			val = ""
		}
		fmt.Fprint(w, page("Products", fmt.Sprintf(`<ul><li>Widget A — $9</li></ul><!-- stacked:%s -->`, val)))
		return
	}
	// --- emulated back end -------------------------------------------------
	if strings.Contains(strings.ToLower(id), "sleep(") {
		n := 3
		if i := strings.Index(strings.ToLower(id), "sleep("); i >= 0 {
			rest := id[i+6:]
			if j := strings.Index(rest, ")"); j > 0 {
				if v, err := strconv.Atoi(strings.TrimSpace(rest[:j])); err == nil {
					n = v
				}
			}
		}
		if n > 10 {
			n = 10
		}
		time.Sleep(time.Duration(n) * time.Second)
	}

	// Blind extraction: emulate MySQL's ASCII(SUBSTRING((<select>),i,1)) so the
	// interactive shell can be exercised against a real behaviour.
	if i := strings.Index(strings.ToUpper(id), "ASCII(SUBSTRING("); i >= 0 {
		if body := blindEval(id[i:]); body != "" {
			fmt.Fprint(w, page("Products", body))
			return
		}
		// Debuggable: an unparseable oracle payload is a test-target bug, not a
		// silently "false" answer.
		log.Printf("blindEval could not parse: %q", id[i:])
	}

	// Error-based: a bare quote reaches the DB and blows up.
	if strings.Contains(id, "'") && !strings.Contains(strings.ToUpper(id), "UNION") &&
		!strings.Contains(strings.ToUpper(id), "AND ") && !strings.Contains(strings.ToUpper(id), "ORDER BY") {
		w.WriteHeader(500)
		fmt.Fprint(w, page("Database error",
			`<b>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''' at line 1</b>`))
		return
	}

	// Boolean-based differential.
	// Parenthesised predicates count too: extraction wraps every condition
	// (`AND (1=2)`), and a target that only understood the bare form left the
	// oracle answering "true" forever — which is how a dump silently came back
	// empty instead of failing.
	falseCond := strings.Contains(id, "AND 1=2") || strings.Contains(id, "AND 1=3") ||
		strings.Contains(id, "AND (1=2)") || strings.Contains(id, "AND (1=3)")
	if falseCond {
		fmt.Fprint(w, page("Products", `<p>No products found.</p>`))
		return
	}

	// ORDER BY column probing: 1..3 fine, 4+ errors.
	if i := strings.Index(strings.ToUpper(id), "ORDER BY "); i >= 0 {
		numStr := strings.TrimSpace(id[i+9:])
		numStr = strings.TrimRight(numStr, "- ")
		if strings.HasPrefix(numStr, "4") || strings.HasPrefix(numStr, "5") {
			w.WriteHeader(500)
			fmt.Fprint(w, page("Database error", `<b>Unknown column '4' in 'order clause'</b>`))
			return
		}
	}

	// UNION with a marker: only 3 columns accepted.
	if i := strings.Index(strings.ToUpper(id), "UNION SELECT"); i >= 0 {
		sel := id[i+12:]
		if j := strings.Index(sel, "--"); j >= 0 {
			sel = sel[:j]
		}
		parts := strings.Split(sel, ",")
		if len(parts) != 3 {
			w.WriteHeader(500)
			fmt.Fprint(w, page("Database error", `<b>The used SELECT statements have a different number of columns</b>`))
			return
		}
		marker := ""
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if strings.HasPrefix(p, "'") {
				marker = strings.Trim(p, "'")
			}
		}
		fmt.Fprint(w, page("Products", fmt.Sprintf(`<p>~%s~</p>`, marker)))
		return
	}

	// Normal listing.
	rows := []string{"Widget A — $9", "Widget B — $19", "Widget C — $29"}
	fmt.Fprint(w, page("Products", "<ul><li>"+strings.Join(rows, "</li><li>")+"</li></ul>"))
}

// clean is a page with no injectable behaviour (false-positive control).
func clean(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, page("Welcome", `<p>Nothing to see here.</p>`))
}

// broken always answers 500, including to its own unmodified request: the
// baseline itself is a failure page, so any verdict about it is a guess.
func broken(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(500)
	fmt.Fprint(w, page("Internal server error", `<h2>500</h2>`))
}

// The os-engine's command execution goes through the classic MySQL UDF shape:
// ASCII(SUBSTRING((SELECT sys_eval('cmd')),i,1)). Emulating sys_eval here lets
// the write → execute → cleanup cycle be tested for real.
var reSysEval = regexp.MustCompile(`(?i)sys_eval\('((?:[^']|'')*)'\)`)

func sysEval(cmd string) string {
	cmd = strings.ReplaceAll(cmd, "''", "'")
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return ""
	}
	switch fields[0] {
	case "id":
		return "uid=33(www-data) gid=33(www-data)"
	case "uname":
		return "Linux acme-web-01 6.1.0"
	case "whoami":
		return "www-data"
	case "echo":
		return strings.Join(fields[1:], " ")
	}
	return "sh: " + fields[0] + ": not found"
}

// reBlind matches the shell's oracle payload:
//
//	ASCII(SUBSTRING((<expr>),<pos>,1)) <= <code>
var reBlind = regexp.MustCompile(`(?i)ASCII\(SUBSTRING\(((.+)),(\d+),(\d+)\)\)\s*(<=|=|>=|<|>)\s*(\d+)`)

// oraclePage renders the target's real page for a boolean question: one product
// when the predicate holds, an empty list when it does not. Both responses are
// the same shape, so the scanner has to compare bodies, not just lengths.
func oraclePage(hit bool) string {
	if !hit {
		return `<p>No products found.</p>`
	}
	return `<table class="products"><tr><td>Widget</td><td>9.99</td></tr></table>`
}

// blindEval answers the shell's boolean question against an in-memory table so
// the interactive console can be tested against real behaviour.
func blindEval(cond string) string {
	m := reBlind.FindStringSubmatch(cond)
	if len(m) != 7 {
		return ""
	}
	// m[2] = inner expression, m[3] = start, m[4] = length, m[5] = operator,
	// m[6] = code. The operator matters: a target that answers "<=" but not "="
	// silently loses the final equality step of every bisection.
	inner, posStr, lenStr, opStr, codeStr := m[2], m[3], m[4], m[5], m[6]
	var pos, ln, code int
	if _, err := fmt.Sscanf(posStr, "%d", &pos); err != nil {
		return ""
	}
	if _, err := fmt.Sscanf(lenStr, "%d", &ln); err != nil || ln < 1 {
		ln = 1
	}
	if _, err := fmt.Sscanf(codeStr, "%d", &code); err != nil {
		return ""
	}
	val := evalScalar(sysEvalExpanded(inner))
	if pos < 1 || pos > len(val) {
		return oraclePage(false)
	}
	got := int(val[pos-1])
	hit := false
	switch opStr {
	case "<=":
		hit = got <= code
	case "<":
		hit = got < code
	case ">=":
		hit = got >= code
	case ">":
		hit = got > code
	case "=":
		hit = got == code
	}
	return oraclePage(hit)
}

// sysEvalExpanded replaces a sys_eval('...') call with its output, so the
// oracle sees the command's result exactly as a real UDF would return it.
func sysEvalExpanded(expr string) string {
	if m := reSysEval.FindStringSubmatch(expr); len(m) == 2 {
		return "'" + strings.ReplaceAll(sysEval(m[1]), "'", "''") + "'"
	}
	return expr
}

// evalScalar understands the shapes the shell sends:
//
//	'literal'                      → the literal itself
//	SELECT 'literal'               → the literal
//	SELECT <col> FROM <t> ...      → a canned value per column name
//
// It must never fall back to returning the raw expression: that would make every
// oracle question answer "true" and silently corrupt extraction.
func evalScalar(expr string) string {
	e := strings.TrimSpace(expr)
	// strip the single wrapper parenthesis the caller added
	if strings.HasPrefix(e, "(") && strings.HasSuffix(e, ")") && balanced(e[1:len(e)-1]) {
		e = strings.TrimSpace(e[1 : len(e)-1])
	}
	if v, ok := metadataScalar(e); ok {
		return v
	}
	// A bare function call is a scalar too: `database()`, `version()`, `user()`.
	// Without this the fixture answered "" and every metadata query it built came
	// out as WHERE table_schema='' — the failure looked like a missing table.
	if isFunctionCall(e) {
		switch strings.ToUpper(strings.TrimSpace(e)) {
		case "DATABASE()", "CURRENT_DATABASE()":
			return "shop"
		case "VERSION()", "SQLITE_VERSION()":
			return "8.0.36-xqlmap"
		case "USER()", "CURRENT_USER()":
			return "app@localhost"
		}
		return ""
	}
	if strings.HasPrefix(strings.ToUpper(e), "SELECT ") {
		inner := strings.TrimSpace(e[7:])
		if isFunctionCall(inner) {
			return evalScalar(inner)
		}
		if v, ok := metadataScalar(inner); ok {
			return v
		}
		// CONCAT(...) first: it contains no " FROM ", so the column branch below
		// would never be reached for a dump row.
		if row, ok := concatFields(inner); ok {
			return row
		}
		if row, ok := concatFields(inner); ok {
			return row
		}
		if i := strings.Index(strings.ToUpper(inner), " FROM "); i > 0 {
			// Backticks are MySQL identifier quotes, not string quotes: trimming
			// them made `id` indistinguishable from 'id' and lookup fail.
			raw := strings.TrimSpace(inner[:i])
			if len(raw) >= 2 && (raw[0] == '\'' || raw[0] == '"' || raw[0] == '[') {
				raw = strings.Trim(raw, "'\"[]")
			}
			col := strings.ReplaceAll(raw, "`", "")
			switch strings.ToUpper(col) {
			case "CURRENT_DATABASE", "DATABASE()", "DB_NAME()":
				return "shop"
			case "VERSION", "VERSION()":
				return "8.0.36-xqlmap"
			case "USER", "CURRENT_USER":
				return "app@localhost"
			case "TABLE_NAME", "NAME", "TABLENAME":
				return "users"
			case "COLUMN_NAME", "COLNAME":
				return "password"
			}
			return col
		}
		e = inner
	}
	// a plain string literal
	if len(e) >= 2 && e[0] == '\'' && e[len(e)-1] == '\'' {
		return e[1 : len(e)-1]
	}
	if i := strings.Index(e, "'"); i > 0 {
		if j := strings.Index(e[i+1:], "'"); j >= 0 {
			return e[i+1 : i+1+j]
		}
	}
	if e == "" {
		return "\x00"
	}
	return ""
}

// metadataScalar answers the enumeration queries the engine actually sends, so
// the dump path is exercised end to end instead of being mocked. The table below
// mirrors the fixture the emulator claims to be: a `shop` database with `users`
// and `products`.
//
// An unrecognised statement returns ("", false): inventing an answer would make
// every oracle question "true" and corrupt extraction silently.
func metadataScalar(expr string) (string, bool) {
	e := strings.TrimSpace(expr)
	up := strings.ToUpper(e)
	switch {
	case strings.Contains(up, "INFORMATION_SCHEMA.TABLES"):
		return "users,products,secrets", true
	case strings.Contains(up, "INFORMATION_SCHEMA.COLUMNS"):
		// Which table is being asked about matters: answering "users" for every
		// table hides exactly the bug where a dump reads the wrong table.
		switch tableInWhere(up) {
		case "secrets":
			return "id,token", true
		case "", "users":
			return "id,username,password,email", true
		}
		return "", true
	case strings.Contains(up, "INFORMATION_SCHEMA.SCHEMATA"), strings.Contains(up, "GROUP_CONCAT(SCHEMA_NAME"):
		return "shop,information_schema", true
	case strings.HasPrefix(up, "SELECT COUNT(*)"):
		return "3", true
	}
	return "", false
}

// matchingParen returns the index of the parenthesis that closes the one just
// before the string, or -1.
func matchingParen(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

// tableInWhere pulls the table name out of `... table_name='x'`.
func tableInWhere(up string) string {
	i := strings.Index(up, "TABLE_NAME='")
	if i < 0 {
		return ""
	}
	rest := up[i+len("TABLE_NAME='"):]
	if j := strings.Index(rest, "'"); j >= 0 {
		return strings.ToLower(rest[:j])
	}
	return ""
}

// isFunctionCall reports whether the expression is a bare SQL function call.
func isFunctionCall(e string) bool {
	e = strings.TrimSpace(e)
	i := strings.Index(e, "(")
	return i > 0 && strings.HasSuffix(e, ")") && !strings.ContainsAny(e[:i], " '\"`")
}

// concatFields answers the dump shape `CONCAT(IFNULL(`a`,”),0x7e,IFNULL(`b`,”))`,
// which is how one row is extracted as a single value.
func concatFields(inner string) (string, bool) {
	up := strings.ToUpper(inner)
	i := strings.Index(up, "CONCAT(")
	if i < 0 {
		return "", false
	}
	rest := inner[i+len("CONCAT("):]
	// Cut at the paren that closes CONCAT, not at the last one on the line: the
	// expression is wrapped in SUBSTRING(...) and ends with several.
	if j := matchingParen(rest); j > 0 {
		rest = rest[:j]
	}
	src := fixtureRows
	if strings.Contains(up, "SECRETS") {
		src = fixtureTemp
	}
	var cols []string
	for _, piece := range strings.Split(rest, ",0x7e,") {
		piece = strings.TrimSpace(piece)
		if strings.HasPrefix(strings.ToUpper(piece), "IFNULL(") {
			piece = piece[len("IFNULL("):]
			if j := strings.Index(piece, ","); j > 0 {
				piece = piece[:j]
			}
		}
		for _, q := range []string{"`", "'", `"`, "[", "]"} {
			piece = strings.ReplaceAll(piece, q, "")
		}
		cols = append(cols, strings.TrimSpace(piece))
	}
	// OFFSET is how a dump walks the table: ignoring it repeats row 0 forever.
	off := 0
	if m := reOffset.FindStringSubmatch(up); len(m) == 2 {
		fmt.Sscanf(m[1], "%d", &off)
	}
	// A known table that has run out of rows answers "" (end of dump); an unknown
	// column is a fixture bug and must stay loud.
	return rowFor(src, cols, off)
}

// rowFor renders one fixture row in column order.
func rowFor(rows []map[string]string, cols []string, offset int) (string, bool) {
	if offset < 0 {
		offset = 0
	}
	if offset >= len(rows) {
		return "", true
	}
	row := rows[offset]
	out := make([]string, 0, len(cols))
	for _, c := range cols {
		v, ok := row[strings.ToLower(c)]
		if !ok {
			log.Printf("fixture has no column %q", c)
			return "", false
		}
		out = append(out, v)
	}
	return strings.Join(out, "~"), true
}

// fixtureRows is the `users` table the emulator claims to have. Two rows, so a
// dump that ignores OFFSET or stops after one row is visible immediately.
// fixtureTemp is the single-row `secrets` table: one 96-character token, so a
// 64-byte cap on extracted values is impossible to miss.
var fixtureTemp = []map[string]string{
	{"id": "7", "token": strings.Repeat("0123456789abcdef", 6)},
}

var fixtureRows = []map[string]string{
	{"id": "1", "username": "admin", "password": "5f4dcc3b5aa765d61d8327deb882cf99", "email": "admin@acme.test"},
	{"id": "2", "username": "alice", "password": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae", "email": "alice@acme.test"},
}

var reOffset = regexp.MustCompile(`(?i)OFFSET\s+(\d+)`)

func balanced(s string) bool {
	depth := 0
	for _, c := range s {
		switch c {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}
