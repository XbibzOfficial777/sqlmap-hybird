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
	"net/http"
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
	mux.HandleFunc("/", clean)
	addr := ":8099"
	log.Printf("vulnerable test target listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func page(title, body string) string {
	return fmt.Sprintf(`<html><head><title>%s</title></head><body>
<h1>Acme Shop</h1><div class="nav">home | products | about | login</div>
<div class="content">%s</div>
<div class="footer">(c) 2026 Acme Shop — all rights reserved</div></body></html>`, title, body)
}

func product(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		id = "1"
	}
	id = mysqlExpand(id)

	// Stacked queries: the driver executes the second statement and the app
	// renders its single-column result.
	if i := strings.Index(strings.ToUpper(id), "'; SELECT"); i >= 0 {
		rest := id[i+9:]
		rest = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "--"))
		if j := strings.Index(rest, "--"); j >= 0 {
			rest = rest[:j]
		}
		val := strings.Trim(strings.TrimSpace(rest), "'")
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

	// Error-based: a bare quote reaches the DB and blows up.
	if strings.Contains(id, "'") && !strings.Contains(strings.ToUpper(id), "UNION") &&
		!strings.Contains(strings.ToUpper(id), "AND ") && !strings.Contains(strings.ToUpper(id), "ORDER BY") {
		w.WriteHeader(500)
		fmt.Fprint(w, page("Database error",
			`<b>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''' at line 1</b>`))
		return
	}

	// Boolean-based differential.
	falseCond := strings.Contains(id, "AND 1=2") || strings.Contains(id, "AND 1=3")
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
