//go:build cgo

// Package kernel binds the Rust xqlmap kernel to Go through cgo.
//
// ABI contract (see kernel/src/ffi.rs):
//   - every kernel call is JSON-in / JSON-out;
//   - the returned pointer is owned by Rust and MUST be released with xk_free;
//   - callbacks receive a NUL-terminated UTF-8 C string.
//
// Build: the static archive is produced by `kernel/build.sh` and placed in
// ./native/libxqlmap_kernel.a. `go:build` tags let the orchestrator still
// compile (with a pure-Go fallback) on platforms without the archive.
package kernel

/*
#cgo linux,amd64 LDFLAGS: -L${SRCDIR}/native/linux/amd64 -lxqlmap_kernel -lm -ldl -lpthread
#cgo linux,arm64 LDFLAGS: -L${SRCDIR}/native/linux/arm64 -lxqlmap_kernel -lm -ldl -lpthread
#cgo android,arm64 LDFLAGS: -L${SRCDIR}/native/android/arm64 -lxqlmap_kernel -lm -ldl
#cgo android,arm LDFLAGS: -L${SRCDIR}/native/android/arm -lxqlmap_kernel -lm -ldl
#cgo darwin,amd64 LDFLAGS: -L${SRCDIR}/native/darwin/amd64 -lxqlmap_kernel -lm -framework Security -framework CoreFoundation
#cgo darwin,arm64 LDFLAGS: -L${SRCDIR}/native/darwin/arm64 -lxqlmap_kernel -lm -framework Security -framework CoreFoundation
#cgo windows,amd64 LDFLAGS: -L${SRCDIR}/native/windows/amd64 -lxqlmap_kernel -lws2_32 -luserenv -lbcrypt -lntdll
#cgo windows,arm64 LDFLAGS: -L${SRCDIR}/native/windows/arm64 -lxqlmap_kernel -lws2_32 -luserenv -lbcrypt -lntdll
#include <stdlib.h>
#include <stdint.h>
typedef int (*xk_event_cb)(void* ud, const char* event, size_t len);
extern int xqlmapGoEvent(void* ud, char* event, size_t len);
typedef struct {
	void* events;
	void* http;
	void* ud;
} xk_ctx;

char* xk_version(void);
char* xk_selftest(void);
void  xk_free(char* p);

char* xk_tamper_list(void);
char* xk_tamper_apply(const char* json);
char* xk_tamper_escalate(xk_ctx* ctx, const char* json);
char* xk_tamper_import(const char* json);
char* xk_tamper_register(const char* json);
char* xk_tamper_custom_list(void);

char* xk_waf_fingerprint(const char* json);
char* xk_param_discover(const char* json);
char* xk_probe_matrix(const char* json);
char* xk_probe_verdict(const char* json);
char* xk_diff(const char* json);
char* xk_blind_extract(xk_ctx* ctx, const char* json);
char* xk_blind_cells(xk_ctx* ctx, const char* json);
char* xk_time_oracle(const char* json);
char* xk_sql_lex(const char* json);
char* xk_sql_parse(const char* json);
char* xk_sql_rewrite(const char* json);
char* xk_sql_payloads(const char* json);
char* xk_sql_fingerprint(const char* json);
char* xk_sql_union_align(const char* json);
char* xk_sql_metadata(const char* json);
char* xk_sql_dialects(void);
char* xk_sql_normalize_dialect(const char* json);
char* xk_sql_shell_expr(const char* json);
char* xk_os_plan(const char* json);
char* xk_os_capability(const char* json);
*/
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unsafe"
)

// Event is emitted by the kernel during long-running walks.
type Event struct {
	Type    string   `json:"type"`
	Stage   int      `json:"stage,omitempty"`
	Chain   []string `json:"chain,omitempty"`
	Payload string   `json:"payload,omitempty"`
	Raw     string   `json:"-"`
}

// ErrTrue is returned by an oracle Handler to answer "predicate is true".
// Any other non-nil error aborts the walk.
var ErrTrue = errors.New("oracle: true")

// Handler receives kernel events. Returning ErrTrue answers true for oracle
// events; any other error cancels the walk.
type Handler func(Event) error

var (
	mu       sync.Mutex
	handlers         = map[uintptr]Handler{}
	nextUD   uintptr = 1
)

// ctxID reads the handler id out of the C-allocated context block. The id is
// stored as a uint64 inside memory Rust never touches, so no Go pointer ever
// crosses the boundary (and no uintptr -> unsafe.Pointer conversion).
func ctxID(ud unsafe.Pointer) uintptr {
	return uintptr(*(*C.uint64_t)(ud))
}

//export xqlmapGoEvent
func xqlmapGoEvent(ud unsafe.Pointer, ev *C.char, n C.size_t) C.int {
	if ud == nil {
		return -1
	}
	mu.Lock()
	h := handlers[ctxID(ud)]
	mu.Unlock()
	if h == nil {
		return 0
	}
	raw := C.GoStringN(ev, C.int(n))
	var e Event
	e.Raw = raw
	_ = json.Unmarshal([]byte(raw), &e)
	switch err := h(e); {
	case err == nil:
		return 0
	case errors.Is(err, ErrTrue):
		return 1
	default:
		return -1
	}
}

//export xqlmapGoHTTP
func xqlmapGoHTTP(ud unsafe.Pointer, req *C.char, n C.size_t, out **C.char, outLen *C.size_t) C.int {
	_ = ud
	_ = C.GoStringN(req, C.int(n))
	*out = nil
	*outLen = 0
	return 1 // not wired: HTTP stays in Go by design
}

// The callbacks must be assigned to the C context explicitly: a NULL function
// pointer on the C side is an uncatchable jump to address 0, not a Go panic.
//
// newCtx allocates the C-side context: the handler id plus both callbacks.
func newCtx(id uintptr) (*C.xk_ctx, func()) {
	idp := (*C.uint64_t)(C.calloc(1, C.size_t(unsafe.Sizeof(C.uint64_t(0)))))
	*idp = C.uint64_t(id)
	ctx := (*C.xk_ctx)(C.calloc(1, C.size_t(unsafe.Sizeof(C.xk_ctx{}))))
	ctx.ud = unsafe.Pointer(idp)
	ctx.events = unsafe.Pointer(C.xqlmapGoEvent)
	ctx.http = nil
	return ctx, func() {
		C.free(unsafe.Pointer(idp))
		C.free(unsafe.Pointer(ctx))
	}
}

func register(h Handler) uintptr {
	mu.Lock()
	defer mu.Unlock()
	id := nextUD
	nextUD++
	handlers[id] = h
	return id
}

func unregister(id uintptr) {
	mu.Lock()
	delete(handlers, id)
	mu.Unlock()
}

// run performs the JSON round-trip and frees the Rust allocation.
func run(fn func(*C.char) *C.char, payload any) ([]byte, error) {
	var in *C.char
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		in = C.CString(string(b))
		defer C.free(unsafe.Pointer(in))
	}
	p := fn(in)
	if p == nil {
		return nil, errors.New("kernel returned nil")
	}
	defer C.xk_free(p)
	return []byte(C.GoString(p)), nil
}

func cstr(p *C.char) string {
	defer C.xk_free(p)
	return C.GoString(p)
}

// Version describes the linked kernel.
func Version() (map[string]any, error) {
	var m map[string]any
	err := json.Unmarshal([]byte(cstr(C.xk_version())), &m)
	return m, err
}

// SelfTest proves the FFI link is alive and returns kernel stats.
func SelfTest() (map[string]any, error) {
	var m map[string]any
	err := json.Unmarshal([]byte(cstr(C.xk_selftest())), &m)
	return m, err
}

// TamperRule is the metadata of one native rule.
type TamperRule struct {
	Name         string `json:"name"`
	Desc         string `json:"desc"`
	Strength     int    `json:"strength"`
	Precondition string `json:"precondition"`
	Ops          int    `json:"ops"`
}

// TamperList returns the native rule set.
func TamperList() ([]TamperRule, error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_tamper_list() }, nil)
	if err != nil {
		return nil, err
	}
	var v struct {
		Rules []TamperRule `json:"rules"`
	}
	return v.Rules, json.Unmarshal(b, &v)
}

// TamperApply applies an explicit chain (or a ladder stage when Chain is empty).
func TamperApply(payload string, chain []string, stage int) (string, error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_tamper_apply(in) }, map[string]any{
		"payload": payload, "chain": chain, "stage": stage,
	})
	if err != nil {
		return "", err
	}
	var v struct {
		Payload string `json:"payload"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return "", err
	}
	if v.Error != "" {
		return "", errors.New(v.Error)
	}
	return v.Payload, nil
}

// TamperEscalate walks the escalation ladder, emitting a test event per stage.
func TamperEscalate(payload string, maxStage int, h Handler) (map[string]any, error) {
	id := register(h)
	defer unregister(id)
	ctx, free := newCtx(id)
	defer free()
	b, err := run(func(in *C.char) *C.char {
		return C.xk_tamper_escalate(ctx, in)
	}, map[string]any{"payload": payload, "max_stage": maxStage})
	if err != nil {
		return nil, err
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	// the kernel reports failures in-band; never let them look like "no rows"
	if msg, ok := v["error"].(string); ok && msg != "" {
		return nil, errors.New(msg)
	}
	return v, nil
}

// TamperImport converts an original sqlmap tamper/*.py source into a rule.
func TamperImport(name, source string) (map[string]any, error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_tamper_import(in) }, map[string]any{
		"name": name, "source": source,
	})
	if err != nil {
		return nil, err
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	// the kernel reports failures in-band; never let them look like "no rows"
	if msg, ok := v["error"].(string); ok && msg != "" {
		return nil, errors.New(msg)
	}
	return v, nil
}

// Response is one HTTP response handed to the WAF engine.
type Response struct {
	URL     string            `json:"url"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

// WAFMatch is a single fingerprint hit.
type WAFMatch struct {
	Name       string   `json:"name"`
	Vendor     string   `json:"vendor"`
	Confidence int      `json:"confidence"`
	Evidence   string   `json:"evidence"`
	Bypass     []string `json:"bypass"`
	Layer      string   `json:"layer"`
}

// WAFResult is the fingerprint verdict.
type WAFResult struct {
	Detected   bool       `json:"detected"`
	WAF        *WAFMatch  `json:"waf"`
	Matches    []WAFMatch `json:"matches"`
	Signatures int        `json:"signatures"`
}

// WAFingerprint runs the passive multi-layer signature scan.
func WAFingerprint(resps []Response, minConfidence int) (*WAFResult, error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_waf_fingerprint(in) }, map[string]any{
		"responses": resps, "min_confidence": minConfidence,
	})
	if err != nil {
		return nil, err
	}
	var v WAFResult
	return &v, json.Unmarshal(b, &v)
}

// Candidate is a discovered injectable-target candidate.
type Candidate struct {
	URL      string   `json:"url"`
	Host     string   `json:"host"`
	Path     string   `json:"path"`
	Params   []string `json:"params"`
	Score    int      `json:"score"`
	Priority string   `json:"priority"`
	Reasons  []string `json:"reasons"`
}

// ParamDiscover ranks raw URLs into prioritized candidates.
func ParamDiscover(urls []string, minScore, max int) ([]Candidate, map[string]any, error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_param_discover(in) }, map[string]any{
		"urls": urls, "min_score": minScore, "max": max, "dedupe_shape": true,
	})
	if err != nil {
		return nil, nil, err
	}
	var v struct {
		Candidates []Candidate    `json:"candidates"`
		Stats      map[string]any `json:"stats"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, nil, err
	}
	return v.Candidates, v.Stats, nil
}

// ProbeMatrix builds the boundary payload matrix for a parameter.
func ProbeMatrix(param, value string) (map[string]any, error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_probe_matrix(in) }, map[string]any{
		"param": param, "param_value": value,
	})
	if err != nil {
		return nil, err
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	// the kernel reports failures in-band; never let them look like "no rows"
	if msg, ok := v["error"].(string); ok && msg != "" {
		return nil, errors.New(msg)
	}
	return v, nil
}

// ProbeVerdict scores boundary results into injectability verdicts.
func ProbeVerdict(results []map[string]any, tolerance int) (map[string]any, error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_probe_verdict(in) }, map[string]any{
		"results": results, "len_tolerance": tolerance,
	})
	if err != nil {
		return nil, err
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	// the kernel reports failures in-band; never let them look like "no rows"
	if msg, ok := v["error"].(string); ok && msg != "" {
		return nil, errors.New(msg)
	}
	return v, nil
}

// Diff compares two response bodies.
func Diff(a, b string) (map[string]any, error) {
	bts, err := run(func(in *C.char) *C.char { return C.xk_diff(in) }, map[string]any{"a": a, "b": b})
	if err != nil {
		return nil, err
	}
	var v map[string]any
	return v, json.Unmarshal(bts, &v)
}

// TimeOracle decides whether a measured delay is a real time-based injection.
func TimeOracle(baseline, delayed []float64, expectedMs float64) (map[string]any, error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_time_oracle(in) }, map[string]any{
		"baseline": baseline, "delayed": delayed, "expected_delay_ms": expectedMs,
	})
	if err != nil {
		return nil, err
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	// the kernel reports failures in-band; never let them look like "no rows"
	if msg, ok := v["error"].(string); ok && msg != "" {
		return nil, errors.New(msg)
	}
	return v, nil
}

// BlindExtract runs the native bisection extraction loop.
func BlindExtract(template string, index, maxLen int, alphabet string, h Handler) (map[string]any, error) {
	id := register(h)
	defer unregister(id)
	ctx, free := newCtx(id)
	defer free()
	b, err := run(func(in *C.char) *C.char { return C.xk_blind_extract(ctx, in) }, map[string]any{
		"template": template, "index": index, "max_len": maxLen, "alphabet": alphabet,
	})
	if err != nil {
		return nil, err
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	// the kernel reports failures in-band; never let them look like "no rows"
	if msg, ok := v["error"].(string); ok && msg != "" {
		return nil, errors.New(msg)
	}
	return v, nil
}

// CustomRule is a tamper rule registered at runtime.
type CustomRule struct {
	Name  string     `json:"name"`
	Desc  string     `json:"description"`
	Ops   [][]string `json:"ops"`
	Regex bool       `json:"regex"`
}

// TamperRegister adds imported rules to the kernel registry.
func TamperRegister(rules []CustomRule) (int, error) {
	payload := map[string]any{"rules": []map[string]any{}}
	list := make([]map[string]any, 0, len(rules))
	for _, r := range rules {
		ops := make([][2]string, 0, len(r.Ops))
		for _, o := range r.Ops {
			if len(o) != 2 {
				continue
			}
			ops = append(ops, [2]string{o[0], o[1]})
		}
		list = append(list, map[string]any{
			"name": r.Name, "description": r.Desc, "ops": ops,
			"regex": r.Regex, "precondition": "always", "strength": 5,
		})
	}
	payload["rules"] = list
	b, err := run(func(in *C.char) *C.char { return C.xk_tamper_register(in) }, payload)
	if err != nil {
		return 0, err
	}
	var v struct {
		Registered int    `json:"registered"`
		Error      string `json:"error"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return 0, err
	}
	if v.Error != "" {
		return 0, errors.New(v.Error)
	}
	return v.Registered, nil
}

// TamperCustomList returns every runtime-registered rule.
func TamperCustomList() ([]CustomRule, error) {
	p := C.xk_tamper_custom_list()
	if p == nil {
		return nil, errors.New("kernel returned nil")
	}
	defer C.xk_free(p)
	var v struct {
		Rules []CustomRule `json:"rules"`
	}
	err := json.Unmarshal([]byte(C.GoString(p)), &v)
	return v.Rules, err
}

// ---------------------------------------------------------------- SQL front end

// Token is one lexed SQL token.
type Token struct {
	Kind  string `json:"kind"`
	Text  string `json:"text"`
	Start int    `json:"start"`
	End   int    `json:"end"`
}

// LexSQL returns the token stream plus a normalized form.
func LexSQL(sql string, includeWS bool) ([]Token, string, error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_sql_lex(in) }, map[string]any{"sql": sql, "include_ws": includeWS})
	if err != nil {
		return nil, "", err
	}
	var v struct {
		Tokens     []Token `json:"tokens"`
		Normalized string  `json:"normalized"`
		Error      string  `json:"error"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, "", err
	}
	if v.Error != "" {
		return nil, "", errors.New(v.Error)
	}
	return v.Tokens, v.Normalized, nil
}

// ParsedSQL is the structural summary of a statement.
type ParsedSQL struct {
	OK         bool     `json:"ok"`
	Statement  string   `json:"statement"`
	Arity      int      `json:"arity"`
	Distinct   bool     `json:"distinct"`
	Tables     []string `json:"tables"`
	WhereCols  []string `json:"where_columns"`
	HasWhere   bool     `json:"has_where"`
	WhereDepth int      `json:"where_depth"`
	OrderBy    int      `json:"order_by"`
	Limit      string   `json:"limit"`
	Union      bool     `json:"union"`
	UnionAll   bool     `json:"union_all"`
	Normalized string   `json:"normalized"`
	Error      string   `json:"error"`
}

// ParseSQL parses a statement. A parse error is returned as (nil, nil) with the
// error text so callers can fall back to the token path.
func ParseSQL(sql string) (*ParsedSQL, error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_sql_parse(in) }, map[string]any{"sql": sql})
	if err != nil {
		return nil, err
	}
	var v ParsedSQL
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	if v.Error != "" {
		return &v, errors.New(v.Error)
	}
	return &v, nil
}

// RewriteOpts controls structural payload rewriting.
type RewriteOpts struct {
	KeywordCase      string `json:"keyword_case,omitempty"`
	CommentSpaces    bool   `json:"comment_spaces,omitempty"`
	CommentStyle     string `json:"comment_style,omitempty"`
	VersionedComment bool   `json:"versioned_comments,omitempty"`
	VersionNumber    string `json:"version_number,omitempty"`
	SplitStrings     bool   `json:"split_strings,omitempty"`
	HexStrings       bool   `json:"hex_strings,omitempty"`
	DBMS             string `json:"dbms,omitempty"`
	CollapseWS       bool   `json:"collapse_ws,omitempty"`
}

// RewriteResult is the output of a structural rewrite.
type RewriteResult struct {
	SQL               string `json:"sql"`
	Tokens            int    `json:"tokens"`
	KeywordsRewritten int    `json:"keywords_rewritten"`
	LiteralsUntouched int    `json:"literals_untouched"`
	CommentsRemoved   int    `json:"comments_removed"`
}

// RewriteSQL rewrites payload SQL without touching string literals.
func RewriteSQL(sql string, o RewriteOpts) (*RewriteResult, error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_sql_rewrite(in) }, map[string]any{"sql": sql, "opts": o})
	if err != nil {
		return nil, err
	}
	var v RewriteResult
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// GeneratedPayload is one structurally generated payload.
type GeneratedPayload struct {
	Family       string `json:"family"`
	DBMS         string `json:"dbms"`
	SQL          string `json:"sql"`
	Template     string `json:"template"`
	Risk         int    `json:"risk"`
	NeedsColumns bool   `json:"needs_columns"`
	Comment      string `json:"comment"`
}

// SQLPayloads generates the payload set for a DBMS at a risk level.
func SQLPayloads(dbms string, risk, delaySecs int) ([]GeneratedPayload, error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_sql_payloads(in) }, map[string]any{
		"dbms": dbms, "risk": risk, "delay_secs": delaySecs,
	})
	if err != nil {
		return nil, err
	}
	var v struct {
		Payloads []GeneratedPayload `json:"payloads"`
		Error    string             `json:"error"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	if v.Error != "" {
		return nil, errors.New(v.Error)
	}
	return v.Payloads, nil
}

// FingerprintDBMS identifies the back end from free text (banner or error).
func FingerprintDBMS(text string) (dbms, version string, found bool, err error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_sql_fingerprint(in) }, map[string]any{"text": text})
	if err != nil {
		return "", "", false, err
	}
	var v struct {
		Found   bool   `json:"found"`
		DBMS    string `json:"dbms"`
		Version string `json:"version"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return "", "", false, err
	}
	if v.Error != "" {
		return "", "", false, errors.New(v.Error)
	}
	return v.DBMS, v.Version, v.Found, nil
}

// UnionAlign builds the ORDER BY ladder and a UNION column list.
func UnionAlign(maxCols, markerCol int, marker string) (ladder []string, nulls string, err error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_sql_union_align(in) }, map[string]any{
		"max_columns": maxCols, "marker_col": markerCol, "marker": marker,
	})
	if err != nil {
		return nil, "", err
	}
	var v struct {
		Ladder []string `json:"order_by_ladder"`
		Nulls  string   `json:"union_nulls"`
		Error  string   `json:"error"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, "", err
	}
	if v.Error != "" {
		return nil, "", errors.New(v.Error)
	}
	return v.Ladder, v.Nulls, nil
}

// MetadataQuery builds a dialect-correct enumeration query.
func MetadataQuery(kind, dbms, scope, table string) (string, error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_sql_metadata(in) }, map[string]any{
		"kind": kind, "dbms": dbms, "scope": scope, "table": table,
	})
	if err != nil {
		return "", err
	}
	var v struct {
		Query string `json:"query"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return "", err
	}
	if v.Error != "" {
		return "", errors.New(v.Error)
	}
	return v.Query, nil
}

// Dialect describes one supported DBMS family.
type Dialect struct {
	Name           string `json:"name"`
	Comment        string `json:"comment"`
	HasDelay       bool   `json:"has_delay"`
	VersionQuery   bool   `json:"version_query"`
	DatabasesQuery bool   `json:"databases_query"`
	TablesQuery    bool   `json:"tables_query"`
	ColumnsQuery   bool   `json:"columns_query"`
}

// Dialects lists every dialect with first-class support.
func Dialects() ([]Dialect, error) {
	p := C.xk_sql_dialects()
	if p == nil {
		return nil, errors.New("kernel returned nil")
	}
	defer C.xk_free(p)
	var v struct {
		Dialects []Dialect `json:"dialects"`
	}
	err := json.Unmarshal([]byte(C.GoString(p)), &v)
	return v.Dialects, err
}

// NormalizeDialect maps user input onto the canonical dialect key.
func NormalizeDialect(dbms string) (dialect string, supported bool, comment string, err error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_sql_normalize_dialect(in) }, map[string]any{"dbms": dbms})
	if err != nil {
		return "", false, "", err
	}
	var v struct {
		Dialect   string `json:"dialect"`
		Supported bool   `json:"supported"`
		Comment   string `json:"comment"`
		Error     string `json:"error"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return "", false, "", err
	}
	if v.Error != "" {
		return "", false, "", errors.New(v.Error)
	}
	return v.Dialect, v.Supported, v.Comment, nil
}

// BlindCells extracts a multi-row, newline-joined result through an oracle.
func BlindCells(template string, maxLen int, alphabet string, h Handler) (map[string]any, error) {
	id := register(h)
	defer unregister(id)
	ctx, free := newCtx(id)
	defer free()
	b, err := run(func(in *C.char) *C.char { return C.xk_blind_cells(ctx, in) }, map[string]any{
		"template": template, "max_len": maxLen, "alphabet": alphabet,
	})
	if err != nil {
		return nil, err
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	// the kernel reports failures in-band; never let them look like "no rows"
	if msg, ok := v["error"].(string); ok && msg != "" {
		return nil, errors.New(msg)
	}
	return v, nil
}

// ShellExpr wraps a query into an expression the shell can bisect.
func ShellExpr(query, dbms string) (string, error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_sql_shell_expr(in) }, map[string]any{"query": query, "dbms": dbms})
	if err != nil {
		return "", err
	}
	var v struct {
		Expr  string `json:"expr"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return "", err
	}
	if v.Error != "" {
		return "", errors.New(v.Error)
	}
	return v.Expr, nil
}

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

// Capability answers what a dialect can do, without building a plan.
func Capability(dbms string) (*OsCapability, error) {
	b, err := run(func(in *C.char) *C.char { return C.xk_os_capability(in) }, map[string]any{"dbms": dbms})
	if err != nil {
		return nil, err
	}
	var v OsCapability
	return &v, json.Unmarshal(b, &v)
}

// OsPlanFor builds the execution plan. `authorized` is the user's explicit
// acknowledgement; without it the kernel returns no SQL on purpose.
func OsPlanFor(dbms string, authorized bool, channel, path string) (*OsPlan, string, []string, error) {
	in := map[string]any{"dbms": dbms, "authorized": authorized}
	if channel != "" {
		in["channel"] = channel
	}
	if path != "" {
		in["path"] = path
	}
	b, err := run(func(c *C.char) *C.char { return C.xk_os_plan(c) }, in)
	if err != nil {
		return nil, "", nil, err
	}
	var v struct {
		Plan    OsPlan   `json:"plan"`
		Render  string   `json:"render"`
		Cleanup []string `json:"cleanup"`
		Error   string   `json:"error"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, "", nil, err
	}
	if v.Error != "" {
		return nil, "", nil, errors.New(v.Error)
	}
	return &v.Plan, v.Render, v.Cleanup, nil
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
		fmt.Fprintf(&b, "-- %d. %s\n%s%s\n", i+1, s.Intent, s.SQL, term(s.SQL))
		if s.Undo != nil {
			fmt.Fprintf(&b, "-- undo: %s%s\n", *s.Undo, term(*s.Undo))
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

func term(s string) string {
	if strings.HasSuffix(s, ";") {
		return ""
	}
	return ";"
}
