//go:build !cgo

// Package kernel requires cgo for the Rust staticlib. This stub exists so that
// `go vet`/tooling runs on cgo-less CI hosts; every call fails loudly instead
// of silently degrading detection quality.
package kernel

import "errors"

// ErrUnavailable is returned by every stub in a no-cgo build.
var ErrUnavailable = errors.New("xqlmap was built without cgo: the Rust kernel is unavailable (rebuild with CGO_ENABLED=1)")

var errNoCgo = ErrUnavailable

// Available reports whether the Rust kernel is linked in.
func Available() bool { return false }

type Event struct {
	Type    string   `json:"type"`
	Stage   int      `json:"stage,omitempty"`
	Chain   []string `json:"chain,omitempty"`
	Payload string   `json:"payload,omitempty"`
	Raw     string   `json:"-"`
}

var ErrTrue = errors.New("oracle: true")

type Handler func(Event) error
type TamperRule struct {
	Name         string `json:"name"`
	Desc         string `json:"desc"`
	Strength     int    `json:"strength"`
	Precondition string `json:"precondition"`
	Ops          int    `json:"ops"`
}
type Response struct {
	URL     string            `json:"url"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}
type WAFMatch struct {
	Name       string   `json:"name"`
	Vendor     string   `json:"vendor"`
	Confidence int      `json:"confidence"`
	Evidence   string   `json:"evidence"`
	Bypass     []string `json:"bypass"`
	Layer      string   `json:"layer"`
}
type WAFResult struct {
	Detected   bool       `json:"detected"`
	WAF        *WAFMatch  `json:"waf"`
	Matches    []WAFMatch `json:"matches"`
	Signatures int        `json:"signatures"`
}
type Candidate struct {
	URL      string   `json:"url"`
	Host     string   `json:"host"`
	Path     string   `json:"path"`
	Params   []string `json:"params"`
	Score    int      `json:"score"`
	Priority string   `json:"priority"`
	Reasons  []string `json:"reasons"`
}
type CustomRule struct {
	Name  string     `json:"name"`
	Desc  string     `json:"description"`
	Ops   [][]string `json:"ops"`
	Regex bool       `json:"regex"`
}

func Version() (map[string]any, error)                            { return nil, errNoCgo }
func SelfTest() (map[string]any, error)                           { return nil, errNoCgo }
func TamperList() ([]TamperRule, error)                           { return nil, errNoCgo }
func TamperApply(string, []string, int) (string, error)           { return "", errNoCgo }
func TamperEscalate(string, int, Handler) (map[string]any, error) { return nil, errNoCgo }
func TamperImport(string, string) (map[string]any, error)         { return nil, errNoCgo }
func TamperRegister([]CustomRule) (int, error)                    { return 0, errNoCgo }
func TamperCustomList() ([]CustomRule, error)                     { return nil, errNoCgo }
func WAFingerprint([]Response, int) (*WAFResult, error)           { return nil, errNoCgo }
func ParamDiscover([]string, int, int) ([]Candidate, map[string]any, error) {
	return nil, nil, errNoCgo
}
func ProbeMatrix(string, string) (map[string]any, error)         { return nil, errNoCgo }
func ProbeVerdict([]map[string]any, int) (map[string]any, error) { return nil, errNoCgo }
func Diff(string, string) (map[string]any, error)                { return nil, errNoCgo }
func TimeOracle([]float64, []float64, float64) (map[string]any, error) {
	return nil, errNoCgo
}
func BlindExtract(string, int, int, string, Handler) (map[string]any, error) {
	return nil, errNoCgo
}

type Token struct {
	Kind  string `json:"kind"`
	Text  string `json:"text"`
	Start int    `json:"start"`
	End   int    `json:"end"`
}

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

type RewriteResult struct {
	SQL               string `json:"sql"`
	Tokens            int    `json:"tokens"`
	KeywordsRewritten int    `json:"keywords_rewritten"`
	LiteralsUntouched int    `json:"literals_untouched"`
	CommentsRemoved   int    `json:"comments_removed"`
}

type GeneratedPayload struct {
	Family       string `json:"family"`
	DBMS         string `json:"dbms"`
	SQL          string `json:"sql"`
	Template     string `json:"template"`
	Risk         int    `json:"risk"`
	NeedsColumns bool   `json:"needs_columns"`
	Comment      string `json:"comment"`
}

func LexSQL(string, bool) ([]Token, string, error)                 { return nil, "", errNoCgo }
func ParseSQL(string) (*ParsedSQL, error)                          { return nil, errNoCgo }
func RewriteSQL(string, RewriteOpts) (*RewriteResult, error)       { return nil, errNoCgo }
func SQLPayloads(string, int, int) ([]GeneratedPayload, error)     { return nil, errNoCgo }
func FingerprintDBMS(string) (string, string, bool, error)         { return "", "", false, errNoCgo }
func UnionAlign(int, int, string) ([]string, string, error)        { return nil, "", errNoCgo }
func MetadataQuery(string, string, string, string) (string, error) { return "", errNoCgo }

type Dialect struct {
	Name           string `json:"name"`
	Comment        string `json:"comment"`
	HasDelay       bool   `json:"has_delay"`
	VersionQuery   bool   `json:"version_query"`
	DatabasesQuery bool   `json:"databases_query"`
	TablesQuery    bool   `json:"tables_query"`
	ColumnsQuery   bool   `json:"columns_query"`
}

func Dialects() ([]Dialect, error) { return nil, errNoCgo }
func NormalizeDialect(string) (string, bool, string, error) {
	return "", false, "", errNoCgo
}

func BlindCells(string, int, string, Handler) (map[string]any, error) { return nil, errNoCgo }

func ShellExpr(string, string) (string, error) { return "", errNoCgo }

func Capability(string) (*OsCapability, error) { return nil, errNoCgo }

func OsPlanFor(string, bool, string, string) (*OsPlan, string, []string, error) {
	return nil, "", nil, errNoCgo
}
