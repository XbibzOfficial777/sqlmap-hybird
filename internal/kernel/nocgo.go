//go:build !cgo

// Package kernel requires cgo for the Rust staticlib. This stub exists so that
// `go vet`/tooling runs on cgo-less CI hosts; every call fails loudly instead
// of silently degrading detection quality.
package kernel

import "errors"

var errNoCgo = errors.New("xqlmap was built without cgo: the Rust kernel is unavailable (rebuild with CGO_ENABLED=1)")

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
	Name, Desc    string
	Strength, Ops int
	Precondition  string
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
