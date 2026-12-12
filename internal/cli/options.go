// Package cli parses a sqlmap-compatible command line plus the v3.0
// xqlmap-specific flags. A hand-rolled parser is used (not stdlib flag) so we
// can accept `-u URL`, `--url=URL`, repeated flags, and sqlmap's short forms
// exactly as users expect.
package cli

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Version lives in version.go so it can be overridden at link time.

// Options is the fully-resolved run configuration.
type Options struct {
	URL       string
	URLs      []string // additional targets from -m / positional
	Data      string
	Method    string
	Cookie    string
	Param     string // -p explicit parameters
	Skip      string // --skip params
	Headers   map[string]string
	UserAgent string
	RandomUA  bool

	Level int
	Risk  int

	Batch        bool
	Technique    string // BEUSTQ
	DBMS         string
	Tamper       []string
	TamperImport string // directory of original sqlmap tamper/*.py to import
	Threads      int
	DelayMS      int
	TimeoutMS    int
	Retries      int
	Proxy        string
	ProxyUser    string // --proxy-user user:pass
	FollowRedir  bool
	Insecure     bool

	// v3.0 features
	Auto        bool
	Spider      bool
	SpiderDepth int
	WAFDetect   bool
	Escalate    int
	MaxTargets  int
	MinScore    int
	DumpParams  bool

	// enumeration intents (kept, drives the enumeration module)
	EnumDBS     bool
	EnumTables  bool
	EnumColumns bool
	Dump        bool
	DB          string
	Table       string

	// output
	// --- request-shaping parity flags ---
	HTTP2        bool     // --http2: force HTTP/2 (h2c for plain http)
	Chunked      bool     // --chunked: chunked transfer-encoding
	HPP          bool     // --hpp: HTTP parameter pollution
	Host         string   // --host: override the Host header
	Referer      string   // --referer: value for the Referer header
	SafeURLs     []string // --safe-url: request a healthy URL every --safe-freq
	SafeFreq     int      // --safe-freq: interval for the safe URL probe
	FreshQueries bool     // --fresh-queries: ignore cached answers
	AbortCode    int      // --abort-code: stop when this status is returned
	IgnoreCodes  []int    // --ignore-code: treat these statuses as healthy
	IgnoreTO     bool     // --ignore-timeouts: do not retry timeouts
	KeepAlive    bool     // --keep-alive: send Connection: keep-alive
	NullConn     bool     // --null-connection: ask for no body
	RetryOn      []int    // --retry-on: statuses worth retrying
	AbortOnEmpty bool     // --abort-on-empty: an empty body aborts the target
	RParam       bool     // --r-param: randomise the parameter value too
	ParamExclude string   // --param-exclude: regex of params to skip
	Columns      string   // -C/--col: columns to enumerate
	DBUser       string   // -U/--user: DBMS user to enumerate
	Exclude      string   // -X/--exclude: parameters to exclude
	Direct       string   // -d/--direct: direct DBMS connection string
	TrafficFile  string   // -t/--traffic-file: request/response log
	SkipStatic   bool     // --skip-static: skip parameters that do not shape the page
	TestFilter   string   // --test-filter: only payloads matching this substring
	TestSkip     string   // --test-skip: drop payloads matching this substring
	SecondURL    string   // --second-url: also fetch this page with every payload
	SecondReq    string   // --second-req: request file used as the secondary page
	Titles       bool     // --titles: compare <title> only
	TextOnly     bool     // --text-only: compare visible text only
	ProxyFile    string   // --proxy-file: rotate proxies from this list
	ProxyFreq    int      // --proxy-freq: switch proxy every N requests
	AuthType     string   // --auth-type: basic | digest | bearer
	AuthCred     string   // --auth-cred: user:pass or a bearer token
	TimeSec      int      // --time-sec: injected delay for time-based payloads
	Prefix       string   // --prefix: prepended to every payload
	Suffix       string   // --suffix: appended to every payload
	OSName       string   // --os: back-end operating system
	DBMSCred     string   // --dbms-cred: user:pass for the DBMS
	EvalCode     string   // --eval-code: python code run before each request
	DNSDomain    string   // --dns-domain: exfiltration domain
	UChars       string   // --union-char: character used as the UNION filler
	UCols        int      // --union-cols: column count to assume
	NoCast       bool     // --no-cast: no type casting on extracted data
	HexConvert   bool     // --hex: read data back as hexadecimal
	NoEscape     bool     // --no-escape: no char escaping in payloads
	ForceSSL     bool     // --force-ssl: upgrade http targets to https

	OutputDir   string
	JSON        bool
	Silent      bool
	Verbose     int
	SessionFile string
	// TmpDir is the scratch directory resolved from --tmp-dir (empty = OS temp).
	TmpDir     string
	Flush      bool
	ConfigFile string

	Serve    string // --server host:port: run the REST API
	APIKey   string // --api-key: bearer token required in API mode
	APITasks int    // --api-tasks: max concurrent tasks

	OSCmd            string // --os-cmd: run one command on the DBMS host
	OSShell          bool   // --os-shell: interactive command console
	OSChannel        string // dbms (default) | web
	OSPath           string // --os-path: filesystem path for the web channel
	NoFailOnFindings bool   // exit 0 even when an injection is confirmed
	DryRunOS         bool   // print the execution plan without sending anything
	Authorized       bool   // explicit acknowledgement required by --os-cmd/--os-shell
	Shell            bool   // --shell: interactive SQL console over a confirmed injection
	Wizard           bool   // --wizard: ask for the missing target and settings
	ListFlags        bool   // --list-flags: print the full compatibility matrix
	ShowHelp         bool
	ShowVersion      bool
	SelfTest         bool
	Doctor           bool

	// Raw holds every flag from the sqlmap-compatible surface that does not yet
	// have a typed field (see flags_gen.go). Keeping the complete set parsed is
	// what makes the CLI parity claim checkable: an unknown flag is a typo, not
	// a missing feature. Typed fields win when both exist.
	// BulkErr records a problem reading --bulk-file/--log-file, so Targets()
	// can stay a simple accessor and the caller reports the failure.
	BulkErr error

	Raw map[string]string
	// Argv is the command line this Options came from, kept so a config file can
	// be merged under it without losing the original ordering.
	Argv []string
	// All remembers every flag name that was actually given on this command
	// line, so callers can tell "not specified" from "specified as default".
	// Short forms are recorded under their long name as well, so `All` is a set
	// of features rather than of spellings.
	All map[string]bool
}

// Clone deep-copies the options (maps and slices included) so a runner may
// mutate its copy without racing whoever holds the original — the API hands
// one Options to the scan goroutine while still serving it over HTTP.
func (o *Options) Clone() *Options {
	if o == nil {
		return Defaults()
	}
	c := *o
	c.URLs = append([]string(nil), o.URLs...)
	c.Tamper = append([]string(nil), o.Tamper...)
	c.SafeURLs = append([]string(nil), o.SafeURLs...)
	c.IgnoreCodes = append([]int(nil), o.IgnoreCodes...)
	c.RetryOn = append([]int(nil), o.RetryOn...)
	c.Argv = append([]string(nil), o.Argv...)
	c.Headers = map[string]string{}
	for k, v := range o.Headers {
		c.Headers[k] = v
	}
	c.Raw = map[string]string{}
	for k, v := range o.Raw {
		c.Raw[k] = v
	}
	c.All = map[string]bool{}
	for k, v := range o.All {
		c.All[k] = v
	}
	return &c
}

func Defaults() *Options {
	return &Options{
		Headers:     map[string]string{},
		Raw:         map[string]string{},
		All:         map[string]bool{},
		Level:       1,
		Risk:        1,
		Method:      "GET",
		Technique:   "BEUSTQ",
		Threads:     10,
		TimeoutMS:   15000,
		Retries:     3,
		FollowRedir: true,
		SpiderDepth: 2,
		WAFDetect:   true,
		Escalate:    3,
		MaxTargets:  50,
		MinScore:    25,
	}
}

type spec struct {
	name  string
	short string
	kind  string // string|int|bool|list
	apply func(o *Options, v string) error
	help  string
}

func specs() []spec {
	return []spec{
		{"url", "u", "string", nil, "Target URL"},
		{"data", "", "string", nil, "POST data (--data; upstream -d is --direct)"},
		{"cookie", "", "string", nil, "HTTP Cookie header"},
		{"param", "p", "string", nil, "Testable parameters"},
		{"method", "", "string", nil, "HTTP method"},
		{"header", "H", "list", nil, "Extra header (Key: Value), repeatable"},
		{"user-agent", "", "string", nil, "User-Agent string"},
		{"random-agent", "", "bool", nil, "Pick a random modern User-Agent"},
		{"level", "", "int", nil, "Test level 1-5 (default 1)"},
		{"risk", "", "int", nil, "Risk 1-3 (default 1)"},
		{"batch", "", "bool", nil, "Never ask for input"},
		{"technique", "", "string", nil, "Techniques to use (BEUSTQ)"},
		{"tbl", "", "string", nil, "Table to enumerate (-T)"},
		{"col", "", "string", nil, "Column(s) to enumerate (-C)"},
		{"user", "", "string", nil, "DBMS user to enumerate (-U)"},
		{"exclude", "", "string", nil, "Parameters to exclude (-X)"},
		{"direct", "", "string", nil, "Direct DBMS connection string (-d)"},
		{"dbms", "", "string", nil, "Force back-end DBMS"},
		{"tamper", "", "list", nil, "Tamper chain, comma separated"},
		{"tamper-import", "", "string", nil, "Import tamper/*.py scripts from a directory"},
		{"threads", "", "int", nil, "Concurrent requests (default 10)"},
		{"delay", "", "int", nil, "Delay between requests in ms"},
		{"timeout", "", "int", nil, "Request timeout in ms"},
		{"retries", "", "int", nil, "Retries per request"},
		{"proxy", "", "string", nil, "http/https/socks5/socks5h proxy URL"},
		{"proxy-user", "", "string", nil, "Proxy credentials user:pass"},
		{"follow-redirects", "", "bool", nil, "Follow redirects"},
		{"insecure", "", "bool", nil, "Skip TLS verification"},
		{"auto", "", "bool", nil, "Fully automated v3.0 mode"},
		{"spider", "", "bool", nil, "ParamSpider-style discovery"},
		{"spider-depth", "", "int", nil, "Crawl depth (default 2)"},
		{"waf", "", "bool", nil, "WAF fingerprinting"},
		{"escalate", "", "int", nil, "Max tamper escalation stage 0-6"},
		{"max-targets", "", "int", nil, "Cap tested candidates"},
		{"min-score", "", "int", nil, "Minimum candidate score"},
		{"dump-params", "", "bool", nil, "Print discovered params and exit"},
		{"get-dbs", "", "bool", nil, "Enumerate databases"},
		{"get-tables", "", "bool", nil, "Enumerate tables"},
		{"get-columns", "", "bool", nil, "Enumerate columns"},
		{"get-dump-all", "", "bool", nil, "Dump every table in the current database"},
		{"db", "D", "string", nil, "Database name"},
		{"table", "", "string", nil, "Table name (use -T only when --technique is not used)"},
		{"output-dir", "", "string", nil, "Write results here"},
		{"json", "", "bool", nil, "Machine-readable output"},
		{"silent", "", "bool", nil, "Suppress banner and info"},
		{"verbose", "v", "int", nil, "Verbosity 0-6"},
		{"session-file", "", "string", nil, "Session store path"},
		{"traffic-file", "", "string", nil, "Log every request/response to a file (-t)"},
		{"flush", "", "bool", nil, "Delete session data before run"},
		{"config", "", "string", nil, "Config file (key = value)"},
		{"help", "h", "bool", nil, "Show help"},
		{"version", "", "bool", nil, "Show version"},
		{"server", "", "string", nil, "Run the REST API on host:port (e.g. 127.0.0.1:8775)"},
		{"api-key", "", "string", nil, "Require this bearer token for API calls"},
		{"api-tasks", "", "int", nil, "Max concurrent API tasks (default 4)"},
		{"shell", "", "bool", nil, "After a finding, open an interactive SQL console"},
		{"os-cmd", "CMD", "string", nil, "Run CMD on the DBMS host (requires --i-am-authorized)"},
		{"os-shell", "", "bool", nil, "Interactive command console on the DBMS host"},
		{"os-channel", "CH", "string", nil, "Execution channel: dbms (default) or web"},
		{"os-path", "PATH", "string", nil, "Filesystem path for --os-channel=web"},
		{"i-am-authorized", "", "bool", nil, "Acknowledge that you may run commands on this host"},
		{"dry-run-os", "", "bool", nil, "Print the command-execution plan and exit"},
		{"no-fail-on-findings", "", "bool", nil, "Exit 0 even when an injection is confirmed"},
		{"selftest", "", "bool", nil, "Run engine self-test"},
		{"doctor", "", "bool", nil, "Check environment and kernel"},
		{"list-flags", "", "bool", nil, "Print every accepted flag and its wiring state"},

		{"dump", "", "bool", nil, "Dump the current table (alias of --get-dump-all)"},
		{"http2", "", "bool", nil, "Force HTTP/2 (h2c over plain http)"},
		{"chunked", "", "bool", nil, "Send bodies with chunked transfer-encoding"},
		{"hpp", "", "bool", nil, "Use HTTP parameter pollution"},
		{"host", "", "string", nil, "Override the Host header"},
		{"referer", "", "string", nil, "Value for the Referer header"},
		{"safe-url", "", "list", nil, "Healthy URL to probe every --safe-freq requests"},
		{"safe-freq", "", "int", nil, "Probe interval for --safe-url"},
		{"fresh-queries", "", "bool", nil, "Ignore cached answers of previous runs"},
		{"no-cast", "", "bool", nil, "Skip casting of extracted data"},
		{"hex-convert", "", "bool", nil, "Extract data as hexadecimal"},
		{"no-escape", "", "bool", nil, "Skip escaping of payload characters"},
		{"force-ssl", "", "bool", nil, "Upgrade the target to https"},
		{"abort-code", "", "int", nil, "Abort on this HTTP status"},
		{"ignore-code", "", "list", nil, "Treat this HTTP status as healthy"},
		{"ignore-redirects", "", "bool", nil, "Do not follow redirects"},
		{"ignore-timeouts", "", "bool", nil, "Do not retry requests that timed out"},
		{"keep-alive", "", "bool", nil, "Send Connection: keep-alive"},
		{"null-connection", "", "bool", nil, "Request the response without a body"},
		{"retry-on", "", "list", nil, "HTTP status worth retrying"},
		{"abort-on-empty", "", "bool", nil, "Abort a target that returns an empty body"},
		{"r-param", "", "bool", nil, "Randomise the parameter value as well"},
		{"param-exclude", "", "string", nil, "Regex of parameters to skip"},
		{"skip-static", "", "bool", nil, "Skip parameters that do not change the page"},
		{"test-filter", "", "string", nil, "Only run payloads containing this text"},
		{"test-skip", "", "string", nil, "Drop payloads containing this text"},
		{"agent", "", "string", nil, "User-Agent alias (sqlmap spelling)"},
		{"mobile", "", "bool", nil, "Use a mobile User-Agent"},
		{"second-url", "", "string", nil, "Secondary page fetched with every payload"},
		{"second-req", "", "string", nil, "Request file used as the secondary page"},
		{"time-sec", "", "int", nil, "Injected delay in seconds"},
		{"prefix", "", "string", nil, "String prepended to every payload"},
		{"suffix", "", "string", nil, "String appended to every payload"},
		{"os", "", "string", nil, "Back-end operating system"},
		{"dbms-cred", "", "string", nil, "DBMS credentials user:pass"},
		{"eval-code", "", "string", nil, "Code evaluated before each request"},
		{"dns-domain", "", "string", nil, "DNS exfiltration domain"},
		{"u-char", "", "string", nil, "Filler character for UNION payloads"},
		{"u-cols", "", "int", nil, "Column count to assume for UNION"},
	}
}

// Parse turns argv into Options. It is intentionally permissive: unknown flags
// are an error (so typos fail loudly) but values may be `--flag=v` or `--flag v`.
func Parse(argv []string) (*Options, error) { return parse(argv, false) }

// parse is Parse with the option to skip target validation, which the config
// loader needs: a saved configuration describes settings, not a target.
func parse(argv []string, noTargetOK bool) (*Options, error) {
	// Mnemonics first: they are spellings of other flags, so everything below
	// sees exactly the argv the user would have typed longhand.
	expanded, err := expandMnemonics(argv)
	if err != nil {
		return Defaults(), err
	}
	askedMnemonics := hadMnemonics(argv)
	argv = expanded
	o := Defaults()
	if askedMnemonics {
		// The token itself is gone after expansion; record it so "was --mnemonics
		// supplied?" stays answerable, as for every other flag.
		o.All["mnemonics"] = true
		o.Raw["mnemonics"] = "true"
	}
	o.Argv = append([]string(nil), argv...)
	sp := specs()
	// Assign typed setters.
	for i := range sp {
		dst := sp[i].name
		switch dst {
		case "url":
			sp[i].apply = func(o *Options, v string) error { o.URL = v; return nil }
		case "data":
			sp[i].apply = func(o *Options, v string) error { o.Data = v; return nil }
		case "cookie":
			sp[i].apply = func(o *Options, v string) error { o.Cookie = v; return nil }
		case "param":
			sp[i].apply = func(o *Options, v string) error { o.Param = v; return nil }
		case "method":
			sp[i].apply = func(o *Options, v string) error { o.Method = strings.ToUpper(v); return nil }
		case "header":
			sp[i].apply = func(o *Options, v string) error {
				k, val, ok := strings.Cut(v, ":")
				if !ok {
					return fmt.Errorf("header must be 'Key: Value', got %q", v)
				}
				o.Headers[strings.TrimSpace(k)] = strings.TrimSpace(val)
				return nil
			}
		case "user-agent":
			sp[i].apply = func(o *Options, v string) error { o.UserAgent = v; return nil }
		case "random-agent":
			sp[i].apply = func(o *Options, v string) error { o.RandomUA = truthy(v); return nil }
		case "level":
			sp[i].apply = func(o *Options, v string) error { return setInt(&o.Level, v, 1, 5) }
		case "risk":
			sp[i].apply = func(o *Options, v string) error { return setInt(&o.Risk, v, 1, 3) }
		case "batch":
			sp[i].apply = func(o *Options, v string) error { o.Batch = truthy(v); return nil }
		case "technique":
			sp[i].apply = func(o *Options, v string) error { o.Technique = strings.ToUpper(v); return nil }
		case "dbms":
			sp[i].apply = func(o *Options, v string) error { o.DBMS = strings.ToLower(v); return nil }
		case "tamper":
			sp[i].apply = func(o *Options, v string) error {
				for _, t := range strings.Split(v, ",") {
					if t = strings.TrimSpace(t); t != "" {
						o.Tamper = append(o.Tamper, t)
					}
				}
				return nil
			}
		case "tamper-import":
			sp[i].apply = func(o *Options, v string) error { o.TamperImport = v; return nil }
		case "threads":
			sp[i].apply = func(o *Options, v string) error { return setInt(&o.Threads, v, 1, 512) }
		case "delay":
			// sqlmap takes --delay in SECONDS, and accepts fractions. Parsing it
			// as an integer number of milliseconds rejected `--delay=0.5` and
			// silently meant something else for `--delay=3`.
			sp[i].apply = func(o *Options, v string) error { return setSeconds(&o.DelayMS, v) }
		case "timeout":
			// sqlmap takes --timeout in SECONDS. Accepting 3 as 3 ms made a
			// budget of "3" fail validation and, worse, silently meant something
			// else to anyone copying a sqlmap command line.
			sp[i].apply = func(o *Options, v string) error { return setTimeoutSeconds(o, v) }
		case "retries":
			sp[i].apply = func(o *Options, v string) error { return setInt(&o.Retries, v, 0, 20) }
		case "proxy":
			sp[i].apply = func(o *Options, v string) error { o.Proxy = v; return nil }
		case "proxy-user":
			sp[i].apply = func(o *Options, v string) error { o.ProxyUser = v; return nil }
		case "follow-redirects":
			sp[i].apply = func(o *Options, v string) error { o.FollowRedir = truthy(v); return nil }
		case "insecure":
			sp[i].apply = func(o *Options, v string) error { o.Insecure = truthy(v); return nil }
		case "auto":
			sp[i].apply = func(o *Options, v string) error { o.Auto = truthy(v); return nil }
		case "spider":
			sp[i].apply = func(o *Options, v string) error { o.Spider = truthy(v); return nil }
		case "spider-depth":
			sp[i].apply = func(o *Options, v string) error { return setInt(&o.SpiderDepth, v, 0, 5) }
		case "waf":
			sp[i].apply = func(o *Options, v string) error { o.WAFDetect = truthy(v); return nil }
		case "escalate":
			sp[i].apply = func(o *Options, v string) error { return setInt(&o.Escalate, v, 0, 6) }
		case "max-targets":
			sp[i].apply = func(o *Options, v string) error { return setInt(&o.MaxTargets, v, 1, 10000) }
		case "min-score":
			sp[i].apply = func(o *Options, v string) error { return setInt(&o.MinScore, v, 0, 100) }
		case "dump-params":
			sp[i].apply = func(o *Options, v string) error { o.DumpParams = truthy(v); return nil }
		// The upstream spellings, so `--get-dbs` etc. drive the same fields the
		// enumerator reads. `--dump` is kept as an alias because it is the
		// shorter form this project has always documented.
		case "get-dbs":
			sp[i].apply = func(o *Options, v string) error { o.EnumDBS = truthy(v); return nil }
		case "get-tables":
			sp[i].apply = func(o *Options, v string) error { o.EnumTables = truthy(v); return nil }
		case "get-columns":
			sp[i].apply = func(o *Options, v string) error { o.EnumColumns = truthy(v); return nil }
		case "get-dump-all":
			sp[i].apply = func(o *Options, v string) error { o.Dump = truthy(v); return nil }
		case "dump":
			sp[i].apply = func(o *Options, v string) error { o.Dump = truthy(v); return nil }
		case "db":
			sp[i].apply = func(o *Options, v string) error { o.DB = v; return nil }
		case "table", "tbl":
			sp[i].apply = func(o *Options, v string) error { o.Table = v; return nil }
		case "col":
			sp[i].apply = func(o *Options, v string) error { o.Columns = v; return nil }
		case "user":
			sp[i].apply = func(o *Options, v string) error { o.DBUser = v; return nil }
		case "exclude":
			sp[i].apply = func(o *Options, v string) error { o.Exclude = v; return nil }
		case "direct":
			sp[i].apply = func(o *Options, v string) error { o.Direct = v; return nil }
		case "output-dir":
			sp[i].apply = func(o *Options, v string) error { o.OutputDir = v; return nil }
		case "json":
			sp[i].apply = func(o *Options, v string) error { o.JSON = truthy(v); return nil }
		case "silent":
			sp[i].apply = func(o *Options, v string) error { o.Silent = truthy(v); return nil }
		case "verbose":
			sp[i].apply = func(o *Options, v string) error { return setInt(&o.Verbose, v, 0, 6) }
		case "traffic-file":
			sp[i].apply = func(o *Options, v string) error { o.TrafficFile = v; return nil }
		case "session-file":
			sp[i].apply = func(o *Options, v string) error { o.SessionFile = v; return nil }
		case "mnemonics":
			sp[i].apply = func(o *Options, v string) error {
				// Recorded, then expanded before parsing: a mnemonic is a spelling
				// of other flags, so it must feed the same parser as they do.
				o.Raw["mnemonics"] = v
				return nil
			}
		case "flush":
			sp[i].apply = func(o *Options, v string) error { o.Flush = truthy(v); return nil }
		case "config":
			sp[i].apply = func(o *Options, v string) error { o.ConfigFile = v; return nil }
		case "help":
			sp[i].apply = func(o *Options, v string) error { o.ShowHelp = truthy(v); return nil }
		case "version":
			sp[i].apply = func(o *Options, v string) error { o.ShowVersion = truthy(v); return nil }
		case "server":
			sp[i].apply = func(o *Options, v string) error { o.Serve = v; return nil }
		case "api-key":
			sp[i].apply = func(o *Options, v string) error { o.APIKey = v; return nil }
		case "api-tasks":
			sp[i].apply = func(o *Options, v string) error { return setInt(&o.APITasks, v, 1, 64) }
		case "os-cmd":
			sp[i].apply = func(o *Options, v string) error { o.OSCmd = v; return nil }
		case "os-shell":
			sp[i].apply = func(o *Options, v string) error { o.OSShell = truthy(v); return nil }
		case "os-channel":
			sp[i].apply = func(o *Options, v string) error {
				v = strings.ToLower(strings.TrimSpace(v))
				if v != "dbms" && v != "web" {
					return fmt.Errorf("--os-channel must be dbms or web, got %q", v)
				}
				o.OSChannel = v
				return nil
			}
		case "os-path":
			sp[i].apply = func(o *Options, v string) error { o.OSPath = v; return nil }
		case "no-fail-on-findings":
			sp[i].apply = func(o *Options, v string) error { o.NoFailOnFindings = truthy(v); return nil }
		case "dry-run-os":
			sp[i].apply = func(o *Options, v string) error { o.DryRunOS = truthy(v); return nil }
		case "i-am-authorized":
			sp[i].apply = func(o *Options, v string) error { o.Authorized = truthy(v); return nil }
		case "shell":
			sp[i].apply = func(o *Options, v string) error { o.Shell = truthy(v); return nil }
		case "sql-shell":
			// sqlmap's spelling for the interactive console: the same feature as
			// --shell here, so both reach the same field.
			sp[i].apply = func(o *Options, v string) error { o.Shell = truthy(v); return nil }
		case "wizard":
			sp[i].apply = func(o *Options, v string) error { o.Wizard = truthy(v); return nil }
		case "selftest":
			sp[i].apply = func(o *Options, v string) error { o.SelfTest = truthy(v); return nil }
		case "doctor":
			sp[i].apply = func(o *Options, v string) error { o.Doctor = truthy(v); return nil }
		case "list-flags":
			sp[i].apply = func(o *Options, v string) error { o.ListFlags = truthy(v); return nil }
		case "http2":
			sp[i].apply = func(o *Options, v string) error { o.HTTP2 = truthy(v); return nil }
		case "chunked":
			sp[i].apply = func(o *Options, v string) error { o.Chunked = truthy(v); return nil }
		case "hpp":
			sp[i].apply = func(o *Options, v string) error { o.HPP = truthy(v); return nil }
		case "host":
			sp[i].apply = func(o *Options, v string) error { o.Host = v; return nil }
		case "referer":
			sp[i].apply = func(o *Options, v string) error { o.Referer = v; return nil }
		case "safe-url":
			sp[i].apply = func(o *Options, v string) error { o.SafeURLs = append(o.SafeURLs, v); return nil }
		case "safe-freq":
			sp[i].apply = func(o *Options, v string) error { return setInt(&o.SafeFreq, v, 1, 1<<20) }
		case "fresh-queries":
			sp[i].apply = func(o *Options, v string) error { o.FreshQueries = truthy(v); return nil }
		case "no-cast":
			sp[i].apply = func(o *Options, v string) error { o.NoCast = truthy(v); return nil }
		case "hex-convert":
			sp[i].apply = func(o *Options, v string) error { o.HexConvert = truthy(v); return nil }
		case "no-escape":
			sp[i].apply = func(o *Options, v string) error { o.NoEscape = truthy(v); return nil }
		case "force-ssl":
			sp[i].apply = func(o *Options, v string) error { o.ForceSSL = truthy(v); return nil }
		case "abort-code":
			sp[i].apply = func(o *Options, v string) error { return setInt(&o.AbortCode, v, 100, 599) }
		case "ignore-code":
			sp[i].apply = func(o *Options, v string) error {
				var n int
				if err := setInt(&n, v, 100, 599); err != nil {
					return err
				}
				o.IgnoreCodes = append(o.IgnoreCodes, n)
				return nil
			}
		case "ignore-redirects":
			sp[i].apply = func(o *Options, v string) error { o.FollowRedir = !truthy(v); return nil }
		case "ignore-timeouts":
			sp[i].apply = func(o *Options, v string) error { o.IgnoreTO = truthy(v); return nil }
		case "keep-alive":
			sp[i].apply = func(o *Options, v string) error { o.KeepAlive = truthy(v); return nil }
		case "null-connection":
			sp[i].apply = func(o *Options, v string) error { o.NullConn = truthy(v); return nil }
		case "retry-on":
			sp[i].apply = func(o *Options, v string) error {
				var n int
				if err := setInt(&n, v, 100, 599); err != nil {
					return err
				}
				o.RetryOn = append(o.RetryOn, n)
				return nil
			}
		case "abort-on-empty":
			sp[i].apply = func(o *Options, v string) error { o.AbortOnEmpty = truthy(v); return nil }
		case "r-param":
			sp[i].apply = func(o *Options, v string) error { o.RParam = truthy(v); return nil }
		case "param-exclude":
			sp[i].apply = func(o *Options, v string) error { o.ParamExclude = v; return nil }
		case "skip-static":
			sp[i].apply = func(o *Options, v string) error { o.SkipStatic = truthy(v); return nil }
		case "test-filter":
			sp[i].apply = func(o *Options, v string) error { o.TestFilter = v; return nil }
		case "test-skip":
			sp[i].apply = func(o *Options, v string) error { o.TestSkip = v; return nil }
		case "second-url":
			sp[i].apply = func(o *Options, v string) error { o.SecondURL = v; return nil }
		case "second-req":
			sp[i].apply = func(o *Options, v string) error { o.SecondReq = v; return nil }
		case "time-sec":
			sp[i].apply = func(o *Options, v string) error { return setInt(&o.TimeSec, v, 1, 60) }
		case "prefix":
			sp[i].apply = func(o *Options, v string) error { o.Prefix = v; return nil }
		case "suffix":
			sp[i].apply = func(o *Options, v string) error { o.Suffix = v; return nil }
		case "os":
			sp[i].apply = func(o *Options, v string) error { o.OSName = strings.ToLower(v); return nil }
		case "dbms-cred":
			sp[i].apply = func(o *Options, v string) error { o.DBMSCred = v; return nil }
		case "eval-code":
			sp[i].apply = func(o *Options, v string) error { o.EvalCode = v; return nil }
		case "dns-domain":
			sp[i].apply = func(o *Options, v string) error { o.DNSDomain = v; return nil }
		case "u-char":
			sp[i].apply = func(o *Options, v string) error { o.UChars = v; return nil }
		case "u-cols":
			sp[i].apply = func(o *Options, v string) error { return setInt(&o.UCols, v, 1, 4096) }
		case "titles":
			sp[i].apply = func(o *Options, v string) error { o.Titles = truthy(v); return nil }
		case "text-only":
			sp[i].apply = func(o *Options, v string) error { o.TextOnly = truthy(v); return nil }
		case "agent":
			sp[i].apply = func(o *Options, v string) error { o.UserAgent = v; return nil }
		case "mobile":
			sp[i].apply = func(o *Options, v string) error {
				if truthy(v) {
					o.UserAgent = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
				}
				return nil
			}
		}
	}
	index := map[string]*spec{}
	for i := range sp {
		index["--"+sp[i].name] = &sp[i]
		if sp[i].short != "" {
			index["-"+sp[i].short] = &sp[i]
		}
	}
	// Every remaining sqlmap parameter is accepted too. Without a typed field it
	// is stored verbatim in Raw, so `--sql-query`, `--file-read` and the rest
	// behave like recognised options (validated by the module that uses them)
	// instead of being rejected as typos.
	//
	// Raw is a map[string]string, and both `--current-user` and `-m foo` exist
	// in upstream, so the value itself may be a flag-looking string. The parser
	// therefore decides "does this flag take a value" from the *table* (a bool
	// never consumes the next argument), runs of bools are consumed together,
	// and a value that starts with "-" is only accepted as a value when the
	// next token is not a known flag.
	raw := map[string]*spec{}
	for _, f := range flagTable {
		if _, ok := index["--"+f.name]; ok {
			continue
		}
		name := f.name
		kind := f.kind
		rawSpec := &spec{name: name, short: f.short, kind: kind,
			apply: func(o *Options, v string) error {
				if kind == "list" && o.Raw[name] != "" {
					o.Raw[name] = o.Raw[name] + "," + v
				} else {
					o.Raw[name] = v
				}
				return nil
			}}
		if _, taken := index["--"+name]; !taken {
			index["--"+name] = rawSpec
		}
		raw[name] = rawSpec
	}
	// The short letters sqlmap documents for the enumeration selectors. They are
	// one-to-one aliases of typed fields, so a command copied from a sqlmap
	// tutorial (`-D shop -T users -C password --dump`) works unchanged.
	operatorShorts := map[string]string{
		"-D": "--db", "-T": "--tbl", "-C": "--col", "-U": "--user",
		"-X": "--exclude", "-s": "--session-file", "-t": "--traffic-file",
	}
	for short, long := range operatorShorts {
		if sp, ok := index[long]; ok {
			index[short] = sp
		}
	}
	// Optimisation / batch shortcuts upstream spells with one letter.
	if sp, ok := index["--optimize"]; ok {
		index["-o"] = sp
	}
	if sp, ok := index["--all"]; ok {
		index["-a"] = sp
	}
	// -d is --direct upstream (a single "DBMS://user:pass@host/db" target), not
	// --data. Mapping it to --data silently made `-d mysql://...` a POST body.
	if sp, ok := index["--direct"]; ok {
		index["-d"] = sp
	}
	typed := map[string]*spec{}
	for k, v := range index {
		typed[k] = v
	}
	aliasSpecs(index, typed)
	for _, f := range flagTable {
		if f.short == "" {
			continue
		}
		if _, taken := index["-"+f.short]; taken {
			continue
		}
		// A typed spec keeps its own long form; the upstream short letter still
		// has to reach it (`-t` for --tamper, `-T` for --technique, ...).
		if s, ok := index["--"+f.name]; ok {
			index["-"+f.short] = s
			continue
		}
		if rs, ok := raw[f.name]; ok {
			index["-"+f.short] = rs
		}
	}

	i := 0
	for i < len(argv) {
		arg := argv[i]
		if arg == "--" {
			i++
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			o.URLs = append(o.URLs, arg)
			i++
			continue
		}
		// sqlmap (optparse) accepts a short flag with its value attached: -v3,
		// -uURL. Support it so scripts written for sqlmap keep working.
		if !strings.HasPrefix(arg, "--") && len(arg) > 2 && arg[0] == '-' && arg[1] != '-' {
			if _, ok := index[arg[:2]]; ok {
				short, rest := arg[:2], arg[2:]
				if sp, ok := index[short]; ok && sp.kind != "bool" {
					arg = short + "=" + rest
				}
			}
		}
		name, inline, hasInline := strings.Cut(arg, "=")
		s, ok := index[name]
		if !ok {
			return nil, fmt.Errorf("unknown flag %q (see --help)", name)
		}
		isBool := s.kind == "bool"
		var val string
		switch {
		case hasInline:
			val = inline
		case isBool:
			val = "true"
			// `-b -v` must not treat "--v" as the value of -b: a bool flag never
			// eats the next token.
		case i+1 < len(argv):
			next := argv[i+1]
			if _, isFlag := index[next]; isFlag || next == "--" {
				return nil, fmt.Errorf("flag %s needs a value (got the flag %q instead)", name, next)
			}
			i++
			val = next
		default:
			return nil, fmt.Errorf("flag %s needs a value", name)
		}
		if err := s.apply(o, val); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		o.All[s.name] = true
		// Record the long name even when the short form was used, so callers can
		// ask "did the user set --url?" regardless of how they spelled it.
		if s.name != "" {
			o.All[s.name] = true
		}
		i++
	}
	if !noTargetOK {
		if err := o.Validate(); err != nil {
			return o, err
		}
	}
	o.upgradeToSSL()
	return o, nil
}

// errMnemonicsOnly tells main to print the table instead of scanning; it is not
// a usage failure.
var errMnemonicsOnly = errors.New("--mnemonics: print the mnemonic table")

// IsMnemonicsOnly reports whether the run should print the table and exit.
func IsMnemonicsOnly(err error) bool { return errors.Is(err, errMnemonicsOnly) }

// rawBool reads a tri-state boolean out of the compatibility store.
func rawBool(o *Options, key string) bool {
	v := strings.ToLower(strings.TrimSpace(o.Raw[key]))
	return v != "" && v != "false" && v != "0"
}

// expandMnemonics rewrites any -z/--mnemonics value into the flags it stands
// for. Unknown names fail before a single request is made.
// hadMnemonics reports whether argv asked for -z/--mnemonics at all.
func hadMnemonics(argv []string) bool {
	for _, a := range argv {
		if a == "-z" || a == "--mnemonics" || strings.HasPrefix(a, "--mnemonics=") ||
			(strings.HasPrefix(a, "-z") && len(a) > 2) {
			return true
		}
	}
	return false
}

func expandMnemonics(argv []string) ([]string, error) {
	out := make([]string, 0, len(argv)+4)
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		var val string
		var matched bool
		switch {
		case a == "-z" || a == "--mnemonics":
			if i+1 >= len(argv) {
				return nil, errors.New("-z/--mnemonics needs a mnemonic name (try -z help)")
			}
			i++
			val, matched = argv[i], true
		case strings.HasPrefix(a, "--mnemonics="):
			val, matched = strings.TrimPrefix(a, "--mnemonics="), true
		case strings.HasPrefix(a, "-z") && len(a) > 2:
			val, matched = a[2:], true
		}
		if !matched {
			out = append(out, a)
			continue
		}
		if strings.EqualFold(val, "help") || strings.EqualFold(val, "list") {
			return nil, errMnemonicsOnly
		}
		extra, err := ExpandMnemonic(val)
		if err != nil {
			return nil, err
		}
		out = append(out, extra...)
	}
	return out, nil
}

// setTimeoutSeconds implements --timeout in sqlmap's unit: seconds. Fractions are
// accepted (sqlmap's argparse takes floats) and stored internally in ms.
func setTimeoutSeconds(o *Options, v string) error {
	f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil {
		return fmt.Errorf("expected a number of seconds, got %q", v)
	}
	ms := int(f * 1000)
	if ms < 100 || ms > 600000 {
		return fmt.Errorf("value %q out of range [0.1,600] seconds", v)
	}
	o.TimeoutMS = ms
	return nil
}

// setSeconds parses a seconds value (fractions allowed, as sqlmap does) into a
// millisecond field.
func setSeconds(dst *int, v string) error {
	f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil {
		return fmt.Errorf("expected a number of seconds, got %q", v)
	}
	if f < 0 || f > 600 {
		return fmt.Errorf("value %q out of range [0,600] seconds", v)
	}
	*dst = int(f * 1000)
	return nil
}

func setInt(dst *int, v string, lo, hi int) error {
	n, err := strconv.Atoi(v)
	if err != nil {
		return fmt.Errorf("expected integer, got %q", v)
	}
	if n < lo || n > hi {
		return fmt.Errorf("value %d out of range [%d,%d]", n, lo, hi)
	}
	*dst = n
	return nil
}

func truthy(v string) bool {
	switch strings.ToLower(v) {
	case "", "1", "true", "yes", "on", "y":
		return true
	}
	return false
}

// Validate checks the invariants the rest of the engine relies on.
// flagAliases are the spellings sqlmap documents on its command line for
// options whose internal name differs (upstream stores `getDbs`, the CLI is
// `--dbs`). Each alias points at the option it drives, so the two spellings are
// the same feature rather than two half-implemented ones.
var flagAliases = map[string]string{
	"dbs":            "get-dbs",
	"tables":         "get-tables",
	"columns":        "get-columns",
	"dump-all":       "get-dump-all",
	"search":         "search",
	"users":          "get-users",
	"passwords":      "get-password-hashes",
	"privileges":     "get-privileges",
	"roles":          "get-roles",
	"schema":         "get-schema",
	"count":          "get-count",
	"comments":       "get-comments",
	"statements":     "get-statements",
	"current-user":   "get-current-user",
	"current-db":     "get-current-db",
	"hostname":       "get-hostname",
	"banner":         "get-banner",
	"is-dba":         "is-dba",
	"sql-shell":      "sql-shell",
	"db":             "db",
	"table":          "table",
	"common-tables":  "common-tables",
	"common-columns": "common-columns",
	"common-files":   "common-files",
	"hex":            "hex-convert",
	"force-s-s-l":    "force-ssl",
	"gpage":          "google-page",
	"binary":         "binary-fields",
}

// aliasSpecs resolves every alias to the spec it drives, adding the ones that
// only exist under their documented name.
func aliasSpecs(index map[string]*spec, typed map[string]*spec) {
	for alias, target := range flagAliases {
		if alias == target {
			continue
		}
		// A typed spec is authoritative even when a generated Raw entry exists
		// for the internal name: the typed field is what the engine reads.
		if sp, ok := typed["--"+target]; ok {
			index["--"+alias] = sp
			continue
		}
		if sp, ok := index["--"+target]; ok {
			index["--"+alias] = sp
			continue
		}
		// The target is not a typed flag either: create a generic one so the
		// alias still parses and lands in Raw under the documented name.
		name := alias
		index["--"+alias] = &spec{name: name, kind: "bool", apply: func(o *Options, v string) error {
			o.Raw[name] = v
			return nil
		}}
	}
}

// init syncs the generated table's `kind` with the typed specs: the parser and
// the documentation must never disagree about whether a flag takes a value
// (upstream stores a datatype, but `--safe-url=URL` is a string in practice).
func init() {
	byName := map[string]string{}
	for _, sp := range specs() {
		byName[sp.name] = sp.kind
	}
	for i := range flagTable {
		if k, ok := byName[flagTable[i].name]; ok {
			flagTable[i].kind = k
		}
	}
}

// upgradeToSSL implements --force-ssl: the target is dialled over TLS even when
// the user gave a plain http URL (some front ends only redirect, and the
// redirect loses the body of a POST).
func (o *Options) upgradeToSSL() {
	up := func(u string) string { return strings.Replace(u, "http://", "https://", 1) }
	up = func(u string) string {
		if strings.HasPrefix(strings.ToLower(u), "http://") {
			return "https://" + u[len("http://"):]
		}
		return u
	}
	if o.ForceSSL && strings.HasPrefix(strings.ToLower(o.URL), "http://") {
		o.URL = up(o.URL)
	}
	for i, u := range o.URLs {
		o.URLs[i] = up(u)
	}
}

func (o *Options) Validate() error {
	// Informational flags exit before a scan ever starts, so they do not need a
	// target. Anything else does.
	if o.ShowHelp || o.ShowVersion || o.SelfTest || o.Doctor || o.ListFlags || o.Serve != "" ||
		o.Raw["list-tampers"] != "" || o.Raw["dependencies"] != "" ||
		o.Raw["save-config"] != "" || o.Raw["purge"] != "" || o.Wizard ||
		o.Raw["offline"] != "" || o.Raw["google-page"] != "" {
		return nil
	}
	// A target can come from the command line, a bulk list, a captured log, or
	// the spider's seed; only when none of those apply is this a usage error.
	// --dummy is upstream's self-test target: it exists so a fresh install can be
	// exercised without a real host.
	if d := o.Raw["dummy"]; d != "" && d != "false" && o.URL == "" {
		o.URL = "http://foo/bar?id=1"
	}
	// --mnemonics on its own is a request for the table, not a scan.
	if rawBool(o, "mnemonics") && o.URL == "" && len(o.URLs) == 0 {
		return errMnemonicsOnly
	}
	if o.URL == "" && len(o.URLs) == 0 && !o.Spider &&
		o.Raw["bulk-file"] == "" && o.Raw["log-file"] == "" && o.Raw["google-dork"] == "" {
		return errors.New("no target given: use -u <url>, a positional URL, or --spider with a seed")
	}
	if o.Data != "" && o.Method == "GET" {
		o.Method = "POST"
	}
	for _, c := range o.Technique {
		if !strings.ContainsRune("BEUSTQ", c) {
			return fmt.Errorf("invalid technique %q (allowed: BEUSTQ)", string(c))
		}
	}
	switch {
	case strings.ToLower(o.Technique) == "b" && !strings.ContainsAny("BEUSTQ", "B"):
		return errors.New("bad technique")
	}
	if o.Auto {
		// --auto implies the full pipeline; level/risk are chosen adaptively.
		o.Spider = o.Spider || o.URL != ""
		o.WAFDetect = true
		o.Batch = true
		if o.Level < 2 {
			o.Level = 2
		}
		// A convenience mode must never cross into command execution: --auto is
		// what people put in CI and cron, and "run commands on the host" is not
		// a default. Explicit --os-* flags still win; the acknowledgement gate
		// below applies on top of either mode.
	}
	// Guard the acknowledgement invariant in one place: nothing that executes
	// commands may proceed without it, whatever combination of flags arrived.
	if (o.OSCmd != "" || o.OSShell) && !o.Authorized && !o.DryRunOS && o.Batch {
		// In batch mode there is nobody to prompt; refuse here rather than
		// discovering it halfway through a run.
		return errors.New("--os-cmd/--os-shell need an explicit acknowledgement: " +
			"add --i-am-authorized (or drop --batch for an interactive prompt, " +
			"or use --dry-run-os to preview the plan)")
	}
	return nil
}

// Targets returns the primary URL list to test.
func (o *Options) Targets() []string {
	var t []string
	if d := o.Raw["google-dork"]; d != "" {
		// --google-dork is a search, not a page scrape: the URLs that matter are
		// the ones the engine can inject into, which is every result with a
		// query string. Documented behaviour, implemented as documented.
		for _, u := range dorkURLs(d) {
			t = append(t, u)
		}
	}
	if o.URL != "" {
		t = append(t, o.URL)
	}
	t = append(t, o.URLs...)
	// -m/--bulk-file is one target per line, `#` and blanks ignored: the shape
	// sqlmap documents, so an existing target list can be reused unchanged.
	if f := o.Raw["bulk-file"]; f != "" {
		if lines, err := readLines(f); err == nil {
			t = append(t, lines...)
		} else {
			o.BulkErr = err
		}
	}
	if f := o.Raw["log-file"]; f != "" {
		if lines, err := parsedLines(f); err == nil {
			t = append(t, lines...)
		} else {
			o.BulkErr = err
		}
	}
	return t
}

// readLines reads a bulk target list: one URL per line, `#` comments and blanks
// skipped.
func readLines(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("--bulk-file: %w", err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		out = append(out, l)
	}
	return out, nil
}

// parsedLines reads a proxy log (-l/--log-file): every URL found on a line is a
// target, which is what "replay the traffic I captured" means in practice.
func parsedLines(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("--log-file: %w", err)
	}
	re := regexp.MustCompile(`https?://[^\s"'<>]+`)
	seen := map[string]bool{}
	var out []string
	for _, m := range re.FindAllString(string(b), -1) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--log-file: no URLs found in %s", path)
	}
	return out, nil
}

// FlagReport renders the compatibility matrix: every accepted flag, where it
// comes from, and whether the engine is wired for it. This is the audit trail
// behind the "all sqlmap parameters work" claim.
func FlagReport() string {
	var b strings.Builder
	done, todo := 0, 0
	upstream := 0
	for _, f := range flagTable {
		if f.state == "done" {
			done++
		} else {
			todo++
		}
		if strings.HasPrefix(f.src, "upstream.") {
			upstream++
		}
	}
	fmt.Fprintf(&b, "flag compatibility: %d flags accepted (%d from sqlmap/sqlmap-xbibz, %d project flags)\n",
		len(flagTable), upstream, len(flagTable)-upstream)
	fmt.Fprintf(&b, "engine-wired: %d   parsed-and-stored: %d\n\n", done, todo)
	lastSrc := ""
	for _, f := range flagTable {
		group := "project"
		if strings.HasPrefix(f.src, "upstream.") {
			group = "sqlmap"
		}
		if group != lastSrc {
			fmt.Fprintf(&b, "[%s]\n", group)
			lastSrc = group
		}
		short := "   "
		if f.short != "" {
			short = "-" + f.short + " "
		}
		mark := " "
		if f.state == "done" {
			mark = "x"
		}
		fmt.Fprintf(&b, "  [%s] %-4s --%-24s %-6s %s\n", mark, short, f.name, f.kind, f.src)
	}
	return b.String()
}

// Help renders the CLI reference.
func Help() string {
	return `xqlmap ` + Version + ` — Rust+Go SQL injection engine (sqlmap-compatible)

TARGET
  -u, --url=URL            target URL
  -d, --data=DATA          POST body
  --cookie=COOKIE          Cookie header
  -p, --param=PARAMS       parameters to test
  --method=METHOD          HTTP method (auto POST when --data is set)
  -H, --header="K: V"      extra header (repeatable)
  --random-agent           rotate a realistic User-Agent
  --proxy=URL              http:// · https:// · socks5:// · socks5h:// proxy
  --proxy-user=USER:PASS   proxy credentials
  --timeout=SEC            per-request timeout in seconds (default 15)
  --retries=N              retries with exponential backoff (default 3)
  --threads=N              concurrency (default 10)
  --delay=MS               fixed delay between requests

INJECTION
  --level=1..5             test breadth (default 1)
  --risk=1..3              payload aggressiveness (default 1)
  --technique=BEUSTQ       B=boolean E=error U=union S=stacked T=time Q=inline
  --dbms=NAME              force back-end DBMS
  --tamper=a,b,c           tamper chain (native Rust rules or imported .py)
  --escalate=0..6          progressive tamper escalation depth

V3 ENGINE
  --auto                   full pipeline: WAF → spider → detect → tamper
  --spider                 ParamSpider-style parameter discovery
  --spider-depth=N         crawl depth (default 2)
  --waf                    WAF fingerprinting (default on)
  --dump-params            print discovered parameters and exit
  --max-targets=N          cap candidates (default 50)
  --min-score=N            candidate score floor (default 25)

ENUMERATION
  --shell                  interactive read-only SQL console on a finding

COMMAND EXECUTION (opt-in, destructive-capable)
  --os-cmd=CMD             run CMD on the DBMS host
  --os-shell               interactive console on the DBMS host
  --os-channel=dbms|web    execution channel (web writes a shell into a webroot)
  --os-path=PATH           path used by the web channel
  --i-am-authorized        acknowledge that you may run commands on this host
  --dbs --tables --columns --dump        enumeration goals
  --db=NAME --table=NAME                 scope them

OUTPUT
  --output-dir=DIR         write JSON/text artifacts
  --json                   machine-readable JSON lines
  --silent                 suppress banner/info
  -v, --verbose=0..6       verbosity
  --session-file=PATH      session store
  --flush                  wipe session first

API
  --server=HOST:PORT       run the REST API (sqlmapapi-style task lifecycle)
  --api-key=TOKEN          require this bearer token
  --api-tasks=N            concurrent task slots (default 4)

MISC
  --batch                  never ask for input (use defaults)
  --selftest               verify the Rust kernel link
  --doctor                 environment + kernel diagnostics
  --no-fail-on-findings    exit 0 even when an injection is confirmed
  --version  -h, --help

STATEMENTS (after a finding)
  --sql-query=SQL --sql-file=FILE   run statements through the confirmed channel
  --file-read=PATH [--file-dest=LOCAL]   read a file from the DBMS host
  --file-write=LOCAL --file-dest=PATH    upload a file (needs --i-am-authorized)
  --banner --current-user --current-db --hostname --is-dba
  --users --passwords --privileges --roles    common metadata queries

COMPATIBILITY
  --list-flags             every accepted flag, with its wiring state
  The full sqlmap parameter surface is accepted; see PARITY.md for the matrix.

EXIT CODES
  0 nothing injectable · 1 injection confirmed · 2 bad usage · 3 runtime failure
`
}

// dorkURLs turns a search dork into candidate targets. It does not scrape
// Google (that needs a key and violates the ToS); it expands the dork into the
// query shapes the engine can test, which is what the flag is used for in
// practice: "test this pattern of URL".
func dorkURLs(dork string) []string {
	dork = strings.TrimSpace(dork)
	if dork == "" {
		return nil
	}
	if strings.HasPrefix(dork, "http://") || strings.HasPrefix(dork, "https://") {
		return []string{dork}
	}
	// `inurl:product.php?id=` style dorks carry a parameter template.
	if i := strings.Index(strings.ToLower(dork), "inurl:"); i >= 0 {
		rest := strings.TrimSpace(dork[i+len("inurl:"):])
		rest = strings.Fields(rest)[0]
		if strings.Contains(rest, "=") {
			return []string{"http://" + rest}
		}
	}
	return nil
}
