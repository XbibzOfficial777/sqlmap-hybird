// Package scan wires the whole pipeline together. `--auto` is just this
// pipeline with every stage enabled and heuristics choosing level/risk.
package scan

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/xqlmap/xqlmap/internal/session"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/xqlmap/xqlmap/internal/cli"
	"github.com/xqlmap/xqlmap/internal/detect"
	"github.com/xqlmap/xqlmap/internal/enum"
	"github.com/xqlmap/xqlmap/internal/httpx"
	"github.com/xqlmap/xqlmap/internal/kernel"
	"github.com/xqlmap/xqlmap/internal/logx"
	"github.com/xqlmap/xqlmap/internal/osx"
	"github.com/xqlmap/xqlmap/internal/payload"
	"github.com/xqlmap/xqlmap/internal/report"
	"github.com/xqlmap/xqlmap/internal/shell"
	"github.com/xqlmap/xqlmap/internal/spider"
	"github.com/xqlmap/xqlmap/internal/sqlo"
	"github.com/xqlmap/xqlmap/internal/target"
	"github.com/xqlmap/xqlmap/internal/waf"
)

// Report is the final machine-readable artifact.
type Report struct {
	Version    string           `json:"version"`
	StartedAt  time.Time        `json:"started_at"`
	DurationMS int64            `json:"duration_ms"`
	Targets    []string         `json:"targets"`
	WAF        any              `json:"waf,omitempty"`
	Discover   map[string]any   `json:"discovery,omitempty"`
	Findings   []detect.Finding `json:"findings"`
	// Unreached lists targets that could not be contacted at all. A run where
	// every target was unreachable is a runtime failure, not a clean bill of
	// health — the distinction matters when this is wired into CI.
	Unreached []string `json:"unreached,omitempty"`
	// Inconclusive lists targets that were reached but could not be judged
	// (their own baseline answered 5xx). "Clean" would be a false claim there.
	Inconclusive []detect.Inconclusive `json:"inconclusive,omitempty"`
	Enumerated   []enum.Enumeration    `json:"enumerated,omitempty"`
	Stats        map[string]any        `json:"stats"`
}

// Runner holds the session.
type Runner struct {
	Opts *cli.Options
	Log  *logx.Logger
	HTTP *httpx.Client

	// out is where human-facing output goes; nil means os.Stdout.
	out io.Writer

	// Session is the resume store (--session-file). Optional: a nil store means
	// every run is independent, which is the default.
	Session *session.Store
}

func New(o *cli.Options, l *logx.Logger) (*Runner, error) {
	if err := prepareNetworkFlags(o, l); err != nil {
		return nil, err
	}
	h, err := httpx.New(o)
	if err != nil {
		return nil, err
	}
	return &Runner{Opts: o, Log: l, HTTP: h}, nil
}

// splitList splits a comma/space separated list, dropping empties.
func splitList(v string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(v, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';'
	}) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// truthyOpt reads a boolean out of the compatibility store.
func truthyOpt(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "no", "off":
		return false
	}
	return true
}

// prepareNetworkFlags resolves the flags that describe *how* to reach the target
// before the client is built: --tor/--tor-port/--tor-type, --proxy-file,
// --load-cookies and --auth-*. Each one either produces a usable setting or an
// error; none of them is allowed to be silently ignored.
func prepareNetworkFlags(o *cli.Options, l *logx.Logger) error {
	if tor := o.TorProxy(); tor != "" {
		if o.Proxy != "" && o.Proxy != tor {
			l.Warnf("--tor overrides --proxy (%s)", o.Proxy)
		}
		o.Proxy = tor
		if err := o.ParseAuth(); err != nil {
			return err
		}
		return nil
	}
	if len(o.SafeURLs) == 0 && o.Raw["safe-url"] != "" {
		o.SafeURLs = []string{o.Raw["safe-url"]}
	}
	if o.Raw["load-cookies"] != "" {
		cs, err := cli.LoadCookies(o.Raw["load-cookies"])
		if err != nil {
			return err
		}
		hdr := cli.CookieHeader(cs, hostOf(o.URL))
		if hdr != "" {
			if o.Cookie != "" {
				o.Cookie = o.Cookie + "; " + hdr
			} else {
				o.Cookie = hdr
			}
		}
	}
	// --msf-path and --tmp-dir are validated here so a typo is a startup error
	// rather than a failure halfway through an extraction.
	if _, err := report.MSFPath(o.Raw["msf-path"]); err != nil {
		return err
	}
	if dir, err := enum.ResolveTmpDir(o.Raw["tmp-dir"]); err != nil {
		return err
	} else if dir != "" {
		o.TmpDir = dir
	}
	if _, _, err := o.AuthFromFile(); err != nil {
		return err
	}
	// --murphy-rate only accepts 2..100; a bad value is a usage error.
	if _, err := enum.ParseMurphyRate(o.Raw["murphy-rate"]); err != nil {
		return err
	}
	if o.Raw["force-dns"] != "" {
		l.Debugf("--force-dns: resolver pinned to parameter %q", o.Raw["force-dns"])
	}
	return o.ParseAuth()
}

// findPoint locates the injection point a finding refers to, so a stage can act
// on it without re-parsing the target.
func findPoint(t *target.Target, f detect.Finding) *target.Point {
	for i := range t.Points {
		if t.Points[i].Name == f.Param && (f.Location == "" || t.Points[i].Location == f.Location) {
			return &t.Points[i]
		}
	}
	return nil
}

// hostOf returns host:port of a URL, or "" when it is not parseable.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

// scanFingerprint describes how a target was tested. A session record is only
// reusable when this matches: the same URL probed with a different method, a
// different POST body, a narrower technique set or a different level reached a
// different conclusion, so its "done" flag would be meaningless.
func (r *Runner) scanFingerprint(raw string) string {
	tech := strings.ToUpper(r.Opts.Technique)
	if tech == "" {
		tech = "BEUSTQ"
	}
	parts := []string{
		"v1",
		raw,
		strings.ToUpper(r.Opts.Method),
		hashBody(r.Opts.Data),
		"L" + itoa(r.Opts.Level),
		"R" + itoa(r.Opts.Risk),
		tech,
		strings.Join(r.Opts.Tamper, ","),
		r.Opts.DBMS,
	}
	return strings.Join(parts, "|")
}

// hashBody keeps a POST body out of the session file while still noticing that
// it changed.
func hashBody(b string) string {
	if b == "" {
		return "-"
	}
	sum := sha256.Sum256([]byte(b))
	return hex.EncodeToString(sum[:6])
}

func itoa(n int) string { return strconv.Itoa(n) }

// formRequest is the method and body a discovered form needs.
type formRequest struct {
	Method string
	Body   string
}

// Run executes the pipeline and returns a report.
func (r *Runner) Run(ctx context.Context, sessionID string) (*Report, error) {
	start := time.Now()
	// --time-limit is a hard wall-clock budget: the run stops where it is and
	// reports what it found so far, which is what a scheduled scan needs.
	if limit, err := r.Opts.TimeLimit(); err != nil {
		return nil, err
	} else if limit > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}
	rep := &Report{Version: cli.Version, StartedAt: start, Stats: map[string]any{}}
	defer r.HTTP.Close()
	// Every exit path owes the caller real counters: an early return used to
	// print `requests=<nil>`, which reads as "no requests were made" when in
	// fact the run had already spent hundreds.
	defer func() {
		reqs, errs := r.HTTP.Stats()
		rep.DurationMS = time.Since(start).Milliseconds()
		rep.Stats["requests"] = reqs
		rep.Stats["errors"] = errs
		rep.Stats["findings"] = len(rep.Findings)
		rep.Stats["rps"] = float64(reqs) / (float64(rep.DurationMS)/1000.0 + 0.001)
	}()

	// formBodies carries the POST body each discovered form (or HAR entry)
	// needs. Without it such a target degrades to a bare URL with no
	// parameters to test.
	var formBodies map[string]formRequest

	targets := r.Opts.Targets()
	if r.Opts.BulkErr != nil {
		return nil, r.Opts.BulkErr
	}
	// --har-file: a recorded browser session is a target list.
	if har := r.Opts.Raw["har-file"]; har != "" {
		entries, err := target.EntriesFromHAR(har)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			targets = append(targets, e.URL)
			if e.Body != "" {
				if formBodies == nil {
					formBodies = map[string]formRequest{}
				}
				formBodies[e.URL] = formRequest{Method: e.Method, Body: e.Body}
			}
			if e.Cookie != "" && r.Opts.Cookie == "" {
				r.Opts.Cookie = e.Cookie
			}
		}
		r.Log.Debugf("har file %s: %d target(s)", har, len(entries))
	}
	// -r/--request-file describes the whole request (method, body, headers,
	// cookies), so it replaces the individual -u/-d/-H/-C flags instead of
	// competing with them.
	if rf := r.Opts.Raw["request-file"]; rf != "" {
		req, err := target.ParseRequestFile(rf)
		if err != nil {
			return nil, err
		}
		for k, v := range req.Headers {
			if _, exists := r.Opts.Headers[k]; !exists {
				r.Opts.Headers[k] = v
			}
		}
		r.Opts.Method = req.Method
		r.Opts.Data = req.Body
		if req.Cookie != "" && r.Opts.Cookie == "" {
			r.Opts.Cookie = req.Cookie
		}
		targets = append([]string{req.URL}, targets...)
		r.Log.Debugf("request file %s: %s %s", rf, req.Method, req.URL)
	}
	rep.Targets = targets
	if len(targets) == 0 && !r.Opts.Spider {
		return nil, errors.New("no targets to scan")
	}

	// Advanced techniques state their preconditions before anything runs, so a
	// missing piece is visible at the top of the log instead of at the end.
	osx.EmitAdvancedNotes(r.Opts, r.Log)

	// ---- stage 0: import original sqlmap tamper scripts (Rust parses the AST-lite)
	if r.Opts.TamperImport != "" {
		n, err := importTampers(r.Opts.TamperImport, r.Log)
		if err != nil {
			r.Log.Warnf("tamper import: %v", err)
		} else {
			r.Log.Infof("imported %d tamper script(s) from %s", n, r.Opts.TamperImport)
			rep.Stats["tamper_imported"] = n
		}
	}

	// ---- stage 1: WAF fingerprint on the primary target
	var chain []string
	if truthyOpt(r.Opts.Raw["skip-waf"]) {
		// --skip-waf: the operator already knows the target's defence, so the
		// fingerprint probes would only add noise (and WAF log entries).
		r.Log.Debugf("waf fingerprinting skipped (--skip-waf)")
	} else if r.Opts.WAFDetect && len(targets) > 0 {
		res, err := waf.Detect(ctx, r.HTTP, r.Log, targets[0])
		if err != nil {
			r.Log.Debugf("waf detect: %v", err)
		} else {
			rep.WAF = res
			chain = waf.ChainFor(res, r.Opts.Tamper)
		}
	}
	if len(chain) == 0 {
		chain = r.Opts.Tamper
	}

	// ---- stage 2: parameter discovery (passive + active)
	if r.Opts.Spider || r.Opts.Auto {
		seeds := targets
		if len(seeds) == 0 {
			return nil, errors.New("--spider needs at least one seed URL")
		}
		// --crawl-depth was parsed and ignored: the spider always ran at its own
		// default depth. A depth the user asked for is a scope decision.
		depth, err := r.Opts.CrawlDepth()
		if err != nil {
			return nil, err
		}
		disc := spider.New(r.Log, time.Duration(r.Opts.TimeoutMS)*time.Millisecond,
			r.Opts.MaxTargets*40, r.Opts.MaxTargets*4, r.Opts.MinScore, depth)
		// --crawl-exclude keeps the spider out of paths the user does not own or
		// does not want touched (logout links, admin areas, mailto: handlers).
		if ex := r.Opts.CrawlExclude(); len(ex) > 0 {
			disc = disc.WithExclude(ex)
			r.Log.Infof("discovery: excluding %d pattern(s) via --crawl-exclude", len(ex))
		}
		cands, stats, err := disc.Run(ctx, seeds)
		if err != nil {
			r.Log.Warnf("discovery: %v", err)
		}
		rep.Discover = stats
		rep.Stats["discovered"] = len(cands)
		if len(cands) > 0 {
			r.Log.InfoKV("discovery complete", map[string]any{"candidates": len(cands)})
			for i, c := range cands {
				if i >= r.Opts.MaxTargets {
					break
				}
				r.Log.Infof("[%s] %s  score=%d params=%v", c.Priority, c.URL, c.Score, c.Params)
				targets = append(targets, c.URL)
			}
		}
		if r.Opts.DumpParams {
			out, _ := spider.Render(cands)
			fmt.Fprintln(os.Stdout, out)
			return rep, nil
		}
	}

	// --traffic-file: every exchange of the run is logged, so it can be replayed
	// with -r later. Opened before detection so a crash still leaves the trail.
	var traffic *report.TrafficFile
	if path := r.Opts.Raw["traffic-file"]; path != "" {
		tf, err := report.OpenTraffic(path)
		if err != nil {
			return nil, err
		}
		traffic = tf
		defer func() {
			if err := traffic.Close(); err != nil {
				r.Log.Warnf("traffic file: %v", err)
			}
		}()
		r.HTTP.SetRecorder(func(rec httpx.TrafficRecord) {
			traffic.Record(report.TrafficRecord{
				Method: rec.Method, URL: rec.URL, Headers: rec.Headers, Body: rec.Body,
				Status: rec.Status, Length: rec.Length,
				ElapsedMS: rec.Elapsed.Milliseconds(), Error: rec.Error,
			})
		})
	}

	// --forms: a page with no query string hides its injection points in a form,
	// so the forms are discovered and become targets of their own.
	if truthyOpt(r.Opts.Raw["forms"]) {
		for _, seed := range append([]string(nil), targets...) {
			forms, ferr := target.FormsFromURL(r.HTTP.HTTPClient(), seed)
			if ferr != nil {
				r.Log.Warnf("--forms %s: %v", seed, ferr)
				continue
			}
			for _, f := range forms {
				var kv []string
				for _, p := range f.Params {
					kv = append(kv, p.Name+"="+p.Value)
				}
				encoded := strings.Join(kv, "&")
				if f.Method == http.MethodGet {
					sep := "?"
					if strings.Contains(f.Action, "?") {
						sep = "&"
					}
					targets = append(targets, f.Action+sep+encoded)
					continue
				}
				// A POST form is a target in its own right: its parameters live
				// in the body, so the URL alone tests nothing. Record the body
				// and method alongside the URL instead of printing "pass
				// --data=..." and moving on, which tested nothing at all.
				if formBodies == nil {
					formBodies = map[string]formRequest{}
				}
				if prev, ok := formBodies[f.Action]; !ok || len(encoded) > len(prev.Body) {
					formBodies[f.Action] = formRequest{Method: f.Method, Body: encoded}
				}
				targets = append(targets, f.Action)
				r.Log.Infof("form %s %s (%d params) queued as a target (body=%q)",
					f.Method, f.Action, len(f.Params), encoded)
			}
		}
	}

	// --scope: a scan that touches URLs outside the operator's scope is a scope
	// violation, so the filter is applied before anything is tested.
	inScope, err := r.Opts.Scope()
	if err != nil {
		return nil, err
	}
	kept := make([]string, 0, len(targets))
	for _, t := range targets {
		if inScope(t) {
			kept = append(kept, t)
		} else {
			r.Log.Infof("out of scope, not tested: %s", t)
		}
	}
	if len(kept) == 0 && len(targets) > 0 {
		return nil, errors.New("--scope excluded every target")
	}
	targets = kept

	// ---- stage 3: detection on every candidate
	eng := detect.New(r.Log, r.HTTP, r.Opts)
	eng.SetChain(chain) // split struct:* from classic; raw assignment broke mixed chains
	eng.BaseCtx = ctx
	eng.Hooks = httpx.HookFunc(httpx.Preprocess)
	// The payload-encoding flags are resolved once, here, so every technique sees
	// the same wrapping.
	eng.Wrap = &payload.Wrapper{
		Base64:        truthyOpt(r.Opts.Raw["base64-parameter"]),
		Base64Safe:    truthyOpt(r.Opts.Raw["base64-safe"]),
		SkipURLEncode: truthyOpt(r.Opts.Raw["skip-url-encode"]),
		SkipXMLEncode: truthyOpt(r.Opts.Raw["skip-xml-encode"]),
		BinaryFields:  splitList(r.Opts.Raw["binary-fields"]),
	}
	if eng.Wrap.Base64Safe {
		eng.Wrap.Base64 = true
	}
	// --optimize / --predict-output are extraction-side policies: they change how
	// the blind loop orders and batches its questions, so they are handed to the
	// enumerator below rather than to the detector.
	if r.Opts.SecondURL != "" {
		// The secondary page gets its own client: it must see the payload, not
		// the primary target's cookies.
		if h2, err := httpx.New(r.Opts); err == nil {
			eng.Second = h2
			defer h2.Close()
		}
	}
	// ---- resume: a target the previous run finished is not tested again
	resume := map[string]session.TargetRecord{}
	if r.Session != nil && !truthyOpt(r.Opts.Raw["flush-session"]) {
		resume = r.Session.TargetRecords()
		if len(resume) > 0 {
			r.Log.Infof("resuming: %d target(s) have recorded state", len(resume))
		}
	}
	seen := map[string]bool{}
	for _, raw := range targets {
		if seen[raw] {
			continue
		}
		seen[raw] = true
		fp := r.scanFingerprint(raw)
		if rec, ok := resume[raw]; ok && len(rec.DoneURLs) > 0 && rec.Fingerprint == fp {
			// The previous run reached a conclusion for this exact URL, including
			// the conclusion "nothing injectable". Re-testing it is pure cost.
			restored := detect.RestoreFindings(rec.Findings)
			if len(restored) > 0 {
				eng.AddFindings(restored)
				r.Log.Infof("resumed %s: %d finding(s) from the session store", raw, len(restored))
			} else {
				r.Log.Infof("resumed %s: already tested, no findings recorded", raw)
			}
			continue
		} else if ok && len(rec.DoneURLs) > 0 {
			r.Log.Infof("re-testing %s: the recorded state was produced with a different method/body/level/risk/technique set", raw)
		}
		// A discovered form brings its own method and body; everything else uses
		// the command line's.
		method, data := r.Opts.Method, r.Opts.Data
		if fr, ok := formBodies[raw]; ok {
			method, data = fr.Method, fr.Body
		}
		// --param-del / --cookie-del are applied at parse time: the delimiter
		// decides where parameters are, so patching it in afterwards is too late.
		t, err := target.ParseWithDelims(raw, method, data, r.Opts.Cookie,
			r.Opts.Param, r.Opts.Skip, r.Opts.ParamDel(), r.Opts.CookieDel())
		if err == nil {
			err = t.WithParamExclude(r.Opts.ParamExclude)
		}
		if err == nil {
			err = t.FilterParams(r.Opts.Raw["test-parameter"], r.Opts.Raw["param-filter"],
				r.Opts.Skip, truthyOpt(r.Opts.Raw["skip-static"]))
		}
		if err != nil {
			r.Log.Debugf("skip %s: %v", raw, err)
			continue
		}
		before := len(eng.Findings())
		eng.Scan(ctx, t)
		// Only the findings this target produced belong in its record. Storing
		// the engine's cumulative list here is how a finding for /onlyE leaked
		// into /safe and got "confirmed" again on the next run.
		mine := eng.Findings()[before:]
		if r.Session != nil {
			rec := session.TargetRecord{
				DoneURLs:    []string{raw},
				Fingerprint: fp,
				Findings:    detect.FindingsJSON(mine),
				Updated:     time.Now().UTC().Format(time.RFC3339),
			}
			if err := r.Session.RecordTarget(raw, rec); err != nil {
				r.Log.Debugf("session record %s: %v", raw, err)
			}
		}
	}
	rep.Findings = eng.Findings()
	rep.Unreached = eng.Unreached()
	rep.Inconclusive = eng.InconclusiveTargets()
	// A missing kernel means no technique could be evaluated at all. Saying
	// "nothing injectable" there is a false negative, so the run fails instead.
	if perr := eng.ProbeError(); perr != nil && len(rep.Findings) == 0 {
		return rep, fmt.Errorf("detection kernel unavailable: %w", perr)
	}

	// ---- stage 4: enumeration on the strongest finding
	// The typed fields are not the only way in: --get-tables and friends are
	// compatibility aliases that land in Raw. Gating the whole stage on the typed
	// fields alone made `--dump-all` enumerate nothing at all.
	wantEnum := r.Opts.EnumDBS || r.Opts.EnumTables || r.Opts.EnumColumns || r.Opts.Dump ||
		enum.Requests(r.Opts)
	if wantEnum && len(rep.Findings) > 0 {
		best := rep.Findings[0]
		t, err := target.Parse(best.URL, r.Opts.Method, r.Opts.Data, r.Opts.Cookie, "", "")
		if err == nil {
			// A boolean-only finding carries no dialect. Ask the target directly
			// (sqlmap's fingerprint step) before building any enumeration SQL: a
			// wrong guess does not fail, it returns an empty dump.
			// A boolean-only finding carries no dialect. Take it from any sibling
			// finding that has one, then from the fingerprint, then from --dbms:
			// never from a default.
			if best.DBMS == "" {
				for _, f := range rep.Findings {
					if f.DBMS != "" {
						best.DBMS = f.DBMS
						break
					}
				}
			}
			if best.DBMS == "" {
				best.DBMS = eng.ResolvedDBMS()
			}
			if best.DBMS == "" {
				if pt := findPoint(t, best); pt != nil {
					best.DBMS = eng.Fingerprint(ctx, t, *pt)
				}
			}
			if best.DBMS == "" {
				best.DBMS = r.Opts.DBMS
			}
			en := &enum.Enumerator{Log: r.Log, HTTP: r.HTTP, Opts: r.Opts, Target: t,
				Optimize:      truthyOpt(r.Opts.Raw["optimize"]),
				PredictOutput: truthyOpt(r.Opts.Raw["predict-output"])}
			// The payload is the cache key: extraction is only reusable while the
			// confirmed payload is the same, because a different payload is a
			// different oracle.
			cacheKey := best.URL + "|" + best.Param + "|" + best.Payload
			var restored *session.EnumRecord
			if r.Session != nil {
				for _, rec := range r.Session.TargetRecords() {
					if rec.Enumeration != nil && rec.Enumeration.Payload == cacheKey {
						restored = rec.Enumeration
						break
					}
				}
			}
			var result *enum.Enumeration
			var runErr error
			if restored != nil && (len(restored.Rows) > 0 || len(restored.Tables) > 0) {
				r.Log.Infof("resumed extraction for %s from the session store (no requests spent)", best.Param)
				result = &enum.Enumeration{
					DBMS: restored.DBMS, Tables: restored.Tables,
					Columns: restored.Columns, Rows: restored.Rows,
					Extra: map[string]string{"resumed": "true"},
				}
				// A resumed dump still owes the caller its file: writing reports is
				// not part of "what we had to ask the target", so it happens for a
				// cached result exactly as for a live one.
				if td := restored.TablesDump; len(td) > 0 {
					result.TablesDump = td
				} else if restored.Table != "" && len(restored.Rows) > 0 {
					result.TablesDump = []enum.TableDump{{Table: restored.Table, Columns: restored.Columns, Rows: restored.Rows}}
				}
			} else if e, err := en.Run(ctx, best); err == nil {
				// The report must say which dialect the rows were read with, even
				// when the finding itself was technique-only and carried no DBMS.
				if e.DBMS == "" {
					e.DBMS = best.DBMS
				}
				result = e
				if r.Session != nil {
					rec := r.Session.TargetRecords()[best.URL]
					rec.Enumeration = &session.EnumRecord{
						Payload: cacheKey, DBMS: e.DBMS, Tables: e.Tables,
						Columns: e.Columns, Rows: e.Rows, Table: r.Opts.Table,
						TablesDump: e.TablesDump,
					}
					if err := r.Session.RecordTarget(best.URL, rec); err != nil {
						r.Log.Debugf("session enumeration: %v", err)
					}
				}
			}
			if result != nil {
				rep.Enumerated = append(rep.Enumerated, *result)
				if format := r.Opts.Raw["dump-format"]; format != "" || r.Opts.Raw["dump-file"] != "" ||
					r.Opts.OutputDir != "" {
					path, werr := report.WriteDump(result, r.Opts.OutputDir, time.Now().Format("20060102-150405"),
						report.DumpOptions{
							Format:  format,
							Delim:   r.Opts.Raw["csv-del"],
							Charset: r.Opts.Raw["charset"],
							Out:     r.Opts.Raw["dump-file"],
						})
					if werr != nil {
						r.Log.Warnf("dump: %v", werr)
					} else {
						r.Log.Infof("dump written to %s", path)
						rep.Stats["dump_file"] = path
					}
				}
			} else {
				runErr = err
			}
			if runErr != nil {
				r.Log.Warnf("enumeration: %v", runErr)
			}
		}
	}

	// ---- stage 5: command execution (opt-in, gated, always cleaned up)
	if (r.Opts.OSCmd != "" || r.Opts.OSShell) && len(rep.Findings) > 0 {
		if err := r.runCommand(ctx, rep.Findings[0]); err != nil {
			r.Log.Warnf("command execution: %v", err)
		}
	}

	// ---- stage 5b: statement-level actions (--sql-query, --file-read, metadata)
	if sqlo.Requests(r.Opts) && len(rep.Findings) > 0 {
		r.Log.Debugf("statement actions requested")
		best := rep.Findings[0]
		if t, err := target.Parse(best.URL, r.Opts.Method, r.Opts.Data, r.Opts.Cookie, "", ""); err == nil {
			sh, serr := shell.New(r.Log, r.HTTP, r.Opts, t, best, r.stdout())
			if serr != nil {
				r.Log.Warnf("statement channel: %v", serr)
			} else {
				dbms := best.DBMS
				if r.Opts.DBMS != "" {
					dbms = r.Opts.DBMS
				}
				if dbms == "" {
					dbms = sh.DBMS // shell.New already resolved the dialect
				}
				if d, _, _, err := kernel.NormalizeDialect(dbms); err == nil && d != "" {
					dbms = d
				}
				rq := &sqlo.Runner{Shell: sh, Opts: r.Opts, DBMS: dbms,
					Authorized: r.Opts.Authorized,
					Out: func(f string, a ...any) {
						fmt.Fprintf(r.stdout(), f, a...)
					}}
				if err := rq.Run(ctx); err != nil {
					r.Log.Warnf("statement action: %v", err)
				}
			}
		}
	}

	// ---- stage 6: interactive shell against the strongest finding
	if r.Opts.Shell && len(rep.Findings) > 0 {
		best := rep.Findings[0]
		if t, err := target.Parse(best.URL, r.Opts.Method, r.Opts.Data, r.Opts.Cookie, "", ""); err == nil {
			if sh, err := shell.New(r.Log, r.HTTP, r.Opts, t, best, os.Stdout); err == nil {
				if err := sh.Run(ctx, os.Stdin); err != nil {
					r.Log.Warnf("shell: %v", err)
				}
			} else {
				r.Log.Warnf("shell: %v", err)
			}
		}
	}

	// The run's identity is kept so a session file can explain which run wrote
	// it; dropping it silently (the old `_ = sessionID`) made concurrent runs
	// on one file indistinguishable.
	rep.Stats["session_id"] = sessionID
	if r.Session != nil && sessionID != "" {
		r.Session.SetMeta("last_run", map[string]any{
			"id":      sessionID,
			"started": start.UTC().Format(time.RFC3339),
			"targets": len(rep.Targets),
		})
	}

	if r.Opts.OutputDir != "" {
		if err := r.writeArtifacts(rep); err != nil {
			r.Log.Warnf("writing artifacts: %v", err)
		}
	}
	return rep, nil
}

// runCommand applies the kernel's execution plan, runs the requested command,
// and undoes every artefact it created — including when a step fails.
func (r *Runner) runCommand(ctx context.Context, best detect.Finding) error {
	t, err := target.Parse(best.URL, r.Opts.Method, r.Opts.Data, r.Opts.Cookie, "", "")
	if err != nil {
		return err
	}
	if r.Opts.DryRunOS {
		// Preview only: build the plan as if authorised and stop. No request is
		// sent, so this is safe to run anywhere.
		dbms := r.Opts.DBMS
		if dbms == "" {
			dbms = best.DBMS
		}
		if dbms == "" {
			dbms = "mysql"
		}
		plan, render, _, err := kernel.OsPlanFor(dbms, true, r.Opts.OSChannel, r.Opts.OSPath)
		if err != nil {
			return err
		}
		_ = plan
		fmt.Fprintf(r.stdout(), "%s\n", render)
		fmt.Fprintln(r.stdout(), "-- dry run: nothing was sent")
		return nil
	}
	// The acknowledgement gate. Unattended runs need the flag; interactive runs
	// get one explicit question, defaulting to "no". `--answers=...=yes` answers
	// it in advance, which is what makes a scripted run possible without
	// handing out blanket permission.
	if !r.Opts.Authorized {
		if !r.answeredYes("command") && !confirm(r.Log, t.URL(), best.Param) {
			r.Log.Warnf("command execution declined; nothing was sent")
			return nil
		}
		r.Opts.Authorized = true
	}

	transport, canWrite := osx.SelectTransportFor(best.Technique)
	eng, err := osx.New(r.Log, r.Opts, t, best, r.stdout())
	if err != nil {
		return err
	}
	eng.Transport = transport

	plan, render, err := eng.Plan()
	if err != nil {
		return err
	}
	if plan.Unsupported != nil {
		return errors.New(*plan.Unsupported)
	}
	if osx.NeedsWrites(plan) && !canWrite {
		// Say so up front instead of letting every write step fail: a boolean
		// oracle can evaluate expressions, not DDL.
		return errors.New("this plan has to modify the target (UDF/function/config " +
			"registration) but only a boolean oracle is confirmed; re-run with a " +
			"stacked-query technique (--technique=S --risk 2) or use --os-channel=web")
	}
	fmt.Fprintf(r.stdout(), "%s\n", render)
	r.Log.Infof("execution transport: %s", transport)

	runner, err := osx.NewRunner(transport, r.Log, r.HTTP, r.Opts, t, best, plan)
	if err != nil {
		return err
	}
	eng.Run = runner

	applied, applyErr := eng.Apply(ctx, plan)
	// Cleanup is unconditional: a failed apply can still have created state.
	defer func() {
		if errs := eng.Cleanup(ctx, applied); len(errs) > 0 {
			r.Log.Critf("%d cleanup step(s) failed — review the target manually", len(errs))
			for _, e := range errs {
				r.Log.Critf("  %v", e)
			}
		}
	}()
	if applyErr != nil {
		return applyErr
	}

	if r.Opts.OSCmd != "" {
		out, err := eng.Command(ctx, plan, r.Opts.OSCmd)
		if err != nil {
			return err
		}
		fmt.Fprintf(r.stdout(), "%s\n", out)
		return nil
	}
	return eng.Shell(ctx, plan, os.Stdin)
}

// confirm asks once, on a terminal, and defaults to "no" when unattended.
// answeredYes reports whether --answers already approved this prompt. The value
// is sqlmap's format: comma-separated `prompt=answer` pairs.
func (r *Runner) answeredYes(prompt string) bool {
	for _, pair := range strings.Split(r.Opts.Raw["answers"], ",") {
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), prompt) && strings.EqualFold(strings.TrimSpace(v), "yes") {
			return true
		}
	}
	return false
}

func confirm(l *logx.Logger, url, param string) bool {
	if !stdinIsTerminal() {
		l.Critf("refusing to run commands without --i-am-authorized in a non-interactive session")
		return false
	}
	fmt.Fprintf(os.Stdout,
		"\nAbout to attempt command execution on %s (parameter %s).\n"+
			"This writes a UDF/function/config change to the target database and removes it afterwards.\n"+
			"Only continue if you own this system or have written permission.\nType 'yes' to continue: ", url, param)
	var answer string
	fmt.Fscanln(os.Stdin, &answer)
	return strings.EqualFold(strings.TrimSpace(answer), "yes")
}

// SetStdout redirects human-facing output (used by tests and the API worker).
func (r *Runner) SetStdout(w io.Writer) { r.out = w }

func (r *Runner) stdout() io.Writer {
	if r.out != nil {
		return r.out
	}
	return os.Stdout
}

func (r *Runner) writeArtifacts(rep *Report) error {
	dir := r.Opts.OutputDir
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	ts := time.Now().Format("20060102-150405")
	b, _ := json.MarshalIndent(rep, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "report-"+ts+".json"), b, 0o640); err != nil {
		return err
	}
	var lines []byte
	for _, f := range rep.Findings {
		l, _ := json.Marshal(f)
		lines = append(lines, l...)
		lines = append(lines, '\n')
	}
	return os.WriteFile(filepath.Join(dir, "findings-"+ts+".jsonl"), lines, 0o640)
}

// NewSessionID makes a short random id used for the session store.
func NewSessionID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// importTampers reads *.py files from dir and registers them in the Rust
// kernel registry, so --tamper can reference them by name alongside the
// 40 native rules.
func importTampers(dir string, l *logx.Logger) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	var rules []kernel.CustomRule
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".py") || e.Name() == "__init__.py" {
			continue
		}
		src, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".py")
		raw, err := kernel.TamperImport(name, string(src))
		if err != nil {
			l.Debugf("tamper %s: %v", name, err)
			continue
		}
		rule, ok := raw["rule"].(map[string]any)
		if !ok {
			continue
		}
		ops, _ := rule["ops"].([]any)
		if len(ops) == 0 {
			l.Debugf("tamper %s: no literal ops found, skipped", name)
			continue
		}
		cr := kernel.CustomRule{Name: name, Desc: fmt.Sprint(rule["description"])}
		if rx, ok := rule["regex"].(bool); ok {
			cr.Regex = rx
		}
		for _, o := range ops {
			pair, ok := o.([]any)
			if !ok || len(pair) != 2 {
				continue
			}
			cr.Ops = append(cr.Ops, []string{fmt.Sprint(pair[0]), fmt.Sprint(pair[1])})
		}
		rules = append(rules, cr)
	}
	if len(rules) == 0 {
		return 0, errors.New("no importable tamper scripts found")
	}
	return kernel.TamperRegister(rules)
}
