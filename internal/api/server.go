// Package api is the REST surface — the equivalent of sqlmapapi.py, with the
// same task lifecycle (new → set options → start → poll → data) but a real
// asynchronous worker pool and server-sent progress.
//
// Endpoints
//
//	GET    /version                        engine + kernel versions
//	GET    /health                         liveness
//	POST   /task/new                       {"taskid":"..."}
//	GET    /task/{id}/status               {"status":"running|stopping|terminated|new"}
//	POST   /task/{id}/option               set options (JSON body, merged)
//	GET    /task/{id}/option               read resolved options
//	POST   /task/{id}/start                start the scan
//	POST   /task/{id}/stop                 cancel it
//	GET    /task/{id}/data                 increments {data:[...]} since last poll
//	GET    /task/{id}/log                  increments {log:[...]}
//	GET    /task/{id}/report               full JSON report
//	DELETE /task/{id}/delete               drop the task
//
// Security model: options are an allowlist, not a denylist. Anything that
// executes local code, reads/writes local files, or escalates to command
// execution (os-cmd, preprocess, eval-code, *-file, output-dir, server,
// api-key, ...) is refused, including smuggled spellings like "os-cmd=id".
// Without an API key the server only binds loopback and only answers
// loopback Host headers (DNS-rebinding defence).
package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xqlmap/xqlmap/internal/cli"
	"github.com/xqlmap/xqlmap/internal/logx"
	"github.com/xqlmap/xqlmap/internal/scan"
)

const (
	maxOptionBody = 1 << 20
	maxTasks      = 256
	taskTTL       = time.Hour
)

// Task is one scan job.
type Task struct {
	ID      string
	Created time.Time
	Options *cli.Options

	mu       sync.Mutex
	status   string // new | running | stopping | terminated
	gen      int    // run generation; only the owning goroutine may finish
	err      string
	data     []json.RawMessage
	logs     []string
	report   *scan.Report
	cancel   context.CancelFunc
	finished time.Time
	dataCur  int
	logCur   int
	optBody  map[string]any // merged option JSON, reparsed on each update
}

// Server holds the task registry.
type Server struct {
	mu      sync.Mutex
	tasks   map[string]*Task
	key     string
	maxConc int
	sem     chan struct{}
	log     *logx.Logger

	baseCtx context.Context
	wg      sync.WaitGroup
}

// New builds an API server. `key` may be empty to disable auth (loopback only).
func New(key string, maxConcurrent int, l *logx.Logger) *Server {
	if maxConcurrent < 1 {
		maxConcurrent = 4
	}
	return &Server{
		tasks:   map[string]*Task{},
		key:     key,
		maxConc: maxConcurrent,
		sem:     make(chan struct{}, maxConcurrent),
		log:     l,
	}
}

// Handler returns the mux.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/version", s.auth(s.handleVersion))
	mux.HandleFunc("/health", s.handleHealth) // unauthenticated: load balancers
	mux.HandleFunc("/task/new", s.auth(s.handleNew))
	mux.HandleFunc("/task/", s.auth(s.handleTask))
	return s.hostGuard(mux)
}

// hostGuard rejects non-loopback Host headers when no key is set, so a
// malicious web page cannot drive the API via DNS rebinding.
func (s *Server) hostGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.key == "" && !isLoopbackHost(r.Host) {
			writeJSON(w, http.StatusForbidden, map[string]any{"success": false, "message": "loopback Host required when no API key is set"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.key != "" {
			got := ""
			if scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " "); ok &&
				strings.EqualFold(scheme, "Bearer") {
				got = strings.TrimSpace(token)
			}
			// Hash both sides so the comparison is constant-time regardless
			// of length. No ?key= support: URLs leak into logs and history.
			gotHash := sha256.Sum256([]byte(got))
			keyHash := sha256.Sum256([]byte(s.key))
			if subtle.ConstantTimeCompare(gotHash[:], keyHash[:]) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"success": false, "message": "invalid or missing API key"})
				return
			}
		}
		h(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func methodOnly(w http.ResponseWriter, r *http.Request, methods ...string) bool {
	for _, m := range methods {
		if r.Method == m {
			return true
		}
	}
	w.Header().Set("Allow", strings.Join(methods, ", "))
	writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "method not allowed"})
	return false
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	if !methodOnly(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, 200, map[string]any{
		"success": true,
		"version": cli.Version,
		"engine":  "rust+go",
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if !methodOnly(w, r, http.MethodGet) {
		return
	}
	// Deliberately minimal: this endpoint is unauthenticated.
	writeJSON(w, 200, map[string]any{"healthy": true})
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Server) handleNew(w http.ResponseWriter, r *http.Request) {
	if !methodOnly(w, r, http.MethodPost) {
		return
	}
	id, err := newID()
	if err != nil {
		writeJSON(w, 500, map[string]any{"success": false, "message": "could not allocate task id"})
		return
	}
	t := &Task{ID: id, Created: time.Now().UTC(), Options: cli.Defaults(), status: "new", optBody: map[string]any{}}
	s.mu.Lock()
	// Opportunistic TTL sweep + hard cap, so task creation cannot grow the
	// registry without bound.
	now := time.Now()
	for tid, old := range s.tasks {
		old.mu.Lock()
		expired := old.status == "terminated" && now.Sub(old.finished) > taskTTL
		old.mu.Unlock()
		if expired {
			delete(s.tasks, tid)
		}
	}
	if len(s.tasks) >= maxTasks {
		s.mu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"success": false, "message": "too many tasks"})
		return
	}
	s.tasks[t.ID] = t
	s.mu.Unlock()
	s.log.InfoKV("api task created", map[string]any{"task": t.ID})
	writeJSON(w, 200, map[string]any{"success": true, "taskid": t.ID})
}

// splitTaskPath returns (id, action).
func splitTaskPath(p string) (string, string) {
	rest := strings.TrimPrefix(p, "/task/")
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) == 1 {
		return parts[0], ""
	}
	return parts[0], parts[1]
}

func (s *Server) get(id string) *Task {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tasks[id]
}

func (s *Server) handleTask(w http.ResponseWriter, r *http.Request) {
	id, action := splitTaskPath(r.URL.Path)
	t := s.get(id)
	if t == nil {
		writeJSON(w, 404, map[string]any{"success": false, "message": "task not found"})
		return
	}
	switch action {
	case "status":
		if !methodOnly(w, r, http.MethodGet) {
			return
		}
		t.mu.Lock()
		st := map[string]any{"success": true, "status": t.status}
		if t.err != "" {
			st["error"] = t.err
		}
		t.mu.Unlock()
		writeJSON(w, 200, st)

	case "option":
		s.handleOption(w, r, t)

	case "start":
		if !methodOnly(w, r, http.MethodPost) {
			return
		}
		s.handleStart(w, r, t)

	case "stop":
		if !methodOnly(w, r, http.MethodPost) {
			return
		}
		t.mu.Lock()
		if t.status == "running" && t.cancel != nil {
			t.cancel()
			// Not "terminated" yet: the goroutine is still unwinding, and
			// a start in this window must not launch a second scan.
			t.status = "stopping"
		}
		st := t.status
		t.mu.Unlock()
		writeJSON(w, 200, map[string]any{"success": true, "status": st})

	case "data":
		if !methodOnly(w, r, http.MethodGet) {
			return
		}
		t.mu.Lock()
		items := append([]json.RawMessage{}, t.data[t.dataCur:]...)
		t.dataCur = len(t.data)
		t.mu.Unlock()
		writeJSON(w, 200, map[string]any{"success": true, "data": items})

	case "log":
		if !methodOnly(w, r, http.MethodGet) {
			return
		}
		t.mu.Lock()
		lines := append([]string{}, t.logs[t.logCur:]...)
		t.logCur = len(t.logs)
		t.mu.Unlock()
		writeJSON(w, 200, map[string]any{"success": true, "log": lines})

	case "report":
		if !methodOnly(w, r, http.MethodGet) {
			return
		}
		t.mu.Lock()
		rep := t.report
		t.mu.Unlock()
		if rep == nil {
			writeJSON(w, 200, map[string]any{"success": false, "message": "scan has not finished"})
			return
		}
		writeJSON(w, 200, map[string]any{"success": true, "report": rep})

	case "delete":
		if !methodOnly(w, r, http.MethodDelete, http.MethodPost) {
			return
		}
		t.mu.Lock()
		t.gen++ // invalidate the running goroutine's finish
		if t.cancel != nil {
			t.cancel()
		}
		t.mu.Unlock()
		s.mu.Lock()
		delete(s.tasks, id)
		s.mu.Unlock()
		writeJSON(w, 200, map[string]any{"success": true})

	default:
		writeJSON(w, 404, map[string]any{"success": false, "message": "unknown action"})
	}
}

// allowedOptions is the API option allowlist. Everything not listed — local
// code execution (preprocess, eval-code), local file access (*-file,
// output-dir, config, tamper-import), command execution (os-*,
// i-am-authorized), server control (server, api-key), direct DB connections
// and interactive modes — is refused.
var allowedOptions = map[string]bool{
	"url": true, "data": true, "method": true, "cookie": true, "param": true,
	"header": true, "user-agent": true, "agent": true, "mobile": true,
	"random-agent": true, "level": true, "risk": true, "technique": true,
	"dbms": true, "tamper": true, "threads": true, "delay": true,
	"timeout": true, "retries": true, "proxy": true, "proxy-user": true,
	"follow-redirects": true, "ignore-redirects": true, "insecure": true,
	"auto": true, "spider": true, "spider-depth": true, "waf": true,
	"escalate": true, "max-targets": true, "min-score": true,
	"dump-params": true, "get-dbs": true, "get-tables": true,
	"get-columns": true, "get-dump-all": true, "dump": true, "db": true,
	"table": true, "tbl": true, "col": true, "user": true, "exclude": true,
	"json": true, "silent": true, "verbose": true, "batch": true,
	"http2": true, "chunked": true, "hpp": true, "host": true,
	"referer": true, "safe-url": true, "safe-freq": true,
	"fresh-queries": true, "no-cast": true, "hex-convert": true,
	"no-escape": true, "force-ssl": true, "abort-code": true,
	"ignore-code": true, "ignore-timeouts": true, "keep-alive": true,
	"null-connection": true, "retry-on": true, "abort-on-empty": true,
	"r-param": true, "param-exclude": true, "skip-static": true,
	"test-filter": true, "test-skip": true, "second-url": true,
	"time-sec": true, "prefix": true, "suffix": true, "os": true,
	"u-char": true, "u-cols": true, "no-fail-on-findings": true,
}

var optionKeyRe = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)

// optionBody accepts the same shape as sqlmapapi: {key: value, ...}.
// Successive POSTs merge; a rejected update leaves the old options intact.
func (s *Server) handleOption(w http.ResponseWriter, r *http.Request, t *Task) {
	if r.Method == http.MethodGet {
		t.mu.Lock()
		raw, err := json.Marshal(t.Options)
		t.mu.Unlock()
		if err != nil {
			writeJSON(w, 500, map[string]any{"success": false, "message": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"success":true,"options":`))
		_, _ = w.Write(raw)
		_, _ = w.Write([]byte("}\n"))
		return
	}
	if !methodOnly(w, r, http.MethodPost) {
		return
	}
	t.mu.Lock()
	running := t.status == "running" || t.status == "stopping"
	t.mu.Unlock()
	if running {
		writeJSON(w, 409, map[string]any{"success": false, "message": "task is running; stop it before changing options"})
		return
	}
	var body map[string]any
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxOptionBody))
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, 400, map[string]any{"success": false, "message": "invalid JSON: " + err.Error()})
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeJSON(w, 400, map[string]any{"success": false, "message": "trailing data after JSON body"})
		return
	}
	// Validate keys against the allowlist before anything is built from
	// them. A key like "os-cmd=id" must not reach the argv builder, where
	// the parser would split it back into flag + value.
	normalised := map[string]any{}
	for k, v := range body {
		if !optionKeyRe.MatchString(k) {
			writeJSON(w, 403, map[string]any{"success": false, "message": "option name not allowed: " + k})
			return
		}
		name := strings.ReplaceAll(k, "_", "-")
		if !allowedOptions[name] {
			writeJSON(w, 403, map[string]any{
				"success": false,
				"message": "option " + name + " is not available through the API by design",
			})
			return
		}
		normalised[name] = v
	}
	t.mu.Lock()
	merged := map[string]any{}
	for k, v := range t.optBody {
		merged[k] = v
	}
	for k, v := range normalised {
		merged[k] = v
	}
	t.mu.Unlock()

	var argv []string
	for k, v := range merged {
		flag := "--" + k
		switch val := v.(type) {
		case bool:
			argv = append(argv, flag+"="+strconv.FormatBool(val))
		case float64:
			argv = append(argv, flag+"="+strconv.FormatFloat(val, 'f', -1, 64))
		case string:
			argv = append(argv, flag+"="+val)
		case []any:
			for _, item := range val {
				str, ok := item.(string)
				if !ok {
					writeJSON(w, 400, map[string]any{"success": false, "message": "unsupported value type for " + k})
					return
				}
				argv = append(argv, flag+"="+str)
			}
		default:
			writeJSON(w, 400, map[string]any{"success": false, "message": "unsupported value type for " + k})
			return
		}
	}
	argv = append(argv, "--batch")
	opts, err := cli.Parse(argv)
	if err != nil {
		writeJSON(w, 400, map[string]any{"success": false, "message": err.Error()})
		return
	}
	// Defence in depth: even if the allowlist and parser drift apart, a
	// task must never carry escalation or local-code settings.
	opts.OSCmd, opts.OSShell, opts.Authorized = "", false, false
	opts.EvalCode, opts.ConfigFile, opts.TamperImport = "", "", ""
	opts.OutputDir, opts.SessionFile, opts.TrafficFile = "", "", ""
	opts.Serve, opts.APIKey, opts.Direct, opts.SecondReq = "", "", "", ""
	delete(opts.Raw, "preprocess")
	delete(opts.Raw, "postprocess")
	t.mu.Lock()
	if t.status == "running" || t.status == "stopping" {
		t.mu.Unlock()
		writeJSON(w, 409, map[string]any{"success": false, "message": "task started while options were being set"})
		return
	}
	t.Options = opts
	t.optBody = merged
	t.mu.Unlock()
	writeJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request, t *Task) {
	t.mu.Lock()
	if t.status == "running" || t.status == "stopping" {
		t.mu.Unlock()
		writeJSON(w, 409, map[string]any{"success": false, "message": "task already running"})
		return
	}
	if len(t.Options.Targets()) == 0 && !t.Options.Spider {
		t.mu.Unlock()
		writeJSON(w, 400, map[string]any{"success": false, "message": "no target configured (set 'url' first)"})
		return
	}
	parent := s.baseCtx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	t.cancel = cancel
	t.status = "running"
	t.err = ""
	t.gen++
	gen := t.gen
	opts := t.Options.Clone()
	t.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		case <-ctx.Done():
			s.finish(t, gen, nil, "cancelled")
			return
		}
		runner, err := scan.New(opts, s.log)
		if err != nil {
			s.finish(t, gen, nil, err.Error())
			return
		}
		rep, err := runner.Run(ctx, t.ID)
		if err != nil {
			s.finish(t, gen, nil, err.Error())
			return
		}
		s.finish(t, gen, rep, "")
	}()

	writeJSON(w, 200, map[string]any{"success": true, "engineid": t.ID})
}

func (s *Server) finish(t *Task, gen int, rep *scan.Report, errMsg string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if gen != t.gen {
		return // a newer run (or delete) owns this task now
	}
	t.status = "terminated"
	t.finished = time.Now().UTC()
	if errMsg != "" {
		t.err = errMsg
		t.logs = append(t.logs, "error: "+errMsg)
	}
	if rep != nil {
		t.report = rep
		for _, f := range rep.Findings {
			b, _ := json.Marshal(f)
			t.data = append(t.data, b)
		}
		t.logs = append(t.logs, fmt.Sprintf("scan finished: %d finding(s)", len(rep.Findings)))
	}
}

// Serve runs the API until ctx is cancelled. Without a key it refuses to
// bind anything but loopback.
func (s *Server) Serve(ctx context.Context, addr string) error {
	if s.key == "" && !isLoopbackHost(addr) {
		return fmt.Errorf("refusing to serve the API on %s without --api-key (loopback only)", addr)
	}
	s.baseCtx = ctx
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	s.log.Infof("REST API listening on http://%s  (auth: %v, capacity: %d)",
		addr, s.key != "", s.maxConc)
	err := srv.ListenAndServe()
	// Task contexts derive from ctx, so they are already cancelled; wait
	// briefly for them to unwind instead of abandoning them mid-scan.
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		s.log.Warnf("API shutdown: tasks still unwinding after 10s")
	}
	if err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
