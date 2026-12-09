// Package api is the REST surface — the equivalent of sqlmapapi.py, with the
// same task lifecycle (new → set options → start → poll → data) but a real
// asynchronous worker pool and server-sent progress.
//
// Endpoints
//
//	GET    /version                        engine + kernel versions
//	GET    /health                         liveness + queue depth
//	POST   /task/new                       {"taskid":"..."}
//	GET    /task/{id}/status               {"status":"running|terminated|not running"}
//	POST   /task/{id}/option               set options (JSON body)
//	GET    /task/{id}/option               read resolved options
//	POST   /task/{id}/start                start the scan
//	POST   /task/{id}/stop                 cancel it
//	GET    /task/{id}/data                 increments {data:[...]} since last poll
//	GET    /task/{id}/log                  increments {log:[...]}
//	GET    /task/{id}/report               full JSON report
//	DELETE /task/{id}/delete               drop the task
package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/xqlmap/xqlmap/internal/cli"
	"github.com/xqlmap/xqlmap/internal/logx"
	"github.com/xqlmap/xqlmap/internal/scan"
)

// Task is one scan job.
type Task struct {
	ID      string
	Created time.Time
	Options *cli.Options

	mu       sync.Mutex
	status   string // new | running | terminated
	err      string
	data     []json.RawMessage
	logs     []string
	report   *scan.Report
	cancel   context.CancelFunc
	finished time.Time
	dataCur  int
	logCur   int
}

// Server holds the task registry.
type Server struct {
	mu      sync.Mutex
	tasks   map[string]*Task
	key     string
	maxConc int
	sem     chan struct{}
	log     *logx.Logger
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
	return mux
}

func (s *Server) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.key != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if got == "" {
				got = r.URL.Query().Get("key")
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.key)) != 1 {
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

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"success": true,
		"version": cli.Version,
		"engine":  "rust+go",
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	n := len(s.tasks)
	s.mu.Unlock()
	writeJSON(w, 200, map[string]any{
		"healthy":   true,
		"tasks":     n,
		"in_flight": len(s.sem),
		"capacity":  s.maxConc,
	})
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) handleNew(w http.ResponseWriter, r *http.Request) {
	t := &Task{ID: newID(), Created: time.Now().UTC(), Options: cli.Defaults(), status: "new"}
	s.mu.Lock()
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
		s.handleStart(w, r, t)

	case "stop":
		t.mu.Lock()
		if t.cancel != nil {
			t.cancel()
			t.status = "terminated"
		}
		t.mu.Unlock()
		writeJSON(w, 200, map[string]any{"success": true, "status": "terminated"})

	case "data":
		t.mu.Lock()
		items := append([]json.RawMessage{}, t.data[t.dataCur:]...)
		t.dataCur = len(t.data)
		t.mu.Unlock()
		writeJSON(w, 200, map[string]any{"success": true, "data": items})

	case "log":
		t.mu.Lock()
		lines := append([]string{}, t.logs[t.logCur:]...)
		t.logCur = len(t.logs)
		t.mu.Unlock()
		writeJSON(w, 200, map[string]any{"success": true, "log": lines})

	case "report":
		t.mu.Lock()
		rep := t.report
		t.mu.Unlock()
		if rep == nil {
			writeJSON(w, 200, map[string]any{"success": false, "message": "scan has not finished"})
			return
		}
		writeJSON(w, 200, map[string]any{"success": true, "report": rep})

	case "delete":
		t.mu.Lock()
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

// optionBody accepts the same shape as sqlmapapi: {key: value, ...}.
func (s *Server) handleOption(w http.ResponseWriter, r *http.Request, t *Task) {
	if r.Method == http.MethodGet {
		writeJSON(w, 200, map[string]any{"success": true, "options": t.Options})
		return
	}
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, 400, map[string]any{"success": false, "message": "invalid JSON: " + err.Error()})
		return
	}
	// Translate into argv so validation stays in exactly one place (cli.Parse).
	var argv []string
	for k, v := range body {
		flag := "--" + strings.TrimPrefix(strings.ReplaceAll(k, "_", "-"), "--")
		switch val := v.(type) {
		case bool:
			if val {
				argv = append(argv, flag)
			}
		case float64:
			argv = append(argv, fmt.Sprintf("%s=%v", flag, val))
		case string:
			argv = append(argv, flag+"="+val)
		default:
			writeJSON(w, 400, map[string]any{"success": false, "message": "unsupported value type for " + k})
			return
		}
	}
	// Command execution must never be enabled over the API: an HTTP request is
	// not a human acknowledgement, and a task queue is exactly how an
	// unattended, unauthorised escalation would happen.
	for k := range body {
		switch strings.TrimPrefix(strings.ReplaceAll(k, "_", "-"), "--") {
		case "os-cmd", "os-shell", "i-am-authorized":
			writeJSON(w, 403, map[string]any{
				"success": false,
				"message": "command execution is not available through the API by design; " +
					"run it locally with --os-cmd/--os-shell after an explicit acknowledgement",
			})
			return
		}
	}
	// --server is meaningless for a task
	argv = append(argv, "--batch")
	opts, err := cli.Parse(argv)
	if err != nil {
		writeJSON(w, 400, map[string]any{"success": false, "message": err.Error()})
		return
	}
	t.mu.Lock()
	t.Options = opts
	t.mu.Unlock()
	writeJSON(w, 200, map[string]any{"success": true})
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request, t *Task) {
	t.mu.Lock()
	if t.status == "running" {
		t.mu.Unlock()
		writeJSON(w, 409, map[string]any{"success": false, "message": "task already running"})
		return
	}
	if len(t.Options.Targets()) == 0 && !t.Options.Spider {
		t.mu.Unlock()
		writeJSON(w, 400, map[string]any{"success": false, "message": "no target configured (set 'url' first)"})
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.cancel = cancel
	t.status = "running"
	t.err = ""
	opts := t.Options
	t.mu.Unlock()

	go func() {
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		case <-ctx.Done():
			s.finish(t, nil, "cancelled")
			return
		}
		runner, err := scan.New(opts, s.log)
		if err != nil {
			s.finish(t, nil, err.Error())
			return
		}
		rep, err := runner.Run(ctx, t.ID)
		if err != nil {
			s.finish(t, nil, err.Error())
			return
		}
		s.finish(t, rep, "")
	}()

	writeJSON(w, 200, map[string]any{"success": true, "engineid": t.ID})
}

func (s *Server) finish(t *Task, rep *scan.Report, errMsg string) {
	t.mu.Lock()
	defer t.mu.Unlock()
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

// Serve runs the API until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	s.log.Infof("REST API listening on http://%s  (auth: %v, capacity: %d)",
		addr, s.key != "", s.maxConc)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
