// Package logx is a small, dependency-free logger that mirrors sqlmap's
// vocabulary ([INFO], [WARNING], [CRITICAL], [PAYLOAD]) while adding
// structured output for machine consumption.
package logx

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

type Level int

const (
	Debug Level = iota
	Info
	Warning
	Critical
	Silent
)

type Logger struct {
	mu      sync.Mutex
	Out     io.Writer
	Err     io.Writer
	Level   Level
	JSON    bool
	Verbose int
	// Plain turns ANSI colour off even when stdout is a terminal
	// (`--disable-coloring`).
	Plain   bool
	start   time.Time
	Counter map[string]int
}

func New(level Level, jsonOut bool, verbose int) *Logger {
	return &Logger{
		Out:     os.Stdout,
		Err:     os.Stderr,
		Level:   level,
		JSON:    jsonOut,
		Verbose: verbose,
		start:   time.Now(),
		Counter: map[string]int{},
	}
}

const (
	cReset  = "\033[0m"
	cRed    = "\033[91m"
	cGreen  = "\033[92m"
	cYellow = "\033[93m"
	cBlue   = "\033[94m"
	cPurple = "\033[95m"
	cCyan   = "\033[96m"
	cGray   = "\033[90m"
)

func colorize(on bool, c, s string) string {
	if !on {
		return s
	}
	return c + s + cReset
}

func (l *Logger) colored() bool {
	return !l.JSON && !l.Plain && os.Getenv("NO_COLOR") == ""
}

func (l *Logger) emit(level Level, tag, msg string, kv map[string]any) {
	if level < l.Level {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Counter[tag]++
	w := l.Out
	if level >= Warning {
		w = l.Err
	}
	if l.JSON {
		rec := map[string]any{
			"ts":    time.Now().UTC().Format(time.RFC3339Nano),
			"level": tag,
			"msg":   msg,
		}
		for k, v := range kv {
			rec[k] = v
		}
		b, _ := json.Marshal(rec)
		fmt.Fprintln(w, string(b))
		return
	}
	c := cGreen
	switch level {
	case Warning:
		c = cYellow
	case Critical:
		c = cRed
	case Debug:
		c = cGray
	}
	prefix := colorize(l.colored(), c, "["+tag+"]")
	fmt.Fprintf(w, "%s %s", prefix, msg)
	if len(kv) > 0 {
		var parts []string
		for k, v := range kv {
			parts = append(parts, fmt.Sprintf("%s=%v", k, v))
		}
		fmt.Fprintf(w, "  %s", colorize(l.colored(), cGray, "("+strings.Join(parts, " ")+")"))
	}
	fmt.Fprintln(w)
}

func (l *Logger) Debugf(f string, a ...any) { l.emit(Debug, "DEBUG", fmt.Sprintf(f, a...), nil) }
func (l *Logger) Infof(f string, a ...any)  { l.emit(Info, "INFO", fmt.Sprintf(f, a...), nil) }
func (l *Logger) Warnf(f string, a ...any)  { l.emit(Warning, "WARNING", fmt.Sprintf(f, a...), nil) }
func (l *Logger) Critf(f string, a ...any)  { l.emit(Critical, "CRITICAL", fmt.Sprintf(f, a...), nil) }

func (l *Logger) InfoKV(msg string, kv map[string]any) { l.emit(Info, "INFO", msg, kv) }
func (l *Logger) CritKV(msg string, kv map[string]any) { l.emit(Critical, "CRITICAL", msg, kv) }

// Found announces a confirmed injection — the one line users grep for.
func (l *Logger) Found(url, param, technique string, confidence int) {
	l.emit(Critical, "FOUND", "injectable parameter detected", map[string]any{
		"url": url, "param": param, "technique": technique, "confidence": confidence,
	})
}

// Payload logs the exact payload used for a request (sqlmap parity).
func (l *Logger) Payload(p string) {
	if l.Verbose < 2 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.JSON {
		b, _ := json.Marshal(map[string]any{"level": "PAYLOAD", "payload": p})
		fmt.Fprintln(l.Out, string(b))
		return
	}
	fmt.Fprintf(l.Out, "%s %s\n", colorize(l.colored(), cCyan, "[PAYLOAD]"), p)
}

func (l *Logger) Banner(version, kernelVersion string) {
	if l.JSON {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	art := `
  ██╗  ██╗ ██████╗ ██╗     ███╗   ███╗ █████╗ ██████╗
  ╚██╗██╔╝██╔═══██╗██║     ████╗ ████║██╔══██╗██╔══██╗
   ╚███╔╝ ██║   ██║██║     ██╔████╔██║███████║██████╔╝
   ██╔██╗ ██║▄▄ ██║██║     ██║╚██╔╝██║██╔══██║██╔═══╝
  ██╔╝ ██╗╚██████╔╝███████╗██║ ╚═╝ ██║██║  ██║██║
  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝     ╚═╝╚═╝  ╚═╝╚═╝`
	fmt.Fprintln(l.Out, colorize(l.colored(), cPurple, art))
	fmt.Fprintf(l.Out, "  %s  %s\n",
		colorize(l.colored(), cCyan, "xqlmap "+version),
		colorize(l.colored(), cGray, "Rust+Go engine · kernel "+kernelVersion))
	fmt.Fprintln(l.Out)
}

// Summary prints the run statistics — used by --silent=false at exit.
func (l *Logger) Summary(elapsed time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.JSON || l.Level >= Silent {
		return
	}
	fmt.Fprintf(l.Err, "\n%s scanned in %s\n",
		colorize(l.colored(), cGray, "["+formatDur(elapsed)+"]"),
		"")
	_ = l.Counter
}

func formatDur(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return fmt.Sprintf("%.1fs", d.Seconds())
}
