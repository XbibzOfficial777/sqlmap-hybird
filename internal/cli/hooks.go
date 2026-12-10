package cli

import (
	"fmt"
	"os"
	"strings"
)

// Hook is a script run around every request group. `--preprocess` runs before a
// request is sent, `--postprocess` after a response arrives, which is how a
// target that mangles payloads (a WAF normalising whitespace, a framework
// re-encoding quotes) is handled without writing Go.
//
// The hook protocol is deliberately tiny: the payload (or response body) arrives
// on stdin, the replacement is read from stdout. A non-zero exit is a failure the
// caller reports.
type Hook struct {
	Path string
}

// ParseHook resolves a hook flag. Both an absolute path and a bare command name
// work: the latter is looked up in PATH like a shell would.
func ParseHook(flag, path string) (*Hook, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	if strings.ContainsAny(path, " \t") {
		return nil, fmt.Errorf("%s must be a single script path (quote the argument if it contains spaces)", flag)
	}
	if _, err := os.Stat(path); err == nil {
		return &Hook{Path: path}, nil
	}
	// Not a file: try PATH.
	for _, dir := range strings.Split(os.Getenv("PATH"), ":") {
		candidate := dir + "/" + path
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return &Hook{Path: candidate}, nil
		}
	}
	return nil, fmt.Errorf("%s: %s is not an executable file", flag, path)
}
