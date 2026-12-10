package httpx

import (
	"bytes"
	"context"
	"os/exec"
	"time"
)

// Preprocess runs a `--preprocess` hook: the payload goes in on stdin, the
// replacement comes back on stdout. A hook that fails is reported, and the
// payload is sent unchanged so a broken script degrades instead of stopping the
// scan.
func Preprocess(ctx context.Context, script, payload string) (string, error) {
	if script == "" {
		return payload, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, script)
	cmd.Stdin = bytes.NewBufferString(payload)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return payload, err
	}
	// Trailing whitespace is not part of a payload.
	return string(bytes.TrimRight(out.Bytes(), "\r\n")), nil
}

// Postprocess runs a `--postprocess` hook over a response body.
func Postprocess(ctx context.Context, script, body string) (string, error) {
	return Preprocess(ctx, script, body)
}

// HookFunc adapts the package functions to the detect.HookRunner interface
// without making detect import httpx.
type HookFunc func(ctx context.Context, script, payload string) (string, error)

// Preprocess satisfies the interface.
func (f HookFunc) Preprocess(ctx context.Context, script, payload string) (string, error) {
	return f(ctx, script, payload)
}
