package target

import (
	"fmt"
	"net/url"
	"os"
	"strings"
)

// RequestFile is the parsed form of `--request-file` / `-r`: a raw HTTP request
// captured from a proxy (Burp, ZAP) or `curl -v`. sqlmap treats it as the
// authoritative description of the request, so it also supplies the method,
// the body, the headers and the cookies.
type RequestFile struct {
	Method  string
	URL     string
	Body    string
	Headers map[string]string
	Cookie  string
	Host    string
}

// ParseRequestFile reads a captured request. Both CRLF and LF line endings work,
// because a file saved on Windows must not silently produce a broken request.
func ParseRequestFile(path string) (*RequestFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("--request-file: %w", err)
	}
	text := strings.ReplaceAll(string(b), "\r\n", "\n")
	head, body, _ := strings.Cut(text, "\n\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return nil, fmt.Errorf("--request-file: %s is empty", path)
	}
	parts := strings.Fields(lines[0])
	if len(parts) < 2 {
		return nil, fmt.Errorf("--request-file: the request line in %s is not \"METHOD PATH PROTOCOL\"", path)
	}
	switch strings.ToUpper(parts[0]) {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
	default:
		return nil, fmt.Errorf("--request-file: unsupported method %q", parts[0])
	}
	if len(parts) >= 3 && !strings.HasPrefix(strings.ToUpper(parts[2]), "HTTP/") {
		return nil, fmt.Errorf("--request-file: request line protocol %q is not HTTP", parts[2])
	}
	rf := &RequestFile{Method: strings.ToUpper(parts[0]), Headers: map[string]string{}, Body: strings.TrimRight(body, "\n")}
	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch strings.ToLower(k) {
		case "host":
			rf.Host = v
		case "cookie":
			if rf.Cookie != "" {
				rf.Cookie += "; " + v
			} else {
				rf.Cookie = v
			}
			rf.Headers["Cookie"] = rf.Cookie
		default:
			if prev, exists := rf.Headers[k]; exists {
				rf.Headers[k] = prev + ", " + v
			} else {
				rf.Headers[k] = v
			}
		}
	}
	pathPart := parts[1]
	scheme := "https"
	for _, line := range lines[1:] {
		if strings.HasPrefix(strings.ToLower(line), "x-forwarded-proto:") {
			proto := strings.ToLower(strings.TrimSpace(strings.SplitN(line, ":", 2)[1]))
			if proto == "http" || proto == "https" {
				scheme = proto
			}
		}
	}
	if rf.Host != "" {
		if strings.ContainsAny(rf.Host, "@/\\ \t") {
			return nil, fmt.Errorf("--request-file: Host header %q is not a host", rf.Host)
		}
		if _, err := url.Parse(scheme + "://" + rf.Host + "/"); err != nil {
			return nil, fmt.Errorf("--request-file: Host header %q: %w", rf.Host, err)
		}
	}
	if strings.HasPrefix(pathPart, "http://") || strings.HasPrefix(pathPart, "https://") {
		rf.URL = pathPart
	} else {
		if rf.Host == "" {
			return nil, fmt.Errorf("--request-file: no Host header in %s", path)
		}
		if !strings.HasPrefix(pathPart, "/") {
			pathPart = "/" + pathPart
		}
		rf.URL = scheme + "://" + rf.Host + pathPart
	}
	return rf, nil
}
