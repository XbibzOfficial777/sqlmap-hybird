// SOCKS5 dialer (RFC 1928 + 1929 username/password auth).
//
// Implemented in-tree instead of pulling a dependency so the binary stays
// dependency-free and the proxy path is auditable — this is a security tool, and
// every byte leaving the process should be explainable.
package httpx

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"time"
)

// socks5Dialer dials through a SOCKS5 proxy.
type socks5Dialer struct {
	proxyAddr string
	username  string
	password  string
	timeout   time.Duration
	// upstream handles the actual TCP connection to the proxy (allows chaining).
	upstream func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (d *socks5Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := d.upstream(ctx, "tcp", d.proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5: dial proxy: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(d.timeout))
	}

	// ---- greeting
	methods := []byte{0x00} // no auth
	if d.username != "" {
		methods = append(methods, 0x02) // user/pass
	}
	if _, err := conn.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5: greeting: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5: greeting reply: %w", err)
	}
	if resp[0] != 0x05 {
		conn.Close()
		return nil, errors.New("socks5: proxy is not SOCKS5")
	}
	switch resp[1] {
	case 0x00:
		// no auth needed
	case 0x02:
		if d.username == "" {
			conn.Close()
			return nil, errors.New("socks5: proxy requires authentication but no credentials were given (--proxy-user)")
		}
		if err := d.auth(conn); err != nil {
			conn.Close()
			return nil, err
		}
	case 0xFF:
		conn.Close()
		return nil, errors.New("socks5: proxy rejected all offered auth methods")
	default:
		conn.Close()
		return nil, fmt.Errorf("socks5: unsupported auth method 0x%02x", resp[1])
	}

	// ---- CONNECT request
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5: bad target %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		conn.Close()
		return nil, fmt.Errorf("socks5: bad port %q", portStr)
	}
	req := []byte{0x05, 0x01, 0x00} // VER CMD=CONNECT RSV
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			conn.Close()
			return nil, errors.New("socks5: hostname too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5: connect: %w", err)
	}

	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5: connect reply: %w", err)
	}
	if head[0] != 0x05 {
		conn.Close()
		return nil, errors.New("socks5: bad reply version")
	}
	if head[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("socks5: %s", socksReply(head[1]))
	}
	// consume the bound address
	var n int
	switch head[3] {
	case 0x01:
		n = 4
	case 0x04:
		n = 16
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			conn.Close()
			return nil, err
		}
		n = int(l[0])
	default:
		conn.Close()
		return nil, fmt.Errorf("socks5: bad address type 0x%02x", head[3])
	}
	if _, err := io.ReadFull(conn, make([]byte, n+2)); err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (d *socks5Dialer) auth(conn net.Conn) error {
	u, p := []byte(d.username), []byte(d.password)
	if len(u) > 255 || len(p) > 255 {
		return errors.New("socks5: credentials too long")
	}
	msg := append([]byte{0x01, byte(len(u))}, u...)
	msg = append(msg, byte(len(p)))
	msg = append(msg, p...)
	if _, err := conn.Write(msg); err != nil {
		return fmt.Errorf("socks5: auth write: %w", err)
	}
	var r [2]byte
	if _, err := io.ReadFull(conn, r[:]); err != nil {
		return fmt.Errorf("socks5: auth reply: %w", err)
	}
	if r[1] != 0x00 {
		return errors.New("socks5: authentication failed (check --proxy-user)")
	}
	return nil
}

func socksReply(code byte) string {
	switch code {
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused by destination"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	}
	return fmt.Sprintf("proxy error 0x%02x", code)
}

// ParseProxy understands http://, https://, socks5://, socks5h:// and bare
// host:port forms, with optional credentials in the userinfo.
func ParseProxy(raw string, timeout time.Duration) (scheme string, httpProxy *url.URL, dial func(context.Context, string, string) (net.Conn, error), err error) {
	u, perr := url.Parse(raw)
	if perr != nil || u.Host == "" {
		// allow "host:port" without a scheme
		u, perr = url.Parse("socks5://" + raw)
		if perr != nil {
			return "", nil, nil, fmt.Errorf("bad proxy %q: %w", raw, perr)
		}
	}
	switch u.Scheme {
	case "http", "https":
		return u.Scheme, u, nil, nil
	case "socks5", "socks5h":
		addr := u.Host
		if u.Port() == "" {
			addr = net.JoinHostPort(u.Hostname(), "1080")
		}
		d := &socks5Dialer{proxyAddr: addr, timeout: timeout}
		if u.User != nil {
			d.username = u.User.Username()
			d.password, _ = u.User.Password()
		}
		d.upstream = (&net.Dialer{Timeout: timeout}).DialContext
		return u.Scheme, nil, d.DialContext, nil
	}
	return "", nil, nil, fmt.Errorf("unsupported proxy scheme %q (use http, https, socks5 or socks5h)", u.Scheme)
}
