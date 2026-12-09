package httpx

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeSOCKS5 is a minimal RFC1928/1929 server used to prove the dialer speaks
// the protocol correctly (including the auth path and error codes).
type fakeSOCKS5 struct {
	ln       net.Listener
	user     string // "" = no auth required
	pass     string
	rejectAs byte // non-zero: reply with this error code instead of connecting
	greeted  chan string
}

func newFakeSOCKS5(t *testing.T, user, pass string) *fakeSOCKS5 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSOCKS5{ln: ln, user: user, pass: pass, greeted: make(chan string, 8)}
	go f.serve()
	t.Cleanup(func() { ln.Close() })
	return f
}

func (f *fakeSOCKS5) addr() string { return f.ln.Addr().String() }

func (f *fakeSOCKS5) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeSOCKS5) handle(c net.Conn) {
	defer c.Close()
	var head [2]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	want := byte(0x00)
	if f.user != "" {
		want = 0x02
	}
	ok := false
	for _, m := range methods {
		if m == want {
			ok = true
		}
	}
	if !ok {
		c.Write([]byte{0x05, 0xFF})
		return
	}
	c.Write([]byte{0x05, want})
	if want == 0x02 {
		var v [2]byte
		if _, err := io.ReadFull(c, v[:]); err != nil {
			return
		}
		u := make([]byte, int(v[1]))
		if _, err := io.ReadFull(c, u); err != nil {
			return
		}
		var pl [1]byte
		if _, err := io.ReadFull(c, pl[:]); err != nil {
			return
		}
		p := make([]byte, int(pl[0]))
		if _, err := io.ReadFull(c, p); err != nil {
			return
		}
		if string(u) != f.user || string(p) != f.pass {
			c.Write([]byte{0x01, 0x01})
			return
		}
		c.Write([]byte{0x01, 0x00})
	}
	// request
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		io.ReadFull(c, b)
		host = net.IP(b).String()
	case 0x03:
		var l [1]byte
		io.ReadFull(c, l[:])
		b := make([]byte, int(l[0]))
		io.ReadFull(c, b)
		host = string(b)
	default:
		c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var pb [2]byte
	io.ReadFull(c, pb[:])
	port := binary.BigEndian.Uint16(pb[:])
	f.greeted <- net.JoinHostPort(host, itoa(int(port)))

	if f.rejectAs != 0 {
		c.Write([]byte{0x05, f.rejectAs, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	up, err := net.Dial("tcp", net.JoinHostPort(host, itoa(int(port))))
	if err != nil {
		c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	go io.Copy(up, c)
	io.Copy(c, up)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestSocks5DialerReachesUpstream(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("hello via socks"))
	}))
	defer upstream.Close()

	socks := newFakeSOCKS5(t, "", "")

	_, _, dial, err := ParseProxy("socks5://"+socks.addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dial(context.Background(), "tcp", strings.TrimPrefix(upstream.URL, "http://"))
	if err != nil {
		t.Fatalf("dial through socks5: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	host := strings.TrimPrefix(upstream.URL, "http://")
	conn.Write([]byte("GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"))
	body, _ := io.ReadAll(conn)
	if !strings.Contains(string(body), "hello via socks") {
		t.Fatalf("unexpected response: %s", string(body))
	}
	// the proxy really did receive the CONNECT target
	select {
	case target := <-socks.greeted:
		if target != host {
			t.Fatalf("proxy saw target %q, want %q", target, host)
		}
	case <-time.After(time.Second):
		t.Fatal("proxy never received a CONNECT")
	}
}

func TestSocks5AuthSuccessAndFailure(t *testing.T) {
	socks := newFakeSOCKS5(t, "alice", "s3cr3t")

	// success
	_, _, dial, err := ParseProxy("socks5://alice:s3cr3t@"+socks.addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	if _, err := dial(context.Background(), "tcp", ln.Addr().String()); err != nil {
		t.Fatalf("authenticated dial failed: %v", err)
	}

	// failure: wrong password must surface as an auth error, not a hang
	_, _, badDial, err := ParseProxy("socks5://alice:wrong@"+socks.addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badDial(context.Background(), "tcp", ln.Addr().String()); err == nil {
		t.Fatal("expected authentication to fail")
	} else if !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("unhelpful error: %v", err)
	}
}

func TestSocks5ProxyErrorCodeIsReported(t *testing.T) {
	socks := newFakeSOCKS5(t, "", "")
	socks.rejectAs = 0x05 // connection refused
	_, _, dial, err := ParseProxy("socks5://"+socks.addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = dial(context.Background(), "tcp", "127.0.0.1:1")
	if err == nil {
		t.Fatal("expected a proxy error")
	}
	if !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("error code not surfaced: %v", err)
	}
}

func TestParseProxySchemes(t *testing.T) {
	scheme, u, dial, err := ParseProxy("http://proxy.local:8080", time.Second)
	if err != nil || scheme != "http" || u.Host != "proxy.local:8080" || dial != nil {
		t.Fatalf("http proxy parsed wrong: %v %v %v", scheme, u, err)
	}
	scheme, _, dial, err = ParseProxy("socks5h://127.0.0.1:1080", time.Second)
	if err != nil || scheme != "socks5h" || dial == nil {
		t.Fatalf("socks5h parsed wrong: %v %v", scheme, err)
	}
	// bare host:port defaults to socks5:1080
	scheme, _, dial, err = ParseProxy("127.0.0.1:9999", time.Second)
	if err != nil || scheme != "socks5" || dial == nil {
		t.Fatalf("bare proxy parsed wrong: %v %v", scheme, err)
	}
	if _, _, _, err := ParseProxy("ftp://x:21", time.Second); err == nil {
		t.Fatal("unsupported scheme should error")
	}
}

func TestClientUsesProxyDialer(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	socks := newFakeSOCKS5(t, "", "")

	o := testOpts()
	o.Proxy = "socks5://" + socks.addr()
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := c.Get(context.Background(), upstream.URL)
	if r.Err != nil {
		t.Fatalf("request via socks failed: %v", r.Err)
	}
	if !strings.Contains(string(r.Body), "ok") {
		t.Fatalf("body: %s", r.Body)
	}
}
