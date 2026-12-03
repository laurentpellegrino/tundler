package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// newTestTransport builds an ImpersonatingTransport that trusts self-signed
// httptest certs and dials directly.
func newTestTransport(hello utls.ClientHelloID) *ImpersonatingTransport {
	var d net.Dialer
	t := NewImpersonatingTransport(func(ctx context.Context, addr string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp", addr)
	}, hello)
	t.insecure = true
	return t
}

// The whole point of phase 2 is that the impersonated upstream leg actually
// negotiates and speaks HTTP/2 (JA4 fidelity), returns the real response, and
// reuses one handshake for many requests. This exercises all three against a
// genuine h2 TLS server.
func TestImpersonatingTransport_H2RoundTripAndReuse(t *testing.T) {
	var hits int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		if r.ProtoMajor != 2 {
			t.Errorf("server saw proto %d, want HTTP/2", r.ProtoMajor)
		}
		w.Header().Set("X-Echo-Path", r.URL.Path)
		_, _ = io.WriteString(w, "pong")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	tr := newTestTransport(utls.HelloChrome_120)

	for i := 0; i < 3; i++ {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/p", nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("round trip %d: %v", i, err)
		}
		if resp.StatusCode != 200 {
			t.Fatalf("status %d, want 200", resp.StatusCode)
		}
		if resp.ProtoMajor != 2 {
			t.Fatalf("client got proto %d, want HTTP/2 — impersonation must speak h2", resp.ProtoMajor)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "pong" || resp.Header.Get("X-Echo-Path") != "/p" {
			t.Fatalf("unexpected response body=%q path-hdr=%q", body, resp.Header.Get("X-Echo-Path"))
		}
	}
	if atomic.LoadInt64(&hits) != 3 {
		t.Fatalf("server saw %d hits, want 3", hits)
	}
	// All 3 requests must have multiplexed over ONE cached h2 conn.
	tr.mu.Lock()
	n := len(tr.conns)
	tr.mu.Unlock()
	if n != 1 {
		t.Fatalf("expected 1 pooled h2 conn for the host, got %d", n)
	}
	_ = http2.NextProtoTLS
}

// A dialer returning (nil, nil) — the shape proxy.Server.DialUpstream uses to
// say "no custom dialer, fall back to a direct dial" — must surface as an
// error, never a panic. Regression: forwarding that nil conn straight to the
// TLS layer crashed every request through the handler in production.
func TestImpersonatingTransport_NilConnDoesNotPanic(t *testing.T) {
	tr := NewImpersonatingTransport(func(ctx context.Context, addr string) (net.Conn, error) {
		return nil, nil // no conn, no error
	}, utls.HelloChrome_120)
	req, _ := http.NewRequest(http.MethodGet, "https://example.invalid/x", nil)
	resp, err := tr.RoundTrip(req)
	if err == nil {
		t.Fatalf("want an error for a nil conn, got resp=%v", resp)
	}
}

// countingTransport is newTestTransport with the number of dials made.
func countingTransport(hello utls.ClientHelloID) (*ImpersonatingTransport, *int64) {
	var dials int64
	var d net.Dialer
	t := NewImpersonatingTransport(func(ctx context.Context, addr string) (net.Conn, error) {
		atomic.AddInt64(&dials, 1)
		return d.DialContext(ctx, "tcp", addr)
	}, hello)
	t.insecure = true
	return t, &dials
}

// A new tunnel makes every kept conn useless: CloseConnections forgets them
// and the next request handshakes again instead of waiting on a dead conn.
func TestImpersonatingTransport_CloseConnectionsForcesNewHandshake(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "pong")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	tr, dials := countingTransport(utls.HelloChrome_120)
	get := func() {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/p", nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("round trip: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}

	if n := tr.CloseConnections(); n != 0 {
		t.Fatalf("closed %d conns on a new transport, want 0", n)
	}
	get()
	get()
	if n := atomic.LoadInt64(dials); n != 1 {
		t.Fatalf("%d dials for two requests, want 1 (conn reuse)", n)
	}
	if n := tr.CloseConnections(); n != 1 {
		t.Fatalf("closed %d conns, want 1", n)
	}
	get()
	if n := atomic.LoadInt64(dials); n != 2 {
		t.Fatalf("%d dials after CloseConnections, want 2 (a new handshake)", n)
	}
}

// A request waiting on a conn that will never answer (the tunnel under it is
// gone) does not wait for its caller to give up: closing the kept conns makes
// it fail there and RoundTrip sends it again on a new conn.
func TestImpersonatingTransport_CloseConnectionsRescuesWaitingRequest(t *testing.T) {
	var hits int64
	stuck := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stuck" && atomic.AddInt64(&hits, 1) == 1 {
			close(stuck)
			<-release // never answers on the first conn
			return
		}
		_, _ = io.WriteString(w, "pong")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	defer close(release)

	tr, dials := countingTransport(utls.HelloChrome_120)
	warm, _ := http.NewRequest(http.MethodGet, srv.URL+"/warm", nil)
	resp, err := tr.RoundTrip(warm)
	if err != nil {
		t.Fatalf("warm-up: %v", err)
	}
	resp.Body.Close()

	type result struct {
		body string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/stuck", nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			done <- result{err: err}
			return
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		done <- result{body: string(body)}
	}()

	select {
	case <-stuck:
	case <-time.After(5 * time.Second):
		t.Fatal("the request never reached the server")
	}
	if n := tr.CloseConnections(); n != 1 {
		t.Fatalf("closed %d conns, want 1", n)
	}
	select {
	case r := <-done:
		if r.err != nil || r.body != "pong" {
			t.Fatalf("waiting request ended with body=%q err=%v, want pong", r.body, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiting request was not rescued by CloseConnections")
	}
	if n := atomic.LoadInt64(dials); n != 2 {
		t.Fatalf("%d dials, want 2 (the first conn and the one that rescued the request)", n)
	}
}
