package urnetwork

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseProxyURL(t *testing.T) {
	h, err := parseProxyURL(" https://abc123.proxy.example.net:8443\n")
	if err != nil || h.host != "abc123.proxy.example.net" || h.port != "8443" {
		t.Fatalf("parse = %+v, %v", h, err)
	}
	if h, err := parseProxyURL("https://abc123.proxy.example.net"); err != nil || h.port != "443" {
		t.Errorf("default port: %+v, %v", h, err)
	}
	const secret = "s3cr3tvalue"
	for _, bad := range []string{"", "socks5h://" + secret + ":x@proxy.example.net:1080", "http://" + secret + ".proxy.example.net:80", "https://" + secret + "@proxy.example.net:443", "https://localhost:443", "https://" + secret + ".proxy.example.net:443/path"} {
		if _, err := parseProxyURL(bad); err == nil {
			t.Errorf("parseProxyURL(%q) accepted", bad)
		} else if strings.Contains(err.Error(), secret) {
			t.Errorf("the error repeats the credential: %v", err)
		}
	}
}

// A stand-in hosted proxy: TLS, then CONNECT, answering 200 or the
// given refusal.
func standIn(t *testing.T, status int) *hosted {
	t.Helper()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			t.Errorf("method = %s", r.Method)
		}
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = buf.WriteString("HTTP/1.1 200 Connection established\r\n\r\nhello from " + r.Host)
		_ = buf.Flush()
	}))
	ts.StartTLS()
	t.Cleanup(ts.Close)
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	rootCAs = &tls.Config{RootCAs: pool}
	t.Cleanup(func() { rootCAs = nil })
	_, port, _ := net.SplitHostPort(ts.Listener.Addr().String())
	// The test certificate is issued for example.com; the dialer must
	// present the proxy's host name, which is where the token lives.
	return &hosted{host: "example.com", port: port}
}

func TestDialThroughTheHostedProxy(t *testing.T) {
	h := standIn(t, http.StatusOK)
	// The stand-in is reached by address; the proxy's name stays the TLS
	// server name.
	conn, err := h.dialAddr(t.Context(), "127.0.0.1", "target.example:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	got, _ := io.ReadAll(conn)
	if string(got) != "hello from target.example:443" {
		t.Errorf("tunnel carried %q", got)
	}
}

func TestARefusedTokenIsAnAuthFailure(t *testing.T) {
	h := standIn(t, http.StatusProxyAuthRequired)
	_, err := h.dialAddr(t.Context(), "127.0.0.1", "target.example:443")
	if !errors.Is(err, errRefused) {
		t.Errorf("err = %v, want the refusal", err)
	}
}

func TestErrorsDoNotCarryTheToken(t *testing.T) {
	h := &hosted{host: "secrettoken.proxy.invalid", port: "1"}
	_, err := h.dial(t.Context(), "target.example:443")
	if err == nil {
		t.Fatal("a dial to nowhere succeeded")
	}
	if strings.Contains(err.Error(), "secrettoken") {
		t.Errorf("the error carries the token: %v", err)
	}
}
