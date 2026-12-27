package uptime

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// cannedServer answers by request path on a loopback port. /slow waits until
// the client gives up (or two seconds), so a client with a shorter timeout
// times out.
func cannedServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ok", http.StatusMovedPermanently) })
	mux.HandleFunc("/missing", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) })
	mux.HandleFunc("/broken", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	})
	mux.HandleFunc("/agent", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.UserAgent() != UserAgent {
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// closedPort returns a loopback port nothing listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

func TestLoopbackAnswersBecomeUpErrorStatusAndTimeoutResults(t *testing.T) {
	srv := cannedServer(t)
	c := &Checker{Timeout: 300 * time.Millisecond}
	check := func(path string) CheckResult { return c.Check(context.Background(), srv.URL+path) }

	ok := check("/ok")
	if ok.Verdict != Up || ok.Status != 200 || ok.Error != "" || ok.Failed() {
		t.Errorf("/ok: %+v", ok)
	}
	if ok.ResponseMS < 0 || ok.ResponseMS > 300 {
		t.Errorf("/ok response time %d ms", ok.ResponseMS)
	}
	if ok.Cert != nil || ok.CertError != "" {
		t.Errorf("plain HTTP has no certificate: %+v", ok)
	}
	if r := check("/moved"); r.Verdict != Up || r.Status != 301 || r.Failed() {
		t.Errorf("/moved is reported, not followed: %+v", r)
	}
	if r := check("/missing"); r.Verdict != ErrorStatus || r.Status != 404 || !r.Failed() {
		t.Errorf("/missing: %+v", r)
	}
	if r := check("/broken"); r.Verdict != ErrorStatus || r.Status != 503 || !r.Failed() {
		t.Errorf("/broken: %+v", r)
	}
	if r := check("/agent"); r.Status != 200 {
		t.Errorf("the check should send GET with User-Agent %q: %+v", UserAgent, r)
	}

	start := time.Now()
	slow := check("/slow")
	if slow.Verdict != Down || slow.Status != 0 || slow.Error != "timed out (total)" || !slow.Failed() {
		t.Errorf("/slow: %+v", slow)
	}
	if took := time.Since(start); took > 1500*time.Millisecond {
		t.Errorf("the timeout should stop the check after 300ms, took %v", took)
	}
}

func TestTheBodyIsNotReadSoLargePagesDoNotSlowTheCheck(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select { // a body that never finishes
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	r := (&Checker{Timeout: 500 * time.Millisecond}).Check(context.Background(), srv.URL+"/")
	if r.Verdict != Up || r.Status != 200 {
		t.Errorf("headers alone should make the URL up: %+v", r)
	}
}

func TestClosedPortAndBadURLsAreDown(t *testing.T) {
	c := &Checker{Timeout: time.Second}
	refused := c.Check(context.Background(), "http://"+closedPort(t)+"/")
	if refused.Verdict != Down || refused.Status != 0 || refused.Error != "connect: connection refused" {
		t.Errorf("closed port: %+v", refused)
	}
	cases := map[string]string{
		"ftp://127.0.0.1/":  "URL must start with http:// or https://",
		"example.com":       "URL must start with http:// or https://",
		"http://":           "not a valid URL: no host",
		"http://[::1/":      "not a valid URL",
		"http://bad host/x": "not a valid URL",
	}
	for in, want := range cases {
		if r := c.Check(context.Background(), in); r.Verdict != Down || r.Error != want {
			t.Errorf("Check(%q) = %+v, want down with %q", in, r, want)
		}
	}
}

func TestAServerThatHangsUpBeforeAnsweringIsDown(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 1024)
			conn.Read(buf)
			conn.Close()
		}
	}()
	r := (&Checker{Timeout: time.Second}).Check(context.Background(), "http://"+l.Addr().String()+"/")
	if r.Verdict != Down || r.Error != "connection closed before the response headers" {
		t.Errorf("hang-up: %+v", r)
	}
}

func TestStatusCodesBelow400AreUp(t *testing.T) {
	for status, want := range map[int]Verdict{200: Up, 204: Up, 399: Up, 400: ErrorStatus, 599: ErrorStatus} {
		if got := VerdictForStatus(status); got != want {
			t.Errorf("VerdictForStatus(%d) = %v, want %v", status, got, want)
		}
	}
}

func TestAnExpiringCertificateFailsAnOtherwiseHealthyResult(t *testing.T) {
	r := CheckResult{URL: "https://a.test/", Verdict: Up, Status: 200}
	if r.Failed() {
		t.Error("healthy result failed")
	}
	r.Cert = &CertInfo{DaysRemaining: 3, State: CertExpiring}
	if !r.Failed() {
		t.Error("expiring certificate passed")
	}
	r.Cert = &CertInfo{DaysRemaining: 90, State: CertOK}
	if r.Failed() {
		t.Error("ok certificate failed")
	}
}

func TestACanceledContextStopsTheCheck(t *testing.T) {
	srv := cannedServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := (&Checker{Timeout: time.Second}).Check(ctx, srv.URL+"/ok")
	if r.Verdict != Down || !strings.Contains(r.Error, "canceled") {
		t.Errorf("canceled check: %+v", r)
	}
}
