package uptime

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// Verdict is the overall answer for one URL.
type Verdict int

const (
	// Up answered with a status below 400.
	Up Verdict = iota
	// ErrorStatus answered with a status of 400 or above.
	ErrorStatus
	// Down did not answer: bad URL, DNS, connect, TLS, or timeout failure.
	Down
)

// String returns the name used in reports: up, error, or down.
func (v Verdict) String() string {
	switch v {
	case ErrorStatus:
		return "error"
	case Down:
		return "down"
	default:
		return "up"
	}
}

// VerdictForStatus treats 400 and up as errors and everything else, including
// redirects, as up.
func VerdictForStatus(status int) Verdict {
	if status >= 400 {
		return ErrorStatus
	}
	return Up
}

// CheckResult is everything learned about one URL.
type CheckResult struct {
	URL     string
	Verdict Verdict
	// Status is the HTTP status, or 0 when the server did not answer.
	Status int
	// ResponseMS is the milliseconds from starting the request to the response
	// headers. It is only meaningful when Status is set.
	ResponseMS int64
	// Error says why the URL is down.
	Error string
	// Cert is the leaf certificate of an HTTPS URL that answered.
	Cert *CertInfo
	// CertError says why an HTTPS URL that answered has no certificate details.
	CertError string
}

// Failed reports whether the result should make the run exit non-zero: the
// URL is not up, or its certificate is expired or expiring.
func (r CheckResult) Failed() bool {
	if r.Verdict != Up {
		return true
	}
	return r.Cert != nil && r.Cert.State != CertOK
}

// UserAgent is the User-Agent header sent with every check.
const UserAgent = "go-uptime/" + Version

// Checker checks URLs. The zero value uses the default timeout, a zero-day
// warning window, the system's trusted roots, and the real clock.
type Checker struct {
	// Timeout limits each URL: connecting, the TLS handshake, and waiting for
	// the response headers all fit inside it. Zero means DefaultTimeout.
	Timeout time.Duration
	// WarnDays marks a certificate expiring within this many days as failing.
	WarnDays uint64
	// RootCAs verifies HTTPS certificates. Nil means the system's roots.
	RootCAs *x509.CertPool
	// Now is the clock for certificate expiry. Nil means time.Now.
	Now func() time.Time
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Check sends one GET to rawURL and stops at the response headers, so the
// response time is the time to the headers and the body is never read.
// Redirects are not followed, so a 301 reports the redirect itself. For an
// HTTPS URL that answered, the result carries the verified leaf certificate's
// expiry from the same connection.
func (c *Checker) Check(ctx context.Context, rawURL string) CheckResult {
	r := CheckResult{URL: rawURL, Verdict: Down}
	u, err := url.Parse(rawURL)
	if err != nil {
		r.Error = "not a valid URL"
		return r
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		r.Error = "URL must start with http:// or https://"
		return r
	}
	if u.Host == "" {
		r.Error = "not a valid URL: no host"
		return r
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// The trace records how far the request got, to name the phase a timeout hit.
	var connected, tlsStarted, gotConn atomic.Bool
	trace := &httptrace.ClientTrace{
		ConnectDone:       func(_, _ string, err error) { connected.Store(err == nil) },
		TLSHandshakeStart: func() { tlsStarted.Store(true) },
		GotConn:           func(httptrace.GotConnInfo) { gotConn.Store(true) },
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, rawURL, nil)
	if err != nil {
		r.Error = "not a valid URL"
		return r
	}
	req.Header.Set("User-Agent", UserAgent)

	client := &http.Client{
		Transport: &http.Transport{
			// Uptime is about reaching the server itself, so environment
			// proxies are ignored.
			Proxy:             nil,
			DialContext:       (&net.Dialer{}).DialContext,
			TLSClientConfig:   &tls.Config{RootCAs: c.RootCAs},
			ForceAttemptHTTP2: true,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		phase := "total"
		switch {
		case tlsStarted.Load() && !gotConn.Load():
			phase = "TLS handshake"
		case !connected.Load() && !gotConn.Load():
			phase = "connect"
		}
		r.Error = describeError(err, phase, c.now())
		return r
	}
	elapsed := time.Since(start)
	resp.Body.Close()

	r.Status = resp.StatusCode
	r.Verdict = VerdictForStatus(resp.StatusCode)
	r.ResponseMS = elapsed.Milliseconds()
	if resp.TLS != nil {
		if len(resp.TLS.PeerCertificates) == 0 {
			r.CertError = "the server sent no certificate"
		} else {
			info := NewCertInfo(resp.TLS.PeerCertificates[0].NotAfter.Unix(), c.now().Unix(), c.WarnDays)
			r.Cert = &info
		}
	}
	return r
}

// describeError gives a short reason for the report, without the method and
// URL the report already shows. phase names how far a timed-out request got.
func describeError(err error, phase string, now time.Time) string {
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return "timed out (" + phase + ")"
	}

	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
		if invalid.Cert != nil && now.Before(invalid.Cert.NotBefore) {
			return "TLS: certificate not yet valid"
		}
		return "TLS: certificate expired"
	}
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return "TLS: certificate not trusted (unknown issuer)"
	}
	var hostname x509.HostnameError
	if errors.As(err, &hostname) {
		return "TLS: certificate does not match the host name"
	}
	var verify *tls.CertificateVerificationError
	if errors.As(err, &verify) {
		return "TLS: certificate refused: " + verify.Err.Error()
	}
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return "TLS handshake failed: the server sent alert \"" + alert.Error() + "\""
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "DNS: " + dnsErr.Err
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" && opErr.Err != nil {
		// Already reads like "connect: connection refused".
		return opErr.Err.Error()
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "connection closed before the response headers"
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err.Error()
	}
	return err.Error()
}
