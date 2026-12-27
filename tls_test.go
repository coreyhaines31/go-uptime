package uptime

// HTTPS checks against loopback TLS servers presenting certificates minted
// here, so the expiry the check reads is one the test chose. Nothing leaves
// the machine.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// testCA is a certificate authority the tests trust instead of the system roots.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T, now time.Time) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "go-uptime test CA"},
		NotBefore:             now.Add(-30 * 24 * time.Hour),
		NotAfter:              now.Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

// leaf mints a certificate for 127.0.0.1 and localhost, or for hosts when
// given, valid from notBefore to notAfter.
func (ca *testCA) leaf(t *testing.T, notBefore, notAfter time.Time, hosts ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "go-uptime test leaf"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if len(hosts) == 0 {
		tmpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		tmpl.DNSNames = []string{"localhost"}
	} else {
		tmpl.DNSNames = hosts
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}
}

// tlsServer serves 200 OK over TLS with cert. maxVersion 0 allows TLS 1.3.
func tlsServer(t *testing.T, cert tls.Certificate, maxVersion uint16) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: maxVersion}
	srv.Config.ErrorLog = discardLog() // failed handshakes are the point of some tests
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL
}

// The certificate's notAfter has whole-second precision, so the clock is too.
func wholeSecondNow() time.Time { return time.Unix(time.Now().Unix(), 0) }

func TestHTTPSReadsTheExpiryOfTheCertificateALoopbackServerPresents(t *testing.T) {
	now := wholeSecondNow()
	ca := newTestCA(t, now)
	notAfter := now.Add(40*24*time.Hour + time.Minute)
	url := tlsServer(t, ca.leaf(t, now.Add(-30*24*time.Hour), notAfter), 0) + "/"

	relaxed := (&Checker{Timeout: 5 * time.Second, WarnDays: 14, RootCAs: ca.pool}).Check(context.Background(), url)
	if relaxed.Verdict != Up || relaxed.Status != 200 || relaxed.CertError != "" || relaxed.Failed() {
		t.Errorf("relaxed: %+v", relaxed)
	}
	if want := (CertInfo{NotAfter: notAfter.Unix(), DaysRemaining: 40, State: CertOK}); relaxed.Cert == nil || *relaxed.Cert != want {
		t.Errorf("relaxed cert %+v, want %+v", relaxed.Cert, want)
	}

	strict := (&Checker{Timeout: 5 * time.Second, WarnDays: 45, RootCAs: ca.pool}).Check(context.Background(), url)
	if want := (CertInfo{NotAfter: notAfter.Unix(), DaysRemaining: 40, State: CertExpiring}); strict.Cert == nil || *strict.Cert != want {
		t.Errorf("strict cert %+v, want %+v", strict.Cert, want)
	}
	if !strict.Failed() {
		t.Error("an expiring certificate should fail the URL")
	}
}

func TestHTTPSOnAPinnedClockReportsDaysLeft(t *testing.T) {
	now := wholeSecondNow()
	ca := newTestCA(t, now)
	notAfter := now.Add(10*24*time.Hour + time.Hour)
	url := tlsServer(t, ca.leaf(t, now.Add(-time.Hour), notAfter), 0) + "/"
	for warn, want := range map[uint64]CertState{14: CertExpiring, 7: CertOK} {
		c := &Checker{Timeout: 5 * time.Second, WarnDays: warn, RootCAs: ca.pool, Now: func() time.Time { return now }}
		r := c.Check(context.Background(), url)
		if r.Cert == nil || r.Cert.DaysRemaining != 10 || r.Cert.State != want {
			t.Errorf("warn %d: %+v cert %+v, want 10 days %v", warn, r, r.Cert, want)
		}
	}
}

func TestATLS12OnlyServerIsCheckedToo(t *testing.T) {
	now := wholeSecondNow()
	ca := newTestCA(t, now)
	url := tlsServer(t, ca.leaf(t, now.Add(-time.Hour), now.Add(90*24*time.Hour)), tls.VersionTLS12) + "/"
	r := (&Checker{Timeout: 5 * time.Second, WarnDays: 14, RootCAs: ca.pool}).Check(context.Background(), url)
	if r.Verdict != Up || r.Cert == nil || r.Cert.State != CertOK {
		t.Errorf("TLS 1.2 server: %+v", r)
	}
}

func TestBadCertificatesMakeAnHTTPSURLDownWithTheReason(t *testing.T) {
	now := wholeSecondNow()
	ca := newTestCA(t, now)
	other := newTestCA(t, now)
	day := 24 * time.Hour
	cases := []struct {
		name string
		cert tls.Certificate
		want string
	}{
		{"expired", ca.leaf(t, now.Add(-30*day), now.Add(-2*day)), "TLS: certificate expired"},
		{"not yet valid", ca.leaf(t, now.Add(day), now.Add(90*day)), "TLS: certificate not yet valid"},
		{"untrusted", other.leaf(t, now.Add(-day), now.Add(90*day)), "TLS: certificate not trusted (unknown issuer)"},
		{"wrong host", ca.leaf(t, now.Add(-day), now.Add(90*day), "other.test"), "TLS: certificate does not match the host name"},
	}
	for _, c := range cases {
		url := tlsServer(t, c.cert, 0) + "/"
		r := (&Checker{Timeout: 5 * time.Second, WarnDays: 14, RootCAs: ca.pool}).Check(context.Background(), url)
		if r.Verdict != Down || r.Error != c.want || r.Cert != nil || !r.Failed() {
			t.Errorf("%s: %+v, want down with %q", c.name, r, c.want)
		}
	}
}

func TestATLSServerThatNeverAnswersTimesOutInTheHandshake(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() { <-done; conn.Close() }()
		}
	}()
	r := (&Checker{Timeout: 300 * time.Millisecond}).Check(context.Background(), "https://"+l.Addr().String()+"/")
	if r.Verdict != Down || r.Error != "timed out (TLS handshake)" {
		t.Errorf("silent server: %+v", r)
	}
}

func TestHTTPSToAPlainHTTPServerOrAClosedPortIsDownWithoutACertificate(t *testing.T) {
	srv := cannedServer(t)
	c := &Checker{Timeout: time.Second}
	plain := c.Check(context.Background(), "https://"+srv.Listener.Addr().String()+"/ok")
	if plain.Verdict != Down || plain.Error != "http: server gave HTTP response to HTTPS client" {
		t.Errorf("plain server: %+v", plain)
	}
	closed := c.Check(context.Background(), "https://"+closedPort(t)+"/")
	if closed.Verdict != Down || closed.Cert != nil || closed.CertError != "" {
		t.Errorf("closed port: %+v", closed)
	}
}

func discardLog() *log.Logger { return log.New(io.Discard, "", 0) }
