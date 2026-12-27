package uptime

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func runCapture(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = Run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// Response times vary, so the end-to-end text checks replace them with N.
var msPattern = regexp.MustCompile(`\d+ ms`)

func TestRunReportsAMixedListAndExits1(t *testing.T) {
	srv := cannedServer(t)
	dir := t.TempDir()
	list := filepath.Join(dir, "urls.txt")
	if err := os.WriteFile(list, []byte("# from a file\n"+srv.URL+"/broken\n\n"+srv.URL+"/slow\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCapture(t, "-t", "300ms", srv.URL+"/ok", "--file", list, srv.URL+"/moved")
	want := strings.Join([]string{
		"UP      200      N ms  " + srv.URL + "/ok",
		"UP      301      N ms  " + srv.URL + "/moved",
		"ERROR   503      N ms  " + srv.URL + "/broken",
		"DOWN      -         -  " + srv.URL + "/slow  timed out (total)",
		"4 checked: 2 up, 1 error status, 1 down",
		"",
	}, "\n")
	got := msPattern.ReplaceAllStringFunc(out, func(s string) string { return strings.Repeat(" ", len(s)-4) + "N ms" })
	if code != 1 || got != want || errOut != "" {
		t.Errorf("exit %d, stderr %q, stdout:\n%s\nwant:\n%s", code, errOut, got, want)
	}
}

func TestRunExits0WhenEveryURLIsUp(t *testing.T) {
	srv := cannedServer(t)
	code, out, _ := runCapture(t, srv.URL+"/ok", srv.URL+"/moved")
	if code != 0 || !strings.HasSuffix(out, "2 checked: 2 up\n") {
		t.Errorf("exit %d, stdout:\n%s", code, out)
	}
}

func TestRunPrintsJSONWithTheRunVerdict(t *testing.T) {
	srv := cannedServer(t)
	before := time.Now().Add(-time.Second)
	code, out, _ := runCapture(t, "--json", "--timeout=2", "-w", "30", srv.URL+"/ok", srv.URL+"/missing")
	var report struct {
		OK        bool   `json:"ok"`
		CheckedAt string `json:"checked_at"`
		TimeoutMS int64  `json:"timeout_ms"`
		WarnDays  uint64 `json:"warn_days"`
		Results   []struct {
			URL        string `json:"url"`
			State      string `json:"state"`
			OK         bool   `json:"ok"`
			HTTPStatus *int   `json:"http_status"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	checkedAt, err := time.Parse(time.RFC3339, report.CheckedAt)
	if err != nil || checkedAt.Before(before) || checkedAt.After(time.Now().Add(time.Second)) {
		t.Errorf("checked_at %q", report.CheckedAt)
	}
	if code != 1 || report.OK || report.TimeoutMS != 2000 || report.WarnDays != 30 || len(report.Results) != 2 {
		t.Fatalf("exit %d, report %+v", code, report)
	}
	if r := report.Results[0]; r.State != "up" || !r.OK || *r.HTTPStatus != 200 {
		t.Errorf("first %+v", r)
	}
	if r := report.Results[1]; r.State != "error" || r.OK || *r.HTTPStatus != 404 {
		t.Errorf("second %+v", r)
	}
}

func TestRunChecksHTTPSCertificatesEndToEnd(t *testing.T) {
	now := wholeSecondNow()
	ca := newTestCA(t, now)
	notAfter := now.Add(40*24*time.Hour + time.Minute)
	url := tlsServer(t, ca.leaf(t, now.Add(-time.Hour), notAfter), 0) + "/"
	date := notAfter.UTC().Format("2006-01-02")

	for _, c := range []struct {
		warn string
		code int
		line string
		sum  string
	}{
		{"14", 0, "cert ok, expires " + date + " (40 days)", "1 checked: 1 up\n"},
		{"45", 1, "cert expiring, expires " + date + " (40 days)", "1 checked: 1 up; 1 certificate expires within 45 days\n"},
	} {
		var out, errOut bytes.Buffer
		code := run(context.Background(), []string{"-w", c.warn, url}, &out, &errOut, ca.pool)
		if code != c.code || !strings.Contains(out.String(), url+"  "+c.line+"\n") || !strings.HasSuffix(out.String(), c.sum) {
			t.Errorf("warn %s: exit %d, stdout:\n%s", c.warn, code, out.String())
		}
	}

	// Without the test CA the same server is untrusted.
	var out bytes.Buffer
	code := run(context.Background(), []string{url}, &out, &bytes.Buffer{}, nil)
	if code != 1 || !strings.Contains(out.String(), "DOWN      -         -  "+url+"  TLS: certificate not trusted (unknown issuer)") {
		t.Errorf("system roots: exit %d, stdout:\n%s", code, out.String())
	}
}

func TestRunUsageErrorsGoToStderrAndExit2(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.txt")
	cases := []struct {
		args []string
		msg  string
	}{
		{nil, "no URLs given"},
		{[]string{"--bogus", "http://a.test/"}, "unknown option: --bogus"},
		{[]string{"-t", "0", "http://a.test/"}, "--timeout must be more than zero"},
		{[]string{"-f", missing}, "cannot read URL file " + missing + ": no such file or directory"},
	}
	for _, c := range cases {
		code, out, errOut := runCapture(t, c.args...)
		want := "go-uptime: " + c.msg + "\nRun 'go-uptime --help' for usage.\n"
		if code != 2 || out != "" || errOut != want {
			t.Errorf("%q: exit %d, stdout %q, stderr %q; want %q", c.args, code, out, errOut, want)
		}
	}
}

func TestRunPrintsHelpAndVersion(t *testing.T) {
	if code, out, _ := runCapture(t, "--help"); code != 0 || out != Help {
		t.Errorf("--help: exit %d", code)
	}
	if code, out, _ := runCapture(t, "http://a.test/", "-V"); code != 0 || out != "go-uptime 0.1.0\n" {
		t.Errorf("-V: exit %d, %q", code, out)
	}
}
