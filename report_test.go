package uptime

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// 2027-01-01T00:00:00Z.
const reportNow = jan1of2027

func certAt(notAfter int64) *CertInfo {
	c := NewCertInfo(notAfter, reportNow, 14)
	return &c
}

func sampleResults() []CheckResult {
	return []CheckResult{
		{URL: "https://ok.test/", Verdict: Up, Status: 200, ResponseMS: 41, Cert: certAt(reportNow + 64*SecondsPerDay)},
		{URL: "https://soon.test/", Verdict: Up, Status: 301, ResponseMS: 1234, Cert: certAt(reportNow + SecondsPerDay + 5)},
		{URL: "http://err.test/health", Verdict: ErrorStatus, Status: 503, ResponseMS: 7},
		{URL: "https://gone.test/", Verdict: Down, Error: "timed out (connect)"},
		{URL: "https://old.test/", Verdict: Up, Status: 200, ResponseMS: 12, Cert: certAt(reportNow - 3*SecondsPerDay)},
		{URL: "https://odd.test/?a=1&b=<2>", Verdict: Up, Status: 200, ResponseMS: 0, CertError: "the server sent no certificate"},
	}
}

func TestTheReadableReportHasOneAlignedLinePerURLAndASummary(t *testing.T) {
	want := strings.Join([]string{
		"UP      200     41 ms  https://ok.test/  cert ok, expires 2027-03-06 (64 days)",
		"UP      301   1234 ms  https://soon.test/  cert expiring, expires 2027-01-02 (1 day)",
		"ERROR   503      7 ms  http://err.test/health",
		"DOWN      -         -  https://gone.test/  timed out (connect)",
		"UP      200     12 ms  https://old.test/  cert expired, expired 2026-12-29",
		"UP      200      0 ms  https://odd.test/?a=1&b=<2>  cert unreadable: the server sent no certificate",
		"6 checked: 4 up, 1 error status, 1 down; 1 certificate expires within 14 days; 1 certificate expired",
		"",
	}, "\n")
	if got := RenderText(sampleResults(), 14); got != want {
		t.Errorf("RenderText:\n%s\nwant:\n%s", got, want)
	}
}

func TestASummaryListsOnlyWhatHappenedWithPlurals(t *testing.T) {
	ok := []CheckResult{{URL: "http://a.test/", Verdict: Up, Status: 200, ResponseMS: 3}}
	if got := Summary(ok, 14); got != "1 checked: 1 up" {
		t.Errorf("clean summary %q", got)
	}
	if ExitStatus(ok) != 0 {
		t.Error("clean run should exit 0")
	}
	many := []CheckResult{
		{Verdict: Up, Cert: certAt(reportNow + SecondsPerDay)},
		{Verdict: Up, Cert: certAt(reportNow + 2*SecondsPerDay)},
		{Verdict: Up, Cert: certAt(reportNow - 1)},
		{Verdict: Up, Cert: certAt(reportNow - 2)},
		{Verdict: ErrorStatus}, {Verdict: ErrorStatus},
		{Verdict: Down}, {Verdict: Down},
	}
	want := "8 checked: 4 up, 2 error status, 2 down; 2 certificates expire within 1 day; 2 certificates expired"
	if got := Summary(many, 1); got != want {
		t.Errorf("Summary = %q, want %q", got, want)
	}
	if got := Summary(nil, 14); got != "0 checked: 0 up" {
		t.Errorf("empty summary %q", got)
	}
}

func TestAnyDownErrorStatusExpiringOrExpiredURLMakesTheExitStatus1(t *testing.T) {
	all := sampleResults()
	if ExitStatus(all) != 1 {
		t.Error("the sample should fail")
	}
	// Only the first and the unreadable-certificate results pass on their own.
	for i, r := range all {
		want := 1
		if i == 0 || i == 5 {
			want = 0
		}
		if got := ExitStatus([]CheckResult{r}); got != want {
			t.Errorf("result %d (%s): exit %d, want %d", i, r.URL, got, want)
		}
	}
	if ExitStatus(nil) != 0 {
		t.Error("no results should exit 0")
	}
}

func TestTheJSONReportCarriesEveryFieldAndMarksEachResult(t *testing.T) {
	o := Options{Timeout: 2500 * time.Millisecond, WarnDays: 14}
	doc := RenderJSON(sampleResults(), o, reportNow)
	if !strings.HasSuffix(doc, "}\n") || !strings.HasPrefix(doc, "{\n  \"ok\": false,\n  \"checked_at\"") {
		t.Errorf("JSON should be indented with ok first and end in a newline:\n%s", doc)
	}
	if !strings.Contains(doc, `"url": "https://odd.test/?a=1&b=<2>"`) {
		t.Errorf("URLs should not be HTML-escaped:\n%s", doc)
	}

	var report map[string]any
	if err := json.Unmarshal([]byte(doc), &report); err != nil {
		t.Fatal(err)
	}
	expect := func(what string, got, want any) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %#v, want %#v", what, got, want)
		}
	}
	expect("ok", report["ok"], false)
	expect("checked_at", report["checked_at"], "2027-01-01T00:00:00Z")
	expect("timeout_ms", report["timeout_ms"], 2500.0)
	expect("warn_days", report["warn_days"], 14.0)

	results := report["results"].([]any)
	expect("results", len(results), 6)
	first := results[0].(map[string]any)
	expect("first.url", first["url"], "https://ok.test/")
	expect("first.state", first["state"], "up")
	expect("first.ok", first["ok"], true)
	expect("first.http_status", first["http_status"], 200.0)
	expect("first.response_ms", first["response_ms"], 41.0)
	expect("first.error", first["error"], nil)
	expect("first.cert_error", first["cert_error"], nil)
	cert := first["cert"].(map[string]any)
	expect("first.cert.not_after", cert["not_after"], "2027-03-06T00:00:00Z")
	expect("first.cert.days_remaining", cert["days_remaining"], 64.0)
	expect("first.cert.state", cert["state"], "ok")

	errRow := results[2].(map[string]any)
	expect("error.state", errRow["state"], "error")
	expect("error.ok", errRow["ok"], false)

	down := results[3].(map[string]any)
	expect("down.state", down["state"], "down")
	expect("down.ok", down["ok"], false)
	expect("down.http_status", down["http_status"], nil)
	expect("down.response_ms", down["response_ms"], nil)
	expect("down.cert", down["cert"], nil)
	expect("down.error", down["error"], "timed out (connect)")

	expired := results[4].(map[string]any)["cert"].(map[string]any)
	expect("expired.days_remaining", expired["days_remaining"], -3.0)
	expect("expired.state", expired["state"], "expired")

	odd := results[5].(map[string]any)
	expect("odd.cert_error", odd["cert_error"], "the server sent no certificate")
	expect("odd.response_ms", odd["response_ms"], 0.0)
	expect("odd.ok", odd["ok"], true)

	// Results keep the documented key order.
	keys := []string{"url", "state", "ok", "http_status", "response_ms", "error", "cert", "cert_error"}
	firstRow := doc[strings.Index(doc, `"results": [`):]
	last := -1
	for _, k := range keys {
		at := strings.Index(firstRow, "\""+k+"\":")
		if at <= last {
			t.Errorf("key %q out of order", k)
		}
		last = at
	}
}

func TestAnEmptyRunIsValidJSONWithAnEmptyList(t *testing.T) {
	doc := RenderJSON(nil, DefaultOptions(), reportNow)
	if !strings.Contains(doc, `"results": []`) || !strings.Contains(doc, `"timeout_ms": 10000`) {
		t.Errorf("empty report:\n%s", doc)
	}
}
