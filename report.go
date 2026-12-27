package uptime

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// ExitStatus is the run's exit status: 0 when every URL passed, 1 when any failed.
func ExitStatus(results []CheckResult) int {
	for _, r := range results {
		if r.Failed() {
			return 1
		}
	}
	return 0
}

// RenderText returns one aligned line per URL, then a summary line:
//
//	UP      200     41 ms  https://example.com/  cert ok, expires 2027-03-01 (64 days)
//	DOWN      -         -  https://b.test/  timed out (connect)
//	2 checked: 1 up, 1 down
func RenderText(results []CheckResult, warnDays uint64) string {
	var b strings.Builder
	for _, r := range results {
		status, ms := "-", "-"
		if r.Status != 0 {
			status = strconv.Itoa(r.Status)
			ms = strconv.FormatInt(r.ResponseMS, 10) + " ms"
		}
		fmt.Fprintf(&b, "%-6s%5s%10s  %s", strings.ToUpper(r.Verdict.String()), status, ms, r.URL)
		if r.Error != "" {
			b.WriteString("  " + r.Error)
		}
		if c := r.Cert; c != nil {
			date := FormatUnix(c.NotAfter)[:10]
			if c.State == CertExpired {
				fmt.Fprintf(&b, "  cert %s, expired %s", c.State, date)
			} else {
				fmt.Fprintf(&b, "  cert %s, expires %s (%s)", c.State, date, countPhrase(c.DaysRemaining, "day", "days"))
			}
		}
		if r.CertError != "" {
			b.WriteString("  cert unreadable: " + r.CertError)
		}
		b.WriteString("\n")
	}
	b.WriteString(Summary(results, warnDays))
	b.WriteString("\n")
	return b.String()
}

// Summary counts the results, naming only what happened:
//
//	3 checked: 2 up, 1 down; 1 certificate expires within 14 days
func Summary(results []CheckResult, warnDays uint64) string {
	var up, errs, down, expiring, expired int64
	for _, r := range results {
		switch r.Verdict {
		case Up:
			up++
		case ErrorStatus:
			errs++
		case Down:
			down++
		}
		if r.Cert != nil {
			switch r.Cert.State {
			case CertExpiring:
				expiring++
			case CertExpired:
				expired++
			}
		}
	}
	s := fmt.Sprintf("%d checked: %d up", len(results), up)
	if errs > 0 {
		s += fmt.Sprintf(", %d error status", errs)
	}
	if down > 0 {
		s += fmt.Sprintf(", %d down", down)
	}
	if expiring > 0 {
		s += "; " + countPhrase(expiring, "certificate expires", "certificates expire") +
			" within " + strconv.FormatUint(warnDays, 10) + plural(warnDays == 1, " day", " days")
	}
	if expired > 0 {
		s += "; " + countPhrase(expired, "certificate", "certificates") + " expired"
	}
	return s
}

func countPhrase(n int64, one, many string) string {
	return strconv.FormatInt(n, 10) + plural(n == 1, " "+one, " "+many)
}

func plural(single bool, one, many string) string {
	if single {
		return one
	}
	return many
}

type jsonCert struct {
	NotAfter      string `json:"not_after"`
	DaysRemaining int64  `json:"days_remaining"`
	State         string `json:"state"`
}

type jsonResult struct {
	URL        string    `json:"url"`
	State      string    `json:"state"`
	OK         bool      `json:"ok"`
	HTTPStatus *int      `json:"http_status"`
	ResponseMS *int64    `json:"response_ms"`
	Error      *string   `json:"error"`
	Cert       *jsonCert `json:"cert"`
	CertError  *string   `json:"cert_error"`
}

type jsonReport struct {
	OK        bool         `json:"ok"`
	CheckedAt string       `json:"checked_at"`
	TimeoutMS int64        `json:"timeout_ms"`
	WarnDays  uint64       `json:"warn_days"`
	Results   []jsonResult `json:"results"`
}

// RenderJSON returns the report as indented JSON. The top-level ok is the
// run's verdict (exit status 0); each result's ok says whether that URL
// passed. Missing values are null. checkedAt is Unix seconds.
func RenderJSON(results []CheckResult, o Options, checkedAt int64) string {
	rows := make([]jsonResult, 0, len(results))
	for _, r := range results {
		row := jsonResult{URL: r.URL, State: r.Verdict.String(), OK: !r.Failed()}
		if r.Status != 0 {
			status, ms := r.Status, r.ResponseMS
			row.HTTPStatus, row.ResponseMS = &status, &ms
		}
		if r.Error != "" {
			e := r.Error
			row.Error = &e
		}
		if c := r.Cert; c != nil {
			row.Cert = &jsonCert{NotAfter: FormatUnix(c.NotAfter), DaysRemaining: c.DaysRemaining, State: c.State.String()}
		}
		if r.CertError != "" {
			e := r.CertError
			row.CertError = &e
		}
		rows = append(rows, row)
	}
	report := jsonReport{
		OK:        ExitStatus(results) == 0,
		CheckedAt: FormatUnix(checkedAt),
		TimeoutMS: o.Timeout.Milliseconds(),
		WarnDays:  o.WarnDays,
		Results:   rows,
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // keep & < > in URLs readable
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		// Every field is a string, number, bool, or nil pointer; this cannot fail.
		panic(err)
	}
	return b.String()
}
