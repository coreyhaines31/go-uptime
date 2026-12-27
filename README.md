# go-uptime

A small uptime checker written in Go. Give it URLs; it requests each one and reports the HTTP status, the response time, whether the URL is up, and, for HTTPS, when the TLS certificate expires. It exits non-zero when something needs attention, so it fits in cron jobs, CI, and shell scripts.

This is the Go version of [blood-uptime](https://github.com/coreyhaines31/blood-uptime), with the same options, report formats, and exit statuses. There is also a Rust version, [`rust-uptime`](https://github.com/coreyhaines31/rust-uptime).

It is one binary with no accounts, no hosted service, and no telemetry. It only talks to the URLs you give it, and it uses only the Go standard library.

```console
$ go-uptime -t 1 http://127.0.0.1:18080/ok http://127.0.0.1:18080/broken http://127.0.0.1:18080/slow https://example.com/
UP      200      1 ms  http://127.0.0.1:18080/ok
ERROR   503      0 ms  http://127.0.0.1:18080/broken
DOWN      -         -  http://127.0.0.1:18080/slow  timed out (total)
UP      200     60 ms  https://example.com/  cert ok, expires 2027-02-22 (57 days)
4 checked: 2 up, 1 error status, 1 down
$ echo $?
1
```

## Build

You need Go 1.24 or newer. CI tests Go 1.24, 1.25, 1.26, and 1.27 on Linux. There are no third-party dependencies.

```sh
git clone https://github.com/coreyhaines31/go-uptime
cd go-uptime
go test ./...                          # all tests run against loopback servers
go build -o go-uptime ./cmd/go-uptime  # native binary in the current folder
```

Or install it into `$(go env GOPATH)/bin`:

```sh
go install github.com/coreyhaines31/go-uptime/cmd/go-uptime@latest
```

## Run

```sh
go-uptime https://example.com/ https://api.example.com/health
go-uptime --file urls.txt
go-uptime --json --timeout 5 --warn-days 30 --file urls.txt
go-uptime -t 500ms http://10.0.0.5:8080/healthz || echo "needs attention"
```

A URL file has one URL per line:

```text
# production
https://example.com/
https://api.example.com/health

# internal
http://10.0.0.5:8080/healthz
```

| Option | Meaning |
|---|---|
| `URL...` | URLs to check, `http://` or `https://`. |
| `-f`, `--file PATH` | Read URLs from a file, one per line. Blank lines and lines starting with `#` are skipped. Repeatable; combines with URLs on the command line. |
| `-t`, `--timeout TIME` | Time limit per URL, in seconds (`10`) or milliseconds (`500ms`). Default 10 seconds, at most one day. |
| `-w`, `--warn-days DAYS` | Fail when a certificate expires within this many days. Default 14. |
| `--json` | Print the report as JSON. |
| `-h`, `--help` / `-V`, `--version` | Help and version. |

Long options take `--name value` or `--name=value`, and `--` makes every later argument a URL.

Each URL gets one of three states:

- **up**: the server answered with a status below 400. Redirects are not followed, so a `301` counts as up and is reported as `301`.
- **error**: the server answered with 400 or above.
- **down**: no answer: a bad URL, DNS failure, refused connection, TLS failure (including an expired, not yet valid, untrusted, or wrong-host certificate), or timeout. A timeout names how far the request got: `connect`, `TLS handshake`, or `total`.

For an HTTPS URL that answered, the report adds the certificate's expiry date, days remaining, and `ok`, `expiring` (within `--warn-days`), or `expired`.

The exit status is:

- `0` when every URL is up and no certificate is expired or expiring.
- `1` when any URL is down, answered 400 or above, or has an expired or expiring certificate.
- `2` when the command line or a URL file can't be used. The reason goes to standard error.

### JSON

`--json` prints the same results. Missing values are `null`, `ok` at the top is the run's verdict, and each result's `ok` says whether that URL passed.

```json
{
  "ok": true,
  "checked_at": "2026-12-27T01:17:25Z",
  "timeout_ms": 10000,
  "warn_days": 14,
  "results": [
    {
      "url": "https://example.com/",
      "state": "up",
      "ok": true,
      "http_status": 200,
      "response_ms": 66,
      "error": null,
      "cert": {
        "not_after": "2027-02-22T23:53:08Z",
        "days_remaining": 57,
        "state": "ok"
      },
      "cert_error": null
    }
  ]
}
```

`state` is `up`, `error`, or `down`. `cert_error` explains an HTTPS URL that answered but sent no certificate to read.

### As a library

The root package, `github.com/coreyhaines31/go-uptime`, exposes the checker and the reports:

```go
c := &uptime.Checker{Timeout: 5 * time.Second, WarnDays: 30}
r := c.Check(ctx, "https://example.com/")
fmt.Print(uptime.RenderText([]uptime.CheckResult{r}, 30))
```

## How it works

- The check sends one `GET` with `net/http` and stops at the response headers, so `response_ms` is the time to the headers and large pages don't slow the check. The body is never read. One deadline covers DNS, connecting, the TLS handshake, and waiting for headers.
- For HTTPS, the certificate comes from the same connection: Go verifies the chain against the system's trusted roots and the host name, and the check keeps the leaf certificate's expiry date. Blood's version opens a second TLS 1.3 connection for this; Go's TLS hands the certificate back, so one connection is enough.
- Each check uses a fresh connection, sends `User-Agent: go-uptime/0.1.0`, and ignores `HTTP_PROXY` and `HTTPS_PROXY`, since the point is to reach the server itself.
- Plain `http://` and private addresses such as `127.0.0.1` or `10.0.0.5` are allowed on purpose, so you can check internal health endpoints.

## Tests

`go test ./...` runs 42 tests, none of which use the internet:

- HTTP checks run against a loopback `httptest` server on `127.0.0.1:0`, covering 200, 301 (not followed), 404, 503, a server slower than the timeout, a body that never finishes, a server that hangs up, a closed port, bad URLs, and an unsupported scheme.
- HTTPS checks run against loopback TLS servers presenting certificates the tests mint with `crypto/x509`: one expiring in 10 or 40 days (checked against several warning windows), one already expired, one not yet valid, one from an untrusted CA, one for the wrong host, a TLS 1.2-only server, a plain HTTP server on an `https://` URL, and a server that never answers the handshake. A test CA stands in for the system's roots, so this tests reading the expiry from a real handshake, not just the date arithmetic.
- Unit tests cover the date math at its edges (the exact warning boundary, one second past expiry, leap days, years 1950 and 9999), argument parsing and every usage error, URL files, the exact text report, the JSON fields and key order, and the exit status.
- End-to-end tests run `Run` and the compiled `go-uptime` program, checking standard output, standard error, and exit statuses 0, 1, and 2.

## Limits of v1

- **An expired or untrusted certificate has no date.** Verification fails before the date is kept, so the URL is reported down with the reason (for example `TLS: certificate expired`).
- **Leaf expiry only.** No revocation (OCSP or CRL) checks, and intermediate certificates' dates are not reported.
- **One request shape.** `GET` only, no redirects followed, no custom headers or authentication, no proxy, and no checks on the response body.
- **One URL at a time.** URLs are checked in order, so a list of slow URLs takes up to the timeout for each.
- **No scheduling or alerting.** Run it from cron, CI, or a systemd timer and act on the exit status or JSON.
- Unlike the Blood version, TLS 1.2 servers and IPv6-only hosts work.
- Tested on Linux x86-64. It should build anywhere Go does, but macOS and Windows have not been tried.

## License

MIT. See [LICENSE](LICENSE).

## Related

For security scans and alerts for small SaaS teams, see [HoneyWarden](https://www.honeywarden.com/).

## Other Go primitives

Other small open-source tools in the same set of Go primitives:

- [go-analytics](https://github.com/coreyhaines31/go-analytics): a small self-hosted collector for pageviews and custom events
- [go-seo-crawler](https://github.com/coreyhaines31/go-seo-crawler): crawls a site and reports SEO problems
- [go-forms](https://github.com/coreyhaines31/go-forms): a single-binary endpoint that stores HTML form submissions
- [go-links](https://github.com/coreyhaines31/go-links): a short-link and UTM redirector with click reports
- [go-email-verifier](https://github.com/coreyhaines31/go-email-verifier): checks whether an email address can receive mail
- [go-sitemap](https://github.com/coreyhaines31/go-sitemap): checks sitemaps and robots.txt, and generates sitemaps
- [go-structured-data](https://github.com/coreyhaines31/go-structured-data): checks a page's JSON-LD structured data
- [go-og-image](https://github.com/coreyhaines31/go-og-image): writes 1200x630 Open Graph PNG images
- [go-link-preview](https://github.com/coreyhaines31/go-link-preview): reads a page's title, description, and Open Graph and Twitter tags
- [go-webhooks](https://github.com/coreyhaines31/go-webhooks): stores incoming webhooks and forwards them with retries
- [go-invoice](https://github.com/coreyhaines31/go-invoice): renders an invoice PDF from JSON
- [go-email-auth](https://github.com/coreyhaines31/go-email-auth): checks a domain's SPF, DMARC, and DKIM records
- [go-llms-txt](https://github.com/coreyhaines31/go-llms-txt): checks that a site's llms.txt exists and has the usual shape
