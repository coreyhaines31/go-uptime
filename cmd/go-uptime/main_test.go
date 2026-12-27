package main

// End-to-end tests of the real program: the test binary re-runs itself as
// go-uptime, so exit statuses and output are what a shell would see. Every
// URL points at a loopback server.

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if os.Getenv("GO_UPTIME_RUN_MAIN") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

func goUptime(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "GO_UPTIME_RUN_MAIN=1")
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		code = exit.ExitCode()
	default:
		t.Fatal(err)
	}
	return code, out.String(), errOut.String()
}

func server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestTheProgramExits0WhenEverythingIsUp(t *testing.T) {
	srv := server(t)
	code, out, errOut := goUptime(t, srv.URL+"/ok")
	if code != 0 || !strings.HasPrefix(out, "UP      200 ") || !strings.HasSuffix(out, "1 checked: 1 up\n") || errOut != "" {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestTheProgramExits1WhenAURLNeedsAttention(t *testing.T) {
	srv := server(t)
	code, out, _ := goUptime(t, "--json", srv.URL+"/ok", srv.URL+"/broken")
	if code != 1 || !strings.HasPrefix(out, "{\n  \"ok\": false,") || !strings.Contains(out, `"http_status": 503`) {
		t.Errorf("exit %d, stdout:\n%s", code, out)
	}
}

func TestTheProgramExits2ForABadCommandLine(t *testing.T) {
	code, out, errOut := goUptime(t, "--timeout")
	if code != 2 || out != "" || errOut != "go-uptime: --timeout needs a value\nRun 'go-uptime --help' for usage.\n" {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestTheProgramPrintsItsVersion(t *testing.T) {
	if code, out, _ := goUptime(t, "--version"); code != 0 || out != "go-uptime 0.1.0\n" {
		t.Errorf("exit %d, stdout %q", code, out)
	}
}
