// Package uptime checks URLs and reports their HTTP status, response time,
// and, for HTTPS, when the TLS certificate expires.
//
// The go-uptime command is a thin wrapper around Run; Checker, RenderText,
// and RenderJSON are usable on their own.
package uptime

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"time"
)

// Exit statuses.
const (
	ExitOK      = 0
	ExitFailed  = 1
	ExitUsage   = 2
	programName = "go-uptime"
)

// Run runs the whole program on args (without the program name), writing the
// report to stdout and usage errors to stderr, and returns the exit status.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return run(ctx, args, stdout, stderr, nil)
}

// run is Run with the trusted roots chosen by the caller, so tests can trust
// a CA of their own. Nil roots means the system's.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, roots *x509.CertPool) int {
	cmd, o, err := ParseArgs(args)
	if err != nil {
		return usageError(stderr, err)
	}
	switch cmd {
	case CommandHelp:
		io.WriteString(stdout, Help)
		return ExitOK
	case CommandVersion:
		fmt.Fprintf(stdout, "%s %s\n", programName, Version)
		return ExitOK
	}
	urls, err := CollectURLs(o, nil)
	if err != nil {
		return usageError(stderr, err)
	}

	checkedAt := time.Now().Unix()
	c := &Checker{Timeout: o.Timeout, WarnDays: o.WarnDays, RootCAs: roots}
	results := make([]CheckResult, 0, len(urls))
	for _, u := range urls {
		results = append(results, c.Check(ctx, u))
	}
	if o.JSON {
		io.WriteString(stdout, RenderJSON(results, o, checkedAt))
	} else {
		io.WriteString(stdout, RenderText(results, o.WarnDays))
	}
	return ExitStatus(results)
}

func usageError(stderr io.Writer, err error) int {
	var ue *UsageError
	if !errors.As(err, &ue) {
		ue = &UsageError{Message: err.Error()}
	}
	fmt.Fprintf(stderr, "%s: %s\nRun '%s --help' for usage.\n", programName, ue.Message, programName)
	return ExitUsage
}
