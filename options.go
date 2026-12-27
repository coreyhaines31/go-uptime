package uptime

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Version is the go-uptime release.
const Version = "0.1.0"

// Defaults for the options a command line leaves out.
const (
	DefaultTimeout  = 10 * time.Second
	DefaultWarnDays = 14
)

// Help is the text printed for -h and --help.
const Help = `usage: go-uptime [OPTIONS] [URL]...

Checks each URL and reports its HTTP status, response time, and, for HTTPS,
the TLS certificate's expiry date.

Options:
  -f, --file PATH        read URLs from PATH, one per line ('#' starts a comment);
                         repeatable, and combines with URLs given as arguments
  -t, --timeout TIME     per-URL time limit: seconds (10) or milliseconds (500ms);
                         default 10
  -w, --warn-days DAYS   fail when a certificate expires within DAYS days;
                         default 14
      --json             print the report as JSON
  -h, --help             show this help
  -V, --version          show the version

Exit status:
  0  every URL answered below 400 and no certificate is expired or expiring
  1  a URL is down, answered 400 or above, or has an expired or expiring certificate
  2  the command line or a URL file could not be read

`

// Options says what to check and how.
type Options struct {
	// URLs given as arguments, in order.
	URLs []string
	// Files are URL files to read, in order, after URLs.
	Files    []string
	Timeout  time.Duration
	WarnDays uint64
	JSON     bool
}

// DefaultOptions returns Options with the default timeout and warning window.
func DefaultOptions() Options {
	return Options{Timeout: DefaultTimeout, WarnDays: DefaultWarnDays}
}

// Command is what a command line asks for.
type Command int

const (
	// CommandRun checks URLs.
	CommandRun Command = iota
	// CommandHelp prints the help text.
	CommandHelp
	// CommandVersion prints the version.
	CommandVersion
)

// UsageError is a command line or URL file that cannot be used. Its message is
// shown to the user and the run exits with status 2.
type UsageError struct{ Message string }

func (e *UsageError) Error() string { return e.Message }

func usageErrorf(format string, args ...any) error {
	return &UsageError{Message: fmt.Sprintf(format, args...)}
}

// ParseArgs parses the arguments after the program name. --flag=value and
// --flag value both work, and -- ends the options. -h and -V win wherever they
// appear.
func ParseArgs(args []string) (Command, Options, error) {
	o := DefaultOptions()
	rest := false
	for i := 0; i < len(args); {
		a := args[i]
		i++
		if rest || a == "-" || !strings.HasPrefix(a, "-") {
			o.URLs = append(o.URLs, a)
			continue
		}
		if a == "--" {
			rest = true
			continue
		}
		name, value, inline := splitFlag(a)
		switch name {
		case "-h", "--help":
			return CommandHelp, o, nil
		case "-V", "--version":
			return CommandVersion, o, nil
		case "--json":
			if inline {
				return CommandRun, o, usageErrorf("--json takes no value")
			}
			o.JSON = true
			continue
		case "-f", "--file", "-t", "--timeout", "-w", "--warn-days":
		default:
			return CommandRun, o, usageErrorf("unknown option: %s", name)
		}
		if !inline {
			if i >= len(args) {
				return CommandRun, o, usageErrorf("%s needs a value", name)
			}
			value = args[i]
			i++
		}
		switch name {
		case "-f", "--file":
			o.Files = append(o.Files, value)
		case "-t", "--timeout":
			d, err := ParseTimeout(value)
			if err != nil {
				return CommandRun, o, err
			}
			o.Timeout = d
		default:
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return CommandRun, o, usageErrorf("--warn-days must be a whole number of days, got '%s'", value)
			}
			o.WarnDays = n
		}
	}
	return CommandRun, o, nil
}

// splitFlag splits --name=value at the first '='. Short flags and flags
// without '=' have no inline value.
func splitFlag(a string) (name, value string, inline bool) {
	if strings.HasPrefix(a, "--") {
		if n, v, ok := strings.Cut(a, "="); ok {
			return n, v, true
		}
	}
	return a, "", false
}

// ParseTimeout reads 5 as five seconds and 500ms as half a second. Zero is
// refused, since it would disable the limit, and so is anything over a day.
func ParseTimeout(value string) (time.Duration, error) {
	digits, ms := strings.CutSuffix(value, "ms")
	n, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return 0, usageErrorf("--timeout must be whole seconds (10) or milliseconds (500ms), got '%s'", value)
	}
	if n == 0 {
		return 0, usageErrorf("--timeout must be more than zero")
	}
	if n > 86_400_000 || (!ms && n > 86_400) {
		return 0, usageErrorf("--timeout must be at most one day")
	}
	if ms {
		return time.Duration(n) * time.Millisecond, nil
	}
	return time.Duration(n) * time.Second, nil
}

// ParseURLList returns the URLs in a URL file: one per line, surrounding
// spaces trimmed, blank lines and lines starting with '#' skipped.
func ParseURLList(text string) []string {
	var urls []string
	for _, line := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		urls = append(urls, t)
	}
	return urls
}

// CollectURLs returns the URLs from the arguments, then from each URL file in
// order. Reading files goes through fsys when it is set and the operating
// system otherwise.
func CollectURLs(o Options, fsys fs.FS) ([]string, error) {
	urls := append([]string(nil), o.URLs...)
	for _, path := range o.Files {
		var data []byte
		var err error
		if fsys != nil {
			data, err = fs.ReadFile(fsys, path)
		} else {
			data, err = os.ReadFile(path)
		}
		if err != nil {
			var pe *fs.PathError
			if errors.As(err, &pe) {
				err = pe.Err
			}
			return nil, usageErrorf("cannot read URL file %s: %v", path, err)
		}
		if !utf8.Valid(data) {
			return nil, usageErrorf("URL file %s is not UTF-8 text", path)
		}
		urls = append(urls, ParseURLList(string(data))...)
	}
	if len(urls) == 0 {
		return nil, usageErrorf("no URLs given")
	}
	return urls, nil
}
