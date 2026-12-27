package uptime

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func runOptions(t *testing.T, args ...string) Options {
	t.Helper()
	cmd, o, err := ParseArgs(args)
	if err != nil || cmd != CommandRun {
		t.Fatalf("ParseArgs(%q) = %v, %v; want a run", args, cmd, err)
	}
	return o
}

func usageMessage(args ...string) string {
	_, _, err := ParseArgs(args)
	var ue *UsageError
	if errors.As(err, &ue) {
		return ue.Message
	}
	return ""
}

func TestDefaultsApplyWhenOnlyURLsAreGiven(t *testing.T) {
	o := runOptions(t, "https://a.test/", "http://b.test:8080/x")
	if !slices.Equal(o.URLs, []string{"https://a.test/", "http://b.test:8080/x"}) || len(o.Files) != 0 {
		t.Errorf("urls %q files %q", o.URLs, o.Files)
	}
	if o.Timeout != 10*time.Second || o.WarnDays != 14 || o.JSON {
		t.Errorf("defaults: %+v", o)
	}
}

func TestFlagsTakeSeparateOrInlineValuesAndMixWithURLs(t *testing.T) {
	o := runOptions(t, "--json", "a", "-t", "3", "--warn-days=30", "-f", "one.txt", "b", "--file=two.txt", "--timeout=250ms")
	if !slices.Equal(o.URLs, []string{"a", "b"}) {
		t.Errorf("urls %q", o.URLs)
	}
	if !slices.Equal(o.Files, []string{"one.txt", "two.txt"}) {
		t.Errorf("files %q", o.Files)
	}
	if o.Timeout != 250*time.Millisecond || o.WarnDays != 30 || !o.JSON {
		t.Errorf("options %+v", o)
	}
}

func TestDoubleDashMakesLaterDashedWordsURLs(t *testing.T) {
	o := runOptions(t, "--", "--json", "-")
	if !slices.Equal(o.URLs, []string{"--json", "-"}) || o.JSON {
		t.Errorf("options %+v", o)
	}
	if o := runOptions(t, "-"); !slices.Equal(o.URLs, []string{"-"}) {
		t.Errorf("a lone dash should be a URL, got %+v", o)
	}
}

func TestHelpAndVersionWinWhereverTheyAppear(t *testing.T) {
	if cmd, _, err := ParseArgs([]string{"a", "--help"}); cmd != CommandHelp || err != nil {
		t.Errorf("--help: %v %v", cmd, err)
	}
	if cmd, _, err := ParseArgs([]string{"-V", "--bogus"}); cmd != CommandVersion || err != nil {
		t.Errorf("-V: %v %v", cmd, err)
	}
}

func TestBadCommandLinesNameTheProblem(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--bogus"}, "unknown option: --bogus"},
		{[]string{"--bogus=1"}, "unknown option: --bogus"},
		{[]string{"-t=5"}, "unknown option: -t=5"},
		{[]string{"--timeout"}, "--timeout needs a value"},
		{[]string{"a", "-f"}, "-f needs a value"},
		{[]string{"-w", "two"}, "--warn-days must be a whole number of days, got 'two'"},
		{[]string{"-w", "-1"}, "--warn-days must be a whole number of days, got '-1'"},
		{[]string{"--json=yes"}, "--json takes no value"},
		{[]string{"-t", "0"}, "--timeout must be more than zero"},
		{[]string{"-t", "0ms"}, "--timeout must be more than zero"},
		{[]string{"-t", "1.5"}, "--timeout must be whole seconds (10) or milliseconds (500ms), got '1.5'"},
		{[]string{"-t", "ms"}, "--timeout must be whole seconds (10) or milliseconds (500ms), got 'ms'"},
		{[]string{"-t", "5s"}, "--timeout must be whole seconds (10) or milliseconds (500ms), got '5s'"},
		{[]string{"-t", "86401"}, "--timeout must be at most one day"},
		{[]string{"-t", "86400001ms"}, "--timeout must be at most one day"},
		{[]string{"-t", "99999999999999999"}, "--timeout must be at most one day"},
	}
	for _, c := range cases {
		if got := usageMessage(c.args...); got != c.want {
			t.Errorf("ParseArgs(%q) message %q, want %q", c.args, got, c.want)
		}
	}
}

func TestTimeoutsAreSecondsUnlessTheyEndInMs(t *testing.T) {
	cases := map[string]time.Duration{
		"5":          5 * time.Second,
		"5ms":        5 * time.Millisecond,
		"86400":      24 * time.Hour,
		"86400000ms": 24 * time.Hour,
	}
	for in, want := range cases {
		if got, err := ParseTimeout(in); got != want || err != nil {
			t.Errorf("ParseTimeout(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
}

func TestURLFilesSkipBlanksAndCommentsAndTrimSpaces(t *testing.T) {
	text := "\ufeff# production\nhttps://a.test/\n\n   http://b.test/  \r\n\t# staging\nhttps://c.test/health\n"
	want := []string{"https://a.test/", "http://b.test/", "https://c.test/health"}
	if got := ParseURLList(text); !slices.Equal(got, want) {
		t.Errorf("ParseURLList = %q, want %q", got, want)
	}
	if got := ParseURLList(""); len(got) != 0 {
		t.Errorf("empty file gave %q", got)
	}
}

func TestURLFilesAreReadAfterTheArgumentsInOrder(t *testing.T) {
	fsys := fstest.MapFS{
		"a.txt": {Data: []byte("# first file\nhttp://a.test/\n")},
		"b.txt": {Data: []byte("http://b.test/\n\nhttp://c.test/\n")},
	}
	o := Options{URLs: []string{"http://arg.test/"}, Files: []string{"a.txt", "b.txt"}}
	got, err := CollectURLs(o, fsys)
	want := []string{"http://arg.test/", "http://a.test/", "http://b.test/", "http://c.test/"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("CollectURLs = %q, %v; want %q", got, err, want)
	}
}

func TestMissingUnreadableOrEmptyURLFilesAreUsageErrors(t *testing.T) {
	fsys := fstest.MapFS{
		"empty.txt":  {Data: []byte("# nothing yet\n\n")},
		"binary.txt": {Data: []byte{'h', 't', 0xff, 0xfe, '\n'}},
	}
	cases := []struct {
		files  []string
		prefix string
	}{
		{[]string{"nope.txt"}, "cannot read URL file nope.txt: "},
		{[]string{"empty.txt"}, "no URLs given"},
		{[]string{"binary.txt"}, "URL file binary.txt is not UTF-8 text"},
		{nil, "no URLs given"},
	}
	for _, c := range cases {
		_, err := CollectURLs(Options{Files: c.files}, fsys)
		var ue *UsageError
		if !errors.As(err, &ue) || !strings.HasPrefix(ue.Message, c.prefix) {
			t.Errorf("CollectURLs(%q) error %v, want prefix %q", c.files, err, c.prefix)
		}
	}
}

func TestURLFilesAreReadFromDiskWithoutAnFS(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/urls.txt"
	if err := os.WriteFile(path, []byte("http://disk.test/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := CollectURLs(Options{Files: []string{path}}, nil)
	if err != nil || !slices.Equal(got, []string{"http://disk.test/"}) {
		t.Errorf("CollectURLs = %q, %v", got, err)
	}
	_, err = CollectURLs(Options{Files: []string{dir + "/missing.txt"}}, nil)
	if err == nil || err.Error() != "cannot read URL file "+dir+"/missing.txt: no such file or directory" {
		t.Errorf("missing file error %v", err)
	}
}
