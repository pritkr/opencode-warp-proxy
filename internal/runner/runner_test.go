package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBuildEnvInjectsProxyAndStripsForbiddenVars(t *testing.T) {
	base := []string{
		"PATH=/usr/bin:/bin",
		"ALL_PROXY=socks5://127.0.0.1:1080",
		"all_proxy=socks5://127.0.0.1:1080",
		"DO_NOT_TRACK=1",
		"OTEL_SDK_DISABLED=true",
		"HTTP_PROXY=http://127.0.0.1:9999",
		"http_proxy=http://127.0.0.1:9999",
		"HTTPS_PROXY=http://corp:3128",
		"NO_PROXY=example.com",
		"KEEP_ME=hello",
	}

	got := BuildEnv(base, "127.0.0.1:8118")
	envMap := make(map[string]string, len(got))
	for _, entry := range got {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("malformed env entry %q", entry)
		}
		envMap[k] = v
	}

	for _, banned := range []string{"ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"} {
		if val, exists := envMap[banned]; exists {
			t.Fatalf("expected %s to be stripped, got %q", banned, val)
		}
	}

	if envMap["OPENCODE_WARP_PROXY"] != "http://127.0.0.1:8118" {
		t.Fatalf("OPENCODE_WARP_PROXY = %q, want http://127.0.0.1:8118", envMap["OPENCODE_WARP_PROXY"])
	}
	if envMap["HTTPS_PROXY"] != "http://corp:3128" {
		t.Fatalf("HTTPS_PROXY = %q, want non-loopback corporate proxy preserved", envMap["HTTPS_PROXY"])
	}
	if envMap["NO_PROXY"] != "example.com" {
		t.Fatalf("NO_PROXY = %q, want example.com", envMap["NO_PROXY"])
	}
	if envMap["KEEP_ME"] != "hello" {
		t.Fatalf("KEEP_ME = %q, want hello", envMap["KEEP_ME"])
	}
}

func TestIsLoopbackProxyValue(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"http://127.0.0.1:8118", true},
		{"http://localhost:8118", true},
		{"http://sub.localhost.:8118", true},
		{"http://[::1]:8118", true},
		{"::1", true},
		{"::1:1080", false}, // ambiguous host:port without brackets
		{"[::1]:1080", true},
		{"http://corp-proxy:3128", false},
		{"", false},
	} {
		if got := IsLoopbackProxyValue(tc.in); got != tc.want {
			t.Fatalf("IsLoopbackProxyValue(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestBuildEnvGlobalProxyMode(t *testing.T) {
	base := []string{
		"OPENCODE_WARP_GLOBAL_PROXY=1",
		"NO_PROXY=example.com",
		"ALL_PROXY=socks5://127.0.0.1:1080",
	}
	got := BuildEnv(base, "127.0.0.1:8118")
	envMap := make(map[string]string, len(got))
	for _, entry := range got {
		k, v, _ := strings.Cut(entry, "=")
		envMap[k] = v
	}
	if envMap["OPENCODE_WARP_PROXY"] != "http://127.0.0.1:8118" {
		t.Fatalf("OPENCODE_WARP_PROXY = %q", envMap["OPENCODE_WARP_PROXY"])
	}
	if envMap["HTTPS_PROXY"] != "http://127.0.0.1:8118" || envMap["HTTP_PROXY"] != "http://127.0.0.1:8118" {
		t.Fatalf("HTTPS_PROXY/HTTP_PROXY = %q / %q", envMap["HTTPS_PROXY"], envMap["HTTP_PROXY"])
	}
	if envMap["NO_PROXY"] != "localhost,127.0.0.1,::1,example.com" {
		t.Fatalf("NO_PROXY = %q", envMap["NO_PROXY"])
	}
	if _, exists := envMap["ALL_PROXY"]; exists {
		t.Fatalf("ALL_PROXY should be stripped")
	}
}

func TestRunProcessSubprocessEnvAndExitCode(t *testing.T) {
	t.Setenv("ALL_PROXY", "socks5://127.0.0.1:9050")
	t.Setenv("DO_NOT_TRACK", "1")
	t.Setenv("OTEL_SDK_DISABLED", "true")
	t.Setenv("GO_RUNNER_HELPER", "1")

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code, err := runProcess(
		context.Background(),
		exe,
		"127.0.0.1:8118",
		[]string{"-test.run=^TestRunnerHelperProcess$", "--", "env-exit-7"},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if err != nil {
		t.Fatalf("runProcess error: %v (stderr=%s)", err, stderr.String())
	}
	if code != 7 {
		t.Fatalf("exit code = %d, want 7 (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}

	out := stdout.String()
	for _, want := range []string{
		"HTTP_PROXY=<unset>",
		"HTTPS_PROXY=<unset>",
		"ALL_PROXY=<unset>",
		"DO_NOT_TRACK=1",
		"OTEL_SDK_DISABLED=true",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("helper stdout missing %q:\n%s", want, out)
		}
	}
}

func TestRunProcessContextCancellation(t *testing.T) {
	t.Setenv("GO_RUNNER_HELPER", "1")

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	var stdout, stderr bytes.Buffer
	_, err = runProcess(
		ctx,
		exe,
		"127.0.0.1:8118",
		[]string{"-test.run=^TestRunnerHelperProcess$", "--", "sleep"},
		strings.NewReader(""),
		&stdout,
		&stderr,
	)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
}

func TestRunnerHelperProcess(t *testing.T) {
	if os.Getenv("GO_RUNNER_HELPER") != "1" {
		return
	}

	var mode string
	for i, arg := range os.Args {
		if arg == "--" && i+1 < len(os.Args) {
			mode = os.Args[i+1]
			break
		}
	}

	switch mode {
	case "env-exit-7":
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "DO_NOT_TRACK", "OTEL_SDK_DISABLED"} {
			if v, ok := os.LookupEnv(k); ok {
				fmt.Printf("%s=%s\n", k, v)
			} else {
				fmt.Printf("%s=<unset>\n", k)
			}
		}
		os.Exit(7)
	case "sleep":
		time.Sleep(10 * time.Second)
		os.Exit(0)
	default:
		if n, err := strconv.Atoi(mode); err == nil {
			os.Exit(n)
		}
		os.Exit(0)
	}
}

func TestMergeNoProxy(t *testing.T) {
	if got := MergeNoProxy(NoProxyList, "Example.com, LOCALHOST, 10.0.0.0/8"); got != "localhost,127.0.0.1,::1,Example.com,10.0.0.0/8" {
		t.Fatalf("MergeNoProxy = %q", got)
	}
	if got := MergeNoProxy(NoProxyList, "*"); got != "*" {
		t.Fatalf("MergeNoProxy(*) = %q, want *", got)
	}
	if got := MergeNoProxy(NoProxyList, "foo.com,*", "bar.com"); got != "*" {
		t.Fatalf("MergeNoProxy(comma *) = %q, want *", got)
	}
}
