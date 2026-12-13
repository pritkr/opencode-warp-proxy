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
		"HTTP_PROXY=http://stale:9999",
		"http_proxy=http://stale:9999",
		"HTTPS_PROXY=http://stale:9999",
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

	for _, banned := range []string{"ALL_PROXY", "all_proxy", "DO_NOT_TRACK", "OTEL_SDK_DISABLED"} {
		if val, exists := envMap[banned]; exists {
			t.Fatalf("expected %s to be stripped, got %q", banned, val)
		}
	}

	if envMap["HTTP_PROXY"] != "http://127.0.0.1:8118" || envMap["http_proxy"] != "http://127.0.0.1:8118" {
		t.Fatalf("HTTP_PROXY/http_proxy = %q / %q, want http://127.0.0.1:8118", envMap["HTTP_PROXY"], envMap["http_proxy"])
	}
	if envMap["HTTPS_PROXY"] != "http://127.0.0.1:8118" || envMap["https_proxy"] != "http://127.0.0.1:8118" {
		t.Fatalf("HTTPS_PROXY/https_proxy = %q / %q, want http://127.0.0.1:8118", envMap["HTTPS_PROXY"], envMap["https_proxy"])
	}
	if envMap["NO_PROXY"] != "localhost,127.0.0.1,::1,example.com" || envMap["no_proxy"] != "localhost,127.0.0.1,::1,example.com" {
		t.Fatalf("NO_PROXY/no_proxy = %q / %q, want localhost,127.0.0.1,::1,example.com", envMap["NO_PROXY"], envMap["no_proxy"])
	}
	if envMap["KEEP_ME"] != "hello" {
		t.Fatalf("KEEP_ME = %q, want hello", envMap["KEEP_ME"])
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
		"HTTP_PROXY=http://127.0.0.1:8118",
		"HTTPS_PROXY=http://127.0.0.1:8118",
		"NO_PROXY=localhost,127.0.0.1,::1",
		"ALL_PROXY=<unset>",
		"DO_NOT_TRACK=<unset>",
		"OTEL_SDK_DISABLED=<unset>",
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
