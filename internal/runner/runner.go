package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// NoProxyList is the default bypass list injected into child processes.
const NoProxyList = "localhost,127.0.0.1,::1"

var strippedEnvKeys = map[string]struct{}{
	"ALL_PROXY":         {},
	"DO_NOT_TRACK":      {},
	"OTEL_SDK_DISABLED": {},
	"HTTP_PROXY":        {},
	"HTTPS_PROXY":       {},
	"NO_PROXY":          {},
}

// RunOpenCode spawns opencode with proxy environment variables injected and
// telemetry/ALL_PROXY variables stripped, forwarding stdio and returning its exit code.
func RunOpenCode(ctx context.Context, proxyAddr string, args []string) (int, error) {
	return RunOpenCodeWithEnv(ctx, proxyAddr, nil, args)
}

// RunOpenCodeWithEnv spawns opencode with proxy and extra environment variables
// injected and telemetry/ALL_PROXY variables stripped.
func RunOpenCodeWithEnv(ctx context.Context, proxyAddr string, extraEnv, args []string) (int, error) {
	return runProcessWithEnv(ctx, "opencode", proxyAddr, extraEnv, args, os.Stdin, os.Stdout, os.Stderr)
}

// MergeNoProxy combines default bypass entries with any existing NO_PROXY values
// (trimming whitespace and deduplicating case-insensitively). A literal "*" is
// preserved verbatim.
func MergeNoProxy(defaults string, existing ...string) string {
	seen := make(map[string]struct{})
	var merged []string
	add := func(raw string) bool {
		for _, part := range strings.Split(raw, ",") {
			item := strings.TrimSpace(part)
			if item == "" {
				continue
			}
			if item == "*" {
				return true
			}
			key := strings.ToLower(item)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			merged = append(merged, item)
		}
		return false
	}
	if add(defaults) {
		return "*"
	}
	for _, e := range existing {
		if add(e) {
			return "*"
		}
	}
	return strings.Join(merged, ",")
}

// BuildEnv returns a copy of base with HTTP_PROXY, HTTPS_PROXY, and NO_PROXY set
// for proxyAddr, and ALL_PROXY, DO_NOT_TRACK, and OTEL_SDK_DISABLED stripped.
func BuildEnv(base []string, proxyAddr string) []string {
	out := make([]string, 0, len(base)+6)
	var existingNoProxy []string
	for _, entry := range base {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(k)
		if upper == "NO_PROXY" && v != "" {
			existingNoProxy = append(existingNoProxy, v)
		}
		if _, strip := strippedEnvKeys[upper]; strip {
			continue
		}
		out = append(out, entry)
	}

	proxyURL := normalizeProxyURL(proxyAddr)
	if proxyURL != "" {
		noProxy := MergeNoProxy(NoProxyList, existingNoProxy...)
		out = append(out,
			"HTTP_PROXY="+proxyURL,
			"HTTPS_PROXY="+proxyURL,
			"NO_PROXY="+noProxy,
			"http_proxy="+proxyURL,
			"https_proxy="+proxyURL,
			"no_proxy="+noProxy,
		)
	}
	return out
}

func normalizeProxyURL(proxyAddr string) string {
	addr := strings.TrimSpace(proxyAddr)
	if addr == "" {
		return ""
	}
	if strings.Contains(addr, "://") {
		return addr
	}
	return "http://" + addr
}

func runProcess(
	ctx context.Context,
	binary string,
	proxyAddr string,
	args []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
) (int, error) {
	return runProcessWithEnv(ctx, binary, proxyAddr, nil, args, stdin, stdout, stderr)
}

func runProcessWithEnv(
	ctx context.Context,
	binary string,
	proxyAddr string,
	extraEnv []string,
	args []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	cmd := exec.Command(binary, args...)
	cmd.Env = append(BuildEnv(os.Environ(), proxyAddr), extraEnv...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	usePGID := configureCmd(cmd, stdin)

	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("start %s: %w", binary, err)
	}

	stopWatch := watchSignals(ctx, cmd, usePGID)
	waitErr := cmd.Wait()
	stopWatch()
	cleanupProcessGroup(cmd, usePGID)

	if waitErr == nil {
		return 0, nil
	}

	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		code := exitErr.ExitCode()
		if code < 0 {
			code = 1
		}
		if ctx.Err() != nil {
			return code, ctx.Err()
		}
		return code, nil
	}
	return 1, waitErr
}
