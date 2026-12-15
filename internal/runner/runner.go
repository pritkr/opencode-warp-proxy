package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strings"
)

// NoProxyList is the default bypass list injected into child processes.
const NoProxyList = "localhost,127.0.0.1,::1"

var strippedEnvKeys = map[string]struct{}{
	"ALL_PROXY": {},
}

// RunOpenCode spawns opencode with proxy environment variables injected and
// ALL_PROXY variables stripped, forwarding stdio and returning its exit code.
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

// IsLoopbackProxyValue reports whether raw is a proxy URL or host:port
// pointing at a local loopback/unspecified address (127.0.0.0/8, ::1, ::,
// localhost, or *.localhost). Non-loopback corporate proxies return false.
func IsLoopbackProxyValue(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if !strings.Contains(s, "://") {
		if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
			return ip.IsLoopback() || ip.IsUnspecified()
		}
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = "http://" + net.JoinHostPort(strings.Trim(h, "[]"), "80")
		} else {
			s = "http://" + s
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	host := strings.TrimRight(strings.ToLower(strings.Trim(u.Hostname(), "[]")), ".")
	if host == "" {
		return false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	return false
}

// BuildEnv returns a copy of base with OPENCODE_WARP_PROXY set for proxyAddr
// and ALL_PROXY stripped. When OPENCODE_WARP_GLOBAL_PROXY=1 is present in base,
// legacy HTTP_PROXY, HTTPS_PROXY, and NO_PROXY (plus lowercase variants) are
// also injected; otherwise, only loopback HTTP(S)_PROXY values are stripped so
// non-loopback corporate proxies and existing NO_PROXY entries stay intact.
func BuildEnv(base []string, proxyAddr string) []string {
	global := false
	for _, entry := range base {
		k, v, ok := strings.Cut(entry, "=")
		if ok && strings.EqualFold(k, "OPENCODE_WARP_GLOBAL_PROXY") {
			global = strings.TrimSpace(v) == "1"
		}
	}

	out := make([]string, 0, len(base)+7)
	var existingNoProxy []string
	for _, entry := range base {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(k)
		if _, strip := strippedEnvKeys[upper]; strip {
			continue
		}
		if upper == "OPENCODE_WARP_PROXY" {
			continue
		}
		if global {
			if upper == "NO_PROXY" && v != "" {
				existingNoProxy = append(existingNoProxy, v)
			}
			if upper == "HTTP_PROXY" || upper == "HTTPS_PROXY" || upper == "NO_PROXY" {
				continue
			}
		} else if (upper == "HTTP_PROXY" || upper == "HTTPS_PROXY") && IsLoopbackProxyValue(v) {
			continue
		}
		out = append(out, entry)
	}

	proxyURL := normalizeProxyURL(proxyAddr)
	if proxyURL != "" {
		out = append(out, "OPENCODE_WARP_PROXY="+proxyURL)
		if global {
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
