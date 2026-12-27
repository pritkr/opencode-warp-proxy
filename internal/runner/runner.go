package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/pritkr/opencode-warp-proxy/internal/config"
)

// NoProxyList is the default bypass list injected into child processes.
const NoProxyList = config.NoProxyList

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

// MergeNoProxy delegates to config.MergeNoProxy so proxy-env rules live in one module.
func MergeNoProxy(defaults string, existing ...string) string {
	return config.MergeNoProxy(defaults, existing...)
}

// IsLoopbackProxyValue delegates to config.IsLoopbackProxyValue so proxy-env rules live in one module.
func IsLoopbackProxyValue(raw string) bool {
	return config.IsLoopbackProxyValue(raw)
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

	proxyURL := config.NormalizeProxyURL(proxyAddr)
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
