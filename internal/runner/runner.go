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
	return runProcess(ctx, "opencode", proxyAddr, args, os.Stdin, os.Stdout, os.Stderr)
}

// BuildEnv returns a copy of base with HTTP_PROXY, HTTPS_PROXY, and NO_PROXY set
// for proxyAddr, and ALL_PROXY, DO_NOT_TRACK, and OTEL_SDK_DISABLED stripped.
func BuildEnv(base []string, proxyAddr string) []string {
	out := make([]string, 0, len(base)+3)
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if _, strip := strippedEnvKeys[strings.ToUpper(k)]; strip {
			continue
		}
		out = append(out, entry)
	}

	proxyURL := normalizeProxyURL(proxyAddr)
	if proxyURL != "" {
		out = append(out,
			"HTTP_PROXY="+proxyURL,
			"HTTPS_PROXY="+proxyURL,
			"NO_PROXY="+NoProxyList,
			"http_proxy="+proxyURL,
			"https_proxy="+proxyURL,
			"no_proxy="+NoProxyList,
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
	if ctx == nil {
		ctx = context.Background()
	}

	cmd := exec.Command(binary, args...)
	cmd.Env = BuildEnv(os.Environ(), proxyAddr)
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
