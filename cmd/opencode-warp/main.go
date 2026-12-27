package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/pritkr/opencode-warp-proxy/internal/atomicfile"
	"github.com/pritkr/opencode-warp-proxy/internal/config"
	"github.com/pritkr/opencode-warp-proxy/internal/control"
	"github.com/pritkr/opencode-warp-proxy/internal/proxy"
	"github.com/pritkr/opencode-warp-proxy/internal/runner"
	"github.com/pritkr/opencode-warp-proxy/internal/warp"
	"github.com/pritkr/opencode-warp-proxy/plugin"
)

func main() {
	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}

	switch args[0] {
	case "start":
		return cmdStart(args[1:])
	case "stop":
		return cmdStop(args[1:])
	case "status":
		return cmdStatus(args[1:])
	case "rotate":
		return cmdRotate(args[1:])
	case "run":
		return cmdRun(args[1:])
	case "service":
		return cmdService(args[1:])
	case "plugin":
		return cmdPlugin(args[1:])
	case "check-upstreams":
		return cmdCheckUpstreams(args[1:])
	case "doctor":
		return cmdDoctor(args[1:])
	case "repair":
		return cmdRepair(args[1:])
	case "-h", "--help", "help":
		printUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		printUsage()
		return 2
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `opencode-warp - rootless WARP HTTP CONNECT proxy for OpenCode

Usage:
  opencode-warp start [--addr 127.0.0.1:8118] [--service]
  opencode-warp stop [--service]
  opencode-warp status [--json] [--watch]
  opencode-warp rotate
  opencode-warp run [--addr 127.0.0.1:0] [-- <args...>]
  opencode-warp service <on|off> [--addr 127.0.0.1:8118]
  opencode-warp plugin <install|uninstall>
  opencode-warp check-upstreams [--prune] [--allow-same-colo] [--file <path>]
  opencode-warp doctor [--fix] [--json]
  opencode-warp repair [--json] [--no-prune] [--no-probe]`)
}

func defaultWarpPath() (string, error) {
	dir, err := config.AppDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "warp.json"), nil
}

func cmdStart(args []string) int {
	fs := flag.NewFlagSet("start", flag.ContinueOnError)
	addr := fs.String("addr", proxy.DefaultAddr, "HTTP CONNECT listen address")
	withService := fs.Bool("service", false, "write proxy env to OpenCode service.json while running")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if _, err := control.GetStatus(config.ControlAddr()); err == nil {
		fmt.Fprintln(os.Stderr, "opencode-warp is already running")
		return 1
	}

	warpPath, err := defaultWarpPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config dir: %v\n", err)
		return 1
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	rt, err := startDaemonRuntime(ctx, *addr, warpPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 1
	}
	listenAddr := rt.listenAddr

	// Only this goroutine publishes and restores the service file.
	ctrl, err := newPoolControlServer(config.ControlAddr(), listenAddr, rt.pool, os.Stdout, cancel)
	if err != nil {
		rt.shutdown(3 * time.Second)
		fmt.Fprintf(os.Stderr, "control server: %v\n", err)
		return 1
	}
	defer func() { _ = ctrl.Close() }()

	restoreService := func() {}
	if *withService {
		sp, err := config.ServiceJSONPath()
		if err != nil {
			rt.shutdown(3 * time.Second)
			fmt.Fprintf(os.Stderr, "service.json path: %v\n", err)
			return 1
		}
		if ctx.Err() != nil {
			rt.shutdown(3 * time.Second)
			return 0
		}
		if _, err := installTriggerPlugin(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: install trigger plugin: %v\n", err)
		}
		restore, err := config.InstallServiceProxy(sp, listenAddr)
		if err != nil {
			rt.shutdown(3 * time.Second)
			fmt.Fprintf(os.Stderr, "set service.json: %v\n", err)
			return 1
		}
		var restoreOnce sync.Once
		restoreService = func() {
			restoreOnce.Do(func() {
				if err := restore(); err != nil {
					fmt.Fprintf(os.Stderr, "restore service.json: %v\n", err)
				}
			})
		}
		defer restoreService()
	}

	sessions := rt.pool.Status()
	fmt.Printf("opencode-warp listening on %s (control: %s)\n", listenAddr, ctrl.Addr())
	foundActive := false
	for _, s := range sessions {
		if s.Active {
			fmt.Printf("active session: %s\n", formatSessionLine(s))
			foundActive = true
			break
		}
	}
	if !foundActive && len(sessions) > 0 {
		fmt.Printf("active session: %s\n", formatSessionLine(sessions[0]))
	}

	exitCode := 0
	select {
	case <-ctx.Done():
	case err := <-rt.serveErr:
		if err != nil {
			fmt.Fprintf(os.Stderr, "proxy error: %v\n", err)
			exitCode = 1
		}
	}

	restoreService()
	rt.shutdown(5 * time.Second)
	return exitCode
}

func cmdStop(args []string) int {
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	clearService := fs.Bool("service", false, "also clear proxy env from OpenCode service.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *clearService {
		sp, err := config.ServiceJSONPath()
		if err != nil {
			fmt.Fprintf(os.Stderr, "service.json path: %v\n", err)
			return 1
		}
		if err := config.ClearServiceProxy(sp); err != nil {
			fmt.Fprintf(os.Stderr, "clear service.json (aborting stop to avoid stranding): %v\n", err)
			return 1
		}
	}

	ctrlAddr := config.ControlAddr()
	st, stErr := control.GetStatus(ctrlAddr)
	if err := control.Stop(ctrlAddr); err != nil {
		fmt.Fprintf(os.Stderr, "stop daemon: %v\n", err)
		return 1
	}
	probeAddr := ""
	if stErr == nil && st.ProxyAddr != "" {
		probeAddr = normalizeProbeAddr(st.ProxyAddr)
	}
	pollCtx, stopPolling := context.WithTimeout(context.Background(), 6*time.Second)
	defer stopPolling()
	stopped := false
	for pollCtx.Err() == nil {
		if _, err := control.GetStatusContext(pollCtx, ctrlAddr); err != nil && pollCtx.Err() == nil {
			if probeAddr == "" {
				stopped = true
				break
			}
			if c, derr := net.DialTimeout("tcp", probeAddr, 100*time.Millisecond); derr != nil {
				stopped = true
				break
			} else {
				_ = c.Close()
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !stopped {
		fmt.Fprintf(os.Stderr, "stop daemon: still responding after 6s\n")
		return 1
	}
	fmt.Println("stopped")
	return 0
}

func normalizeProbeAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	switch host {
	case "", "0.0.0.0":
		return net.JoinHostPort("127.0.0.1", port)
	case "::":
		return net.JoinHostPort("::1", port)
	}
	return addr
}

func cmdStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	watch := fs.Bool("watch", false, "stream live status transitions")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *watch {
		return watchStatus()
	}

	st, err := control.GetStatus(config.ControlAddr())
	if err != nil {
		stranded := checkStrandedServiceEnv()
		if *asJSON {
			b, _ := json.MarshalIndent(map[string]any{
				"running":          false,
				"stranded_service": stranded,
				"error":            err.Error(),
			}, "", "  ")
			fmt.Println(string(b))
			return 1
		}
		fmt.Printf("daemon: stopped (%v)\n", err)
		if stranded {
			fmt.Fprintln(os.Stderr, "warning: OpenCode service.json still has proxy env vars set; run `opencode-warp repair` to clear")
		}
		return 1
	}

	if *asJSON {
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
		return 0
	}

	fmt.Printf("daemon: running (%s, uptime %ds, rotations %d, distinct egress %d)\n",
		st.ProxyAddr, st.UptimeSeconds, st.Rotations, st.DistinctEgress)
	fmt.Printf("ready active=%d standby=%d draining=%d unhealthy=%d pending dials=%d timeouts=%d\n", st.ReadyActive, st.ReadyStandby, st.Draining, st.Unhealthy, st.PendingDials, st.DialTimeouts)
	for _, s := range st.Sessions {
		mark := " "
		if s.Active {
			mark = "*"
		}
		fmt.Printf("  %s id=%d endpoint=%s v4=%s v6=%s colo=%s conns=%d\n",
			mark, s.ID, s.Endpoint, emptyDash(s.EgressV4), emptyDash(s.EgressV6), emptyDash(s.Colo), s.ActiveConns)
	}
	return 0
}

func cmdRotate(args []string) int {
	fs := flag.NewFlagSet("rotate", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	resp, err := control.Rotate(config.ControlAddr())
	if err != nil {
		fmt.Fprintf(os.Stderr, "rotate: %v\n", err)
		return 1
	}
	if resp.Debounced {
		fmt.Printf("debounced: %s\n", resp.Message)
		return 0
	}
	fmt.Printf("rotated to session %s (%s)\n", resp.SessionID, resp.Message)
	return 0
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:0", "ephemeral proxy listen address")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	childArgs := fs.Args()

	warpPath, err := defaultWarpPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config dir: %v\n", err)
		return 1
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer cancel()

	rt, err := startDaemonRuntime(ctx, *addr, warpPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 1
	}
	defer rt.shutdown(3 * time.Second)

	listenAddr := rt.listenAddr
	go func() {
		if err := <-rt.serveErr; err != nil {
			cancel()
			fmt.Fprintf(os.Stderr, "opencode-warp: proxy serve error: %v\n", err)
		}
	}()

	var extraEnv []string
	ctrlExt := ".sock"
	if runtime.GOOS == "windows" {
		ctrlExt = ".json"
	}
	runTmpBase := ""
	if runtime.GOOS != "windows" {
		runTmpBase = "/tmp"
	}
	if runDir, derr := os.MkdirTemp(runTmpBase, "ocw-*"); derr != nil {
		fmt.Fprintf(os.Stderr, "opencode-warp: temp control dir: %v\n", derr)
		extraEnv = append(extraEnv, "OPENCODE_WARP_CONTROL="+filepath.Join(os.TempDir(), fmt.Sprintf("ocw-disabled-%d%s", os.Getpid(), ctrlExt)))
	} else {
		defer func() { _ = os.RemoveAll(runDir) }()
		runCtrlAddr := filepath.Join(runDir, "c"+ctrlExt)
		if ctrl, cerr := newPoolControlServer(runCtrlAddr, listenAddr, rt.pool, nil, func() { cancel() }); cerr != nil {
			fmt.Fprintf(os.Stderr, "opencode-warp: control server: %v\n", cerr)
			extraEnv = append(extraEnv, "OPENCODE_WARP_CONTROL="+filepath.Join(runDir, "disabled"+ctrlExt))
		} else {
			defer func() { _ = ctrl.Close() }()
			extraEnv = append(extraEnv, "OPENCODE_WARP_CONTROL="+ctrl.Addr())
		}
	}

	if _, perr := installTriggerPlugin(); perr != nil {
		fmt.Fprintf(os.Stderr, "warning: install trigger plugin: %v (LLM traffic may not route through WARP)\n", perr)
	}
	code, err := runner.RunOpenCodeWithEnv(ctx, listenAddr, extraEnv, childArgs)
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "run opencode: %v\n", err)
	}
	return code
}

func cmdService(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: opencode-warp service <on|off> [--addr 127.0.0.1:8118]")
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	addr := fs.String("addr", proxy.DefaultAddr, "proxy address to write")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	sp, err := config.ServiceJSONPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "service.json path: %v\n", err)
		return 1
	}
	switch sub {
	case "on":
		if _, err := control.GetStatus(config.ControlAddr()); err != nil {
			fmt.Fprintf(os.Stderr, "warning: opencode-warp daemon not reachable (%v); service env will point at a dead proxy until the daemon starts\n", err)
		}
		if p, err := installTriggerPlugin(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: install trigger plugin: %v\n", err)
		} else {
			fmt.Printf("installed plugin -> %s\n", p)
		}
		if err := config.SetServiceProxy(sp, *addr); err != nil {
			fmt.Fprintf(os.Stderr, "set service.json: %v\n", err)
			return 1
		}
		fmt.Printf("updated %s -> http://%s\n", sp, *addr)
		return 0
	case "off":
		if err := config.ClearServiceProxy(sp); err != nil {
			fmt.Fprintf(os.Stderr, "clear service.json: %v\n", err)
			return 1
		}
		fmt.Printf("cleared proxy env from %s\n", sp)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown service action %q (expected on|off)\n", sub)
		return 2
	}
}

func cmdPlugin(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: opencode-warp plugin <install|uninstall>")
		return 2
	}
	switch args[0] {
	case "install":
		p, err := installTriggerPlugin()
		if err != nil {
			fmt.Fprintf(os.Stderr, "install plugin: %v\n", err)
			return 1
		}
		fmt.Printf("installed %s\n", p)
		return 0
	case "uninstall":
		p, err := uninstallTriggerPlugin()
		if err != nil {
			fmt.Fprintf(os.Stderr, "uninstall plugin: %v\n", err)
			return 1
		}
		fmt.Printf("removed %s\n", p)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown plugin action %q (expected install|uninstall)\n", args[0])
		return 2
	}
}

func triggerPluginPath() (string, error) {
	dir, err := config.OpenCodeConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "plugins", "opencode-warp-trigger.js"), nil
}

func installTriggerPlugin() (string, error) {
	p, err := triggerPluginPath()
	if err != nil {
		return "", err
	}
	if existing, err := os.ReadFile(p); err == nil && bytes.Equal(existing, plugin.TriggerJS) {
		return p, nil
	}
	if err := atomicfile.WriteFile(p, plugin.TriggerJS, 0o644); err != nil {
		return "", err
	}
	return p, nil
}

func uninstallTriggerPlugin() (string, error) {
	p, err := triggerPluginPath()
	if err != nil {
		return "", err
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return "", err
	}
	return p, nil
}

func cmdRepair(args []string) int {
	return runDoctorOrRepair(args, true)
}

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warn, fail
	Detail string `json:"detail"`
	Fixed  bool   `json:"fixed,omitempty"`
}

func cmdDoctor(args []string) int {
	return runDoctorOrRepair(args, false)
}

func cmdCheckUpstreams(args []string) int {
	fs := flag.NewFlagSet("check-upstreams", flag.ContinueOnError)
	prune := fs.Bool("prune", false, "overwrite upstreams file with only verified proxies")
	allowSame := fs.Bool("allow-same-colo", false, "keep proxies exiting at local DEL colo")
	filePath := fs.String("file", "", "path to upstreams list file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	path := *filePath
	if path == "" {
		var err error
		path, err = warp.UpstreamsFilePath()
		if err != nil {
			fmt.Fprintf(os.Stderr, "upstreams path: %v\n", err)
			return 1
		}
	}
	var snapshot []byte
	raw := warp.LoadUpstreamList(path)
	if *prune {
		var readErr error
		raw, snapshot, readErr = warp.LoadUpstreamFileSnapshot(path)
		if readErr != nil {
			fmt.Fprintln(os.Stderr, readErr)
			return 1
		}
	}
	if warp.UpstreamsDisabled() && !*prune {
		fmt.Printf("upstreams disabled via OPENCODE_WARP_NO_UPSTREAMS=1 (unset it to check %s)\n", path)
		return 0
	}
	if len(raw) == 0 {
		fmt.Printf("no upstreams found (checked OPENCODE_WARP_UPSTREAMS and %s)\n", path)
		return 0
	}
	warpPath, err := defaultWarpPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "warp config path: %v\n", err)
		return 1
	}
	tlsCfg, masqueTarget, err := warp.NewIdentityTLSConfig(warpPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init warp tls: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	verified := warp.FilterUpstreams(ctx, raw, warp.FilterOptions{
		AllowSameColo: *allowSame,
		TLSConfig:     tlsCfg,
		MasqueTarget:  masqueTarget,
	})
	fmt.Printf("curated %d/%d upstreams:\n", len(verified), len(raw))
	for _, u := range verified {
		fmt.Printf("  %-32s colo=%-4s rtt=%4dms ip=%s\n", u.Label, u.Colo, u.RTT.Milliseconds(), u.ProxyEgress)
	}
	if *prune {
		if ctx.Err() != nil {
			fmt.Fprintf(os.Stderr, "skipping prune: curation did not finish (%v)\n", ctx.Err())
			return 1
		}
		if err := warp.PruneUpstreamsIfUnchanged(path, snapshot, verified); err != nil {
			fmt.Fprintf(os.Stderr, "prune %s: %v\n", path, err)
			return 1
		}
		fmt.Printf("pruned %s (%d entries kept)\n", path, len(verified))
	}
	return 0
}

func formatSessionLine(s warp.SessionInfo) string {
	return fmt.Sprintf("id=%d ep=%s v4=%s v6=%s colo=%s",
		s.ID, s.Endpoint, emptyDash(s.EgressV4), emptyDash(s.EgressV6), emptyDash(s.Colo))
}

func emptyDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func checkStrandedServiceEnv() bool {
	sp, err := config.ServiceJSONPath()
	if err != nil {
		return false
	}
	env, err := config.ReadServiceProxy(sp)
	if err != nil {
		return false
	}
	return config.HasWarpProxy(env)
}

func watchStatus() int {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var last string
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	printOnce := func() {
		if ctx.Err() != nil {
			return
		}
		ts := time.Now().Format("15:04:05")
		tickCtx, tickCancel := context.WithTimeout(ctx, 2*time.Second)
		st, err := control.GetStatusContext(tickCtx, config.ControlAddr())
		tickCancel()
		if ctx.Err() != nil {
			return
		}
		var line string
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				line = "slow (control status timed out)"
			} else {
				line = fmt.Sprintf("stopped (%v)", err)
			}
		} else {
			var active string
			for _, s := range st.Sessions {
				if s.Active {
					active = fmt.Sprintf("id=%d ep=%s v4=%s v6=%s colo=%s conns=%d",
						s.ID, s.Endpoint, emptyDash(s.EgressV4), emptyDash(s.EgressV6), emptyDash(s.Colo), s.ActiveConns)
					break
				}
			}
			line = fmt.Sprintf("running %s rot=%d distinct=%d %s", st.ProxyAddr, st.Rotations, st.DistinctEgress, active)
		}
		if line != last {
			fmt.Printf("%s %s\n", ts, line)
			last = line
		}
	}

	printOnce()
	for {
		select {
		case <-ctx.Done():
			return 0
		case <-ticker.C:
			printOnce()
		}
	}
}
