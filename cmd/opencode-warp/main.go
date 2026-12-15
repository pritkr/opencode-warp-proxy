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
	"strconv"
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

type poolAdapter struct {
	*warp.Pool
}

func (poolAdapter) HandlesDialRecovery() bool { return true }

func (a poolAdapter) Acquire(ctx context.Context) (proxy.DialFunc, func(), error) {
	df, rel, err := a.Pool.Acquire(ctx)
	if err != nil {
		return nil, nil, err
	}
	return proxy.DialFunc(df), rel, nil
}

func (a poolAdapter) AcquireFor(ctx context.Context, key string) (proxy.DialFunc, func(), error) {
	df, rel, err := a.Pool.AcquireFor(ctx, key)
	if err != nil {
		return nil, nil, err
	}
	return proxy.DialFunc(df), rel, nil
}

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
  opencode-warp repair`)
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

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen %s: %v\n", *addr, err)
		return 1
	}
	defer ln.Close()
	pool, err := warp.NewPool(ctx, warpPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init warp pool: %v\n", err)
		return 1
	}
	defer func() { _ = pool.Close() }()

	listenAddr := normalizeProbeAddr(ln.Addr().String())

	px := proxy.New(poolAdapter{pool}, listenAddr)
	serveErr := make(chan error, 1)
	go func() { serveErr <- px.Serve(ln) }()

	// Only this goroutine publishes and restores the service file.
	ctrl, err := newPoolControlServer(config.ControlAddr(), listenAddr, pool, os.Stdout, cancel)
	if err != nil {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = px.Shutdown(shutCtx)
		fmt.Fprintf(os.Stderr, "control server: %v\n", err)
		return 1
	}
	defer func() { _ = ctrl.Close() }()

	restoreService := func() {}
	if *withService {
		sp, err := config.ServiceJSONPath()
		if err != nil {
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer shutCancel()
			_ = px.Shutdown(shutCtx)
			fmt.Fprintf(os.Stderr, "service.json path: %v\n", err)
			return 1
		}
		if ctx.Err() != nil {
			_ = px.Shutdown(ctx)
			return 0
		}
		if _, err := installTriggerPlugin(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: install trigger plugin: %v\n", err)
		}
		restore, err := config.InstallServiceProxy(sp, listenAddr)
		if err != nil {
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer shutCancel()
			_ = px.Shutdown(shutCtx)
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

	sessions := pool.Status()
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
	case err := <-serveErr:
		if err != nil {
			fmt.Fprintf(os.Stderr, "proxy error: %v\n", err)
			exitCode = 1
		}
	}

	restoreService()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = px.Shutdown(shutCtx)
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

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen %s: %v\n", *addr, err)
		return 1
	}
	defer ln.Close()
	pool, err := warp.NewPool(ctx, warpPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init warp pool: %v\n", err)
		return 1
	}
	defer func() { _ = pool.Close() }()

	listenAddr := normalizeProbeAddr(ln.Addr().String())

	px := proxy.New(poolAdapter{pool}, listenAddr)
	serveErr := make(chan error, 1)
	go func() { serveErr <- px.Serve(ln) }()
	go func() {
		if err := <-serveErr; err != nil {
			cancel()
			fmt.Fprintf(os.Stderr, "opencode-warp: proxy serve error: %v\n", err)
		}
	}()
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = px.Shutdown(shutCtx)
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
		if ctrl, cerr := newPoolControlServer(runCtrlAddr, listenAddr, pool, nil, func() { cancel() }); cerr != nil {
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

func newPoolControlServer(ctrlAddr, listenAddr string, pool *warp.Pool, out *os.File, onStop func()) (*control.Server, error) {
	return control.NewServer(ctrlAddr, control.Config{
		OnStatus: func() control.Status {
			st := buildStatus(listenAddr, pool.Status())
			metrics := pool.Metrics()
			st.PendingDials = metrics.PendingDials
			st.DialTimeouts = metrics.DialTimeouts
			st.LastSuccessfulDial = metrics.LastSuccess
			st.LastRefreshError = metrics.RefreshError
			st.Connecting = metrics.Connecting
			return st
		},
		OnFailover: func(ctx context.Context, key string) (control.RotateResponse, error) {
			info, debounced, err := pool.RecoverTransport(ctx, key)
			if err != nil {
				return control.RotateResponse{}, err
			}
			return control.RotateResponse{Rotated: !debounced, Debounced: debounced, SessionID: strconv.FormatUint(info.ID, 10)}, nil
		},
		OnRotateKey: func(rctx context.Context, key string) (control.RotateResponse, error) {
			info, debounced, err := pool.RotateKey(rctx, key)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s [rotate key=%s] error: %v\n", time.Now().Format(time.RFC3339), key, err)
				return control.RotateResponse{}, err
			}
			line := formatSessionLine(info)
			if debounced {
				return control.RotateResponse{
					Rotated:   false,
					Debounced: true,
					SessionID: strconv.FormatUint(info.ID, 10),
					Message:   line,
				}, nil
			}
			if out != nil {
				fmt.Fprintf(out, "%s [rotate key=%s] -> %s\n", time.Now().Format(time.RFC3339), key, line)
			}
			return control.RotateResponse{
				Rotated:   true,
				SessionID: strconv.FormatUint(info.ID, 10),
				Message:   line,
			}, nil
		},
		OnStop: onStop,
		OnFailure: func(err error) {
			fmt.Fprintf(os.Stderr, "control listener failed: %v\n", err)
			if onStop != nil {
				onStop()
			}
		},
	})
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
	return cmdDoctor(append(append([]string(nil), args...), "--fix"))
}

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warn, fail
	Detail string `json:"detail"`
	Fixed  bool   `json:"fixed,omitempty"`
}

func cmdDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fix := fs.Bool("fix", false, "repair fixable issues")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var checks []doctorCheck
	ctrlAddr := config.ControlAddr()
	st, statusErr := control.GetStatus(ctrlAddr)
	daemonUp := statusErr == nil

	// 1. Daemon & control socket / control.json check.
	if daemonUp {
		state := "ok"
		ready := 0
		for _, s := range st.Sessions {
			if s.Active {
				ready++
			}
		}
		if ready == 0 {
			state = "warn"
		}
		checks = append(checks, doctorCheck{Name: "daemon", Status: state, Detail: fmt.Sprintf("running on %s (%d ready active, %d ready standby, %d unhealthy)", st.ProxyAddr, ready, st.ReadyStandby, st.Unhealthy)})
	} else {
		c := doctorCheck{Name: "daemon", Status: "ok", Detail: "not running"}
		if info, err := os.Lstat(ctrlAddr); err == nil {
			if runtime.GOOS != "windows" && info.Mode()&os.ModeSocket != 0 {
				if conn, derr := net.DialTimeout("unix", ctrlAddr, 200*time.Millisecond); derr == nil {
					_ = conn.Close()
				} else {
					c.Status = "warn"
					c.Detail = fmt.Sprintf("stale control socket at %s", ctrlAddr)
					if *fix {
						if rerr := os.Remove(ctrlAddr); rerr == nil {
							c.Status = "ok"
							c.Fixed = true
							c.Detail = fmt.Sprintf("removed stale control socket %s", ctrlAddr)
						} else {
							c.Status = "fail"
							c.Detail = fmt.Sprintf("remove stale socket %s: %v", ctrlAddr, rerr)
						}
					}
				}
			} else if runtime.GOOS == "windows" && info.Mode().IsRegular() {
				c.Status = "warn"
				c.Detail = fmt.Sprintf("stale control file at %s", ctrlAddr)
				if *fix {
					if rerr := os.Remove(ctrlAddr); rerr == nil {
						c.Status = "ok"
						c.Fixed = true
						c.Detail = fmt.Sprintf("removed stale control file %s", ctrlAddr)
					} else {
						c.Status = "fail"
						c.Detail = fmt.Sprintf("remove stale control file %s: %v", ctrlAddr, rerr)
					}
				}
			}
		}
		checks = append(checks, c)
	}

	// 2. OpenCode service.json check.
	if sp, err := config.ServiceJSONPath(); err != nil {
		checks = append(checks, doctorCheck{Name: "service.json", Status: "fail", Detail: err.Error()})
	} else if env, rerr := config.ReadServiceProxy(sp); rerr != nil {
		// Never overwrite malformed service.json on --fix.
		checks = append(checks, doctorCheck{
			Name:   "service.json",
			Status: "fail",
			Detail: fmt.Sprintf("malformed %s: %v", sp, rerr),
		})
	} else {
		hasProxy := serviceHasProxy(env)
		expectedURL := "http://" + st.ProxyAddr
		effectiveKey := "OPENCODE_WARP_PROXY"
		effectiveVal := env["OPENCODE_WARP_PROXY"]
		mismatch := daemonUp && hasProxy && st.ProxyAddr != "" && effectiveVal != expectedURL
		if !mismatch && daemonUp && hasProxy && st.ProxyAddr != "" && config.GlobalProxyEnabled() && env["HTTPS_PROXY"] != expectedURL {
			effectiveKey = "HTTPS_PROXY"
			effectiveVal = env["HTTPS_PROXY"]
			mismatch = true
		}
		if !mismatch && daemonUp && !config.GlobalProxyEnabled() {
			for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
				if v := env[k]; v != "" && runner.IsLoopbackProxyValue(v) {
					effectiveKey = k
					effectiveVal = v
					mismatch = true
					break
				}
			}
		}
		switch {
		case !daemonUp && hasProxy:
			c := doctorCheck{
				Name:   "service.json",
				Status: "fail",
				Detail: fmt.Sprintf("stranded proxy env in %s while daemon is stopped", sp),
			}
			if *fix {
				if cerr := config.ClearServiceProxy(sp); cerr != nil {
					c.Detail = fmt.Sprintf("clear %s: %v", sp, cerr)
				} else {
					c.Status = "ok"
					c.Fixed = true
					c.Detail = fmt.Sprintf("cleared stranded proxy env in %s", sp)
				}
			}
			checks = append(checks, c)
		case mismatch:
			c := doctorCheck{
				Name:   "service.json",
				Status: "warn",
				Detail: fmt.Sprintf("%s=%q mismatches daemon %s", effectiveKey, effectiveVal, st.ProxyAddr),
			}
			if *fix {
				if serr := config.SetServiceProxy(sp, st.ProxyAddr); serr != nil {
					c.Status = "fail"
					c.Detail = fmt.Sprintf("update %s: %v", sp, serr)
				} else {
					c.Status = "ok"
					c.Fixed = true
					c.Detail = fmt.Sprintf("updated proxy env in %s to %s", sp, st.ProxyAddr)
				}
			}
			checks = append(checks, c)
		case hasProxy:
			checks = append(checks, doctorCheck{Name: "service.json", Status: "ok", Detail: fmt.Sprintf("configured for %s", st.ProxyAddr)})
		default:
			checks = append(checks, doctorCheck{Name: "service.json", Status: "ok", Detail: "clean (no proxy env set)"})
		}
	}

	// 3. Trigger plugin check.
	if tp, err := triggerPluginPath(); err != nil {
		checks = append(checks, doctorCheck{Name: "plugin", Status: "warn", Detail: err.Error()})
	} else if got, rerr := os.ReadFile(tp); rerr != nil {
		if os.IsNotExist(rerr) {
			c := doctorCheck{Name: "plugin", Status: "warn", Detail: fmt.Sprintf("not installed at %s", tp)}
			if *fix {
				if _, ierr := installTriggerPlugin(); ierr != nil {
					c.Status = "fail"
					c.Detail = fmt.Sprintf("install plugin: %v", ierr)
				} else {
					c.Status = "ok"
					c.Fixed = true
					c.Detail = fmt.Sprintf("installed plugin at %s", tp)
				}
			}
			checks = append(checks, c)
		} else {
			checks = append(checks, doctorCheck{Name: "plugin", Status: "warn", Detail: fmt.Sprintf("read %s: %v", tp, rerr)})
		}
	} else if !bytes.Equal(got, plugin.TriggerJS) {
		c := doctorCheck{Name: "plugin", Status: "warn", Detail: fmt.Sprintf("stale plugin at %s", tp)}
		if *fix {
			if _, ierr := installTriggerPlugin(); ierr != nil {
				c.Status = "fail"
				c.Detail = fmt.Sprintf("update plugin: %v", ierr)
			} else {
				c.Status = "ok"
				c.Fixed = true
				c.Detail = fmt.Sprintf("updated plugin at %s", tp)
			}
		}
		checks = append(checks, c)
	} else {
		checks = append(checks, doctorCheck{Name: "plugin", Status: "ok", Detail: fmt.Sprintf("up to date (%s)", tp)})
	}

	// 4. WARP profile check.
	if wp, err := defaultWarpPath(); err != nil {
		checks = append(checks, doctorCheck{Name: "warp.json", Status: "warn", Detail: err.Error()})
	} else if info, serr := os.Stat(wp); serr != nil {
		if os.IsNotExist(serr) {
			checks = append(checks, doctorCheck{Name: "warp.json", Status: "ok", Detail: "not yet registered (auto-registers on start)"})
		} else {
			checks = append(checks, doctorCheck{Name: "warp.json", Status: "fail", Detail: serr.Error()})
		}
	} else if raw, rerr := os.ReadFile(wp); rerr != nil {
		checks = append(checks, doctorCheck{Name: "warp.json", Status: "fail", Detail: rerr.Error()})
	} else if !json.Valid(raw) {
		checks = append(checks, doctorCheck{Name: "warp.json", Status: "fail", Detail: fmt.Sprintf("invalid JSON in %s", wp)})
	} else if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		c := doctorCheck{Name: "warp.json", Status: "warn", Detail: fmt.Sprintf("permissions %04o on %s (want 0600)", info.Mode().Perm(), wp)}
		if *fix {
			if cerr := os.Chmod(wp, 0o600); cerr != nil {
				c.Status = "fail"
				c.Detail = fmt.Sprintf("chmod %s: %v", wp, cerr)
			} else {
				c.Status = "ok"
				c.Fixed = true
				c.Detail = fmt.Sprintf("tightened permissions to 0600 on %s", wp)
			}
		}
		checks = append(checks, c)
	} else {
		checks = append(checks, doctorCheck{Name: "warp.json", Status: "ok", Detail: fmt.Sprintf("valid (%s)", wp)})
	}

	// 5. Upstreams file check.
	if up, err := warp.UpstreamsFilePath(); err == nil {
		entries := warp.LoadUpstreamFileOnly(up)
		detail := fmt.Sprintf("%d entries in %s", len(entries), up)
		if warp.UpstreamsDisabled() {
			detail = fmt.Sprintf("disabled via OPENCODE_WARP_NO_UPSTREAMS=1 (%d entries in %s ignored)", len(entries), up)
		}
		checks = append(checks, doctorCheck{
			Name:   "upstreams",
			Status: "ok",
			Detail: detail,
		})
	}

	hasFail := false
	for _, c := range checks {
		if c.Status == "fail" {
			hasFail = true
			break
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"ok": !hasFail, "checks": checks})
	} else {
		for _, c := range checks {
			tag := c.Status
			if c.Fixed {
				tag = "fixed"
			}
			fmt.Printf("[%s] %s: %s\n", tag, c.Name, c.Detail)
		}
	}
	if hasFail {
		return 1
	}
	return 0
}

func buildStatus(listenAddr string, sessions []warp.SessionInfo) control.Status {
	st := control.Status{
		Running:   true,
		ProxyAddr: listenAddr,
		Sessions:  make([]control.SessionSummary, 0, len(sessions)),
	}
	seen := make(map[string]struct{})
	for _, s := range sessions {
		if s.Active {
			st.ReadyActive++
		}
		switch s.State {
		case "standby":
			st.ReadyStandby++
		case "draining":
			st.Draining++
		case "unhealthy":
			st.Unhealthy++
		}
		st.Reconnects += s.Reconnects
		st.OldestDrainAge = max(st.OldestDrainAge, s.DrainAge)
		st.Sessions = append(st.Sessions, control.SessionSummary{State: s.State,
			ID:          s.ID,
			Endpoint:    s.Endpoint,
			Transport:   s.Transport,
			EgressV4:    s.EgressV4,
			EgressV6:    s.EgressV6,
			Colo:        s.Colo,
			ActiveConns: s.ActiveConns,
			Active:      s.Active,
		})
		for _, ip := range []string{s.EgressV4, s.EgressV6} {
			if ip != "" {
				seen[ip] = struct{}{}
			}
		}
		if s.Active {
			st.SessionID = strconv.FormatUint(s.ID, 10)
			if s.EgressV4 != "" {
				st.EgressIP = s.EgressV4
			} else {
				st.EgressIP = s.EgressV6
			}
		}
	}
	st.DistinctEgress = len(seen)
	return st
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
	return serviceHasProxy(env)
}

func serviceHasProxy(env map[string]string) bool {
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
