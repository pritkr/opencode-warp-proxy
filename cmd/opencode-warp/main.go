package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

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

func (a poolAdapter) Acquire(ctx context.Context) (proxy.DialFunc, func(), error) {
	df, rel, err := a.Pool.Acquire(ctx)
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
	case "repair":
		return cmdRepair()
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

	pool, err := warp.NewPool(ctx, warpPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init warp pool: %v\n", err)
		return 1
	}
	defer func() { _ = pool.Close() }()

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen %s: %v\n", *addr, err)
		return 1
	}
	listenAddr := ln.Addr().String()

	px := proxy.New(poolAdapter{pool}, listenAddr)
	serveErr := make(chan error, 1)
	go func() { serveErr <- px.Serve(ln) }()

	var clearMu sync.Mutex
	serviceCleared := false
	clearServiceIfNeeded := func() {
		if !*withService {
			return
		}
		clearMu.Lock()
		defer clearMu.Unlock()
		if serviceCleared {
			return
		}
		sp, err := config.ServiceJSONPath()
		if err != nil {
			fmt.Fprintf(os.Stderr, "clear service.json: %v\n", err)
			return
		}
		if err := config.ClearServiceProxy(sp); err != nil {
			// Not latched: a later OnStop/defer retry may still succeed.
			fmt.Fprintf(os.Stderr, "clear service.json: %v\n", err)
			return
		}
		serviceCleared = true
	}

	ctrl, err := control.NewServer(config.ControlAddr(), control.Config{
		OnStatus: func() control.Status {
			return buildStatus(listenAddr, pool.Status())
		},
		OnRotate: func(rctx context.Context) (control.RotateResponse, error) {
			info, err := pool.Rotate(rctx)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s [rotate] error: %v\n", time.Now().Format(time.RFC3339), err)
				return control.RotateResponse{}, err
			}
			line := formatSessionLine(info)
			fmt.Printf("%s [rotate] -> %s\n", time.Now().Format(time.RFC3339), line)
			return control.RotateResponse{
				Rotated:   true,
				SessionID: strconv.FormatUint(info.ID, 10),
				Message:   line,
			}, nil
		},
		OnStop: func() {
			clearServiceIfNeeded()
			cancel()
		},
	})
	if err != nil {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = px.Shutdown(shutCtx)
		fmt.Fprintf(os.Stderr, "control server: %v\n", err)
		return 1
	}
	defer func() { _ = ctrl.Close() }()

	if *withService {
		sp, err := config.ServiceJSONPath()
		if err != nil {
			fmt.Fprintf(os.Stderr, "service.json path: %v\n", err)
			return 1
		}
		if err := config.SetServiceProxy(sp, listenAddr); err != nil {
			fmt.Fprintf(os.Stderr, "set service.json: %v\n", err)
			return 1
		}
		if _, err := installTriggerPlugin(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: install trigger plugin: %v\n", err)
		}
		defer clearServiceIfNeeded()
	}

	sessions := pool.Status()
	fmt.Printf("opencode-warp listening on %s (control: %s)\n", listenAddr, ctrl.Addr())
	for _, s := range sessions {
		if s.Active {
			fmt.Printf("active session: %s\n", formatSessionLine(s))
			break
		}
	}
	if len(sessions) > 0 && !sessions[0].Active {
		// No session flagged active (startup race): fall back to the oldest.
		// (Kept simple: only reached if the loop above found none.)
		found := false
		for _, s := range sessions {
			if s.Active {
				found = true
				break
			}
		}
		if !found {
			fmt.Printf("active session: %s\n", formatSessionLine(sessions[0]))
		}
	}

	select {
	case <-ctx.Done():
	case err := <-serveErr:
		if err != nil {
			fmt.Fprintf(os.Stderr, "proxy error: %v\n", err)
			clearServiceIfNeeded()
			return 1
		}
	}

	clearServiceIfNeeded()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = px.Shutdown(shutCtx)
	return 0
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

	if err := control.Stop(config.ControlAddr()); err != nil {
		fmt.Fprintf(os.Stderr, "stop daemon: %v\n", err)
		return 1
	}
	fmt.Println("stopped")
	return 0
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

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	pool, err := warp.NewPool(ctx, warpPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init warp pool: %v\n", err)
		return 1
	}
	defer func() { _ = pool.Close() }()

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen %s: %v\n", *addr, err)
		return 1
	}
	listenAddr := ln.Addr().String()

	px := proxy.New(poolAdapter{pool}, listenAddr)
	serveErr := make(chan error, 1)
	go func() { serveErr <- px.Serve(ln) }()
	go func() {
		if err := <-serveErr; err != nil {
			fmt.Fprintf(os.Stderr, "opencode-warp: proxy serve error: %v\n", err)
		}
	}()
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = px.Shutdown(shutCtx)
	}()

	code, err := runner.RunOpenCode(ctx, listenAddr, childArgs)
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
		if err := config.SetServiceProxy(sp, *addr); err != nil {
			fmt.Fprintf(os.Stderr, "set service.json: %v\n", err)
			return 1
		}
		if p, err := installTriggerPlugin(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: install trigger plugin: %v\n", err)
		} else {
			fmt.Printf("installed plugin -> %s\n", p)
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
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(p, plugin.TriggerJS, 0o644); err != nil {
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

func cmdRepair() int {
	sp, err := config.ServiceJSONPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "service.json path: %v\n", err)
		return 1
	}
	env, err := config.ReadServiceProxy(sp)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read service.json: %v\n", err)
		return 1
	}
	if len(env) == 0 {
		fmt.Printf("nothing to repair (no proxy env set in %s)\n", sp)
		return 0
	}
	if _, err := control.GetStatus(config.ControlAddr()); err == nil {
		fmt.Fprintln(os.Stderr, "daemon is running; use `opencode-warp stop --service` instead of repair")
		return 1
	}
	if err := config.ClearServiceProxy(sp); err != nil {
		fmt.Fprintf(os.Stderr, "repair service.json: %v\n", err)
		return 1
	}
	fmt.Printf("repaired %s (cleared stranded proxy env)\n", sp)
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
		st.Sessions = append(st.Sessions, control.SessionSummary{
			ID:          s.ID,
			Endpoint:    s.Endpoint,
			Transport:   s.Transport,
			EgressV4:    s.EgressV4,
			EgressV6:    s.EgressV6,
			Colo:        s.Colo,
			ActiveConns: s.ActiveConns,
			Active:      s.Active,
		})
		key := s.EgressV4 + "|" + s.EgressV6 + "|" + s.Colo
		if key != "||" {
			seen[key] = struct{}{}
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
	return env["HTTP_PROXY"] != "" || env["HTTPS_PROXY"] != "" ||
		env["http_proxy"] != "" || env["https_proxy"] != "" ||
		env["ALL_PROXY"] != "" || env["all_proxy"] != ""
}

func watchStatus() int {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var last string
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	printOnce := func() {
		ts := time.Now().Format("15:04:05")
		st, err := control.GetStatus(config.ControlAddr())
		var line string
		if err != nil {
			line = fmt.Sprintf("stopped (%v)", err)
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
