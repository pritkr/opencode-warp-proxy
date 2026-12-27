package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/pritkr/opencode-warp-proxy/internal/config"
	"github.com/pritkr/opencode-warp-proxy/internal/control"
	"github.com/pritkr/opencode-warp-proxy/internal/warp"
)

func TestBuildStatusCountsDistinctEgress(t *testing.T) {
	sessions := []warp.SessionInfo{
		{ID: 1, Endpoint: "162.159.198.1:443", EgressV4: "104.28.231.142", Colo: "DEL", Active: false, ActiveConns: 2},
		{ID: 2, Endpoint: "162.159.198.2:443", EgressV4: "104.28.231.142", Colo: "DEL", Active: true, ActiveConns: 0},
		{ID: 3, Endpoint: "[2606:4700:103::]:443", EgressV6: "2a09:bac2::1", Colo: "DEL", Active: false, ActiveConns: 0},
	}
	st := buildStatus("127.0.0.1:8118", sessions)
	if !st.Running || st.ProxyAddr != "127.0.0.1:8118" {
		t.Fatalf("unexpected header: %+v", st)
	}
	if st.SessionID != "2" || st.EgressIP != "104.28.231.142" {
		t.Fatalf("active session = %q ip=%q, want id=2 ip=104.28.231.142", st.SessionID, st.EgressIP)
	}
	if st.DistinctEgress != 2 {
		t.Fatalf("DistinctEgress = %d, want 2", st.DistinctEgress)
	}
	if len(st.Sessions) != 3 {
		t.Fatalf("Sessions len = %d, want 3", len(st.Sessions))
	}
}

func TestServiceAndRepairCommands(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("OPENCODE_WARP_CONTROL", filepath.Join(t.TempDir(), "nonexistent.sock"))
	sp := filepath.Join(xdg, "opencode", "service.json")

	if code := runCLI([]string{"service", "on", "--addr", "127.0.0.1:18118"}); code != 0 {
		t.Fatalf("service on code = %d, want 0", code)
	}
	env, err := config.ReadServiceProxy(sp)
	if err != nil {
		t.Fatalf("ReadServiceProxy: %v", err)
	}
	if env["OPENCODE_WARP_PROXY"] != "http://127.0.0.1:18118" || env["HTTP_PROXY"] != "" || env["HTTPS_PROXY"] != "" {
		t.Fatalf("unexpected service env: %+v", env)
	}
	if !checkStrandedServiceEnv() {
		t.Fatal("checkStrandedServiceEnv() = false, want true")
	}

	if code := runCLI([]string{"repair"}); code != 0 {
		t.Fatalf("repair code = %d, want 0", code)
	}
	if checkStrandedServiceEnv() {
		t.Fatal("checkStrandedServiceEnv() = true after repair, want false")
	}
}

func TestCheckStrandedLowercaseEnv(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	sp := filepath.Join(xdg, "opencode", "service.json")
	if err := os.MkdirAll(filepath.Dir(sp), 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{"env":{"http_proxy":"http://127.0.0.1:18118"}}`
	if err := os.WriteFile(sp, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if !checkStrandedServiceEnv() {
		t.Fatal("checkStrandedServiceEnv() = false for lowercase http_proxy, want true")
	}
}

func TestDoctorChecksAndFix(t *testing.T) {
	xdg := t.TempDir()
	appDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("XDG_DATA_HOME", appDir)
	t.Setenv("APPDATA", appDir)
	t.Setenv("USERPROFILE", appDir)
	t.Setenv("HOME", t.TempDir())

	sockPath := filepath.Join(t.TempDir(), "stale.sock")
	if runtime.GOOS != "windows" {
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		// Remove listener fd without unlinking or create a dummy socket;
		// net.UnixListener.Close unlinks by default, so test SetUnlinkOnClose(false).
		if ul, ok := ln.(*net.UnixListener); ok {
			ul.SetUnlinkOnClose(false)
		}
		_ = ln.Close()
		t.Setenv("OPENCODE_WARP_CONTROL", sockPath)
	} else {
		t.Setenv("OPENCODE_WARP_CONTROL", filepath.Join(t.TempDir(), "nonexistent.json"))
	}

	sp := filepath.Join(xdg, "opencode", "service.json")
	if code := runCLI([]string{"service", "on", "--addr", "127.0.0.1:18118"}); code != 0 {
		t.Fatalf("service on code = %d, want 0", code)
	}

	// Stranded service.json should fail `doctor` without --fix.
	if code := runCLI([]string{"doctor"}); code == 0 {
		t.Fatal("doctor returned 0 with stranded service.json, want non-zero")
	}

	// `doctor --fix` should clear stranded service.json, remove stale socket, and pass.
	if code := runCLI([]string{"doctor", "--fix"}); code != 0 {
		t.Fatalf("doctor --fix code = %d, want 0", code)
	}
	if checkStrandedServiceEnv() {
		t.Fatal("checkStrandedServiceEnv() = true after doctor --fix")
	}
	if runtime.GOOS != "windows" {
		if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
			t.Fatalf("stale socket %s still exists after doctor --fix: err=%v", sockPath, err)
		}
	}

	// Malformed service.json must not be overwritten by `doctor --fix`.
	malformed := `{"env": {broken`
	if err := os.WriteFile(sp, []byte(malformed), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runCLI([]string{"doctor", "--fix"}); code == 0 {
		t.Fatal("doctor --fix returned 0 with malformed service.json, want non-zero")
	}
	got, err := os.ReadFile(sp)
	if err != nil || string(got) != malformed {
		t.Fatalf("malformed service.json was modified: got=%q err=%v", string(got), err)
	}
}

func TestRepairResetsLiveDaemonConfiguresServiceAndCleansLocks(t *testing.T) {
	xdg := t.TempDir()
	appDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("XDG_DATA_HOME", appDir)
	t.Setenv("APPDATA", appDir)
	t.Setenv("USERPROFILE", appDir)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("OPENCODE_WARP_NO_UPSTREAMS", "1")

	ctrlAddr := filepath.Join(t.TempDir(), "ctrl.json")
	if runtime.GOOS != "windows" {
		ctrlAddr = filepath.Join("/tmp", "ocw-repair-test-"+filepath.Base(t.TempDir())+".sock")
		t.Cleanup(func() { _ = os.Remove(ctrlAddr) })
	}
	t.Setenv("OPENCODE_WARP_CONTROL", ctrlAddr)

	var resetCalled atomic.Int32
	srv, err := control.NewServer(ctrlAddr, control.Config{
		OnStatus: func() control.Status {
			return control.Status{
				Running:   true,
				ProxyAddr: "127.0.0.1:18118",
				Sessions:  []control.SessionSummary{{ID: 9, Active: true, Endpoint: "162.159.198.2:443"}},
			}
		},
		OnReset: func(_ context.Context) (control.RotateResponse, error) {
			resetCalled.Add(1)
			return control.RotateResponse{Rotated: true, SessionID: "9", Message: "id=9 ep=162.159.198.2:443 v6=2a09:bac1::1 colo=DEL"}, nil
		},
	})
	if err != nil {
		t.Fatalf("control.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// Create a stale resume lockfile to verify repair removes it.
	staleLock := filepath.Join(os.TempDir(), "opencode-warp-resume-testrepair.lock")
	if err := os.WriteFile(staleLock, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(staleLock) })

	if code := runCLI([]string{"repair", "--no-prune", "--no-probe"}); code != 0 {
		t.Fatalf("repair code = %d, want 0", code)
	}
	if resetCalled.Load() != 1 {
		t.Fatalf("OnReset calls = %d, want 1", resetCalled.Load())
	}
	if _, err := os.Stat(staleLock); !os.IsNotExist(err) {
		t.Fatalf("stale lock %s still exists after repair", staleLock)
	}
	sp := filepath.Join(xdg, "opencode", "service.json")
	env, err := config.ReadServiceProxy(sp)
	if err != nil {
		t.Fatalf("ReadServiceProxy: %v", err)
	}
	if env["OPENCODE_WARP_PROXY"] != "http://127.0.0.1:18118" {
		t.Fatalf("OPENCODE_WARP_PROXY = %q, want http://127.0.0.1:18118", env["OPENCODE_WARP_PROXY"])
	}
}
