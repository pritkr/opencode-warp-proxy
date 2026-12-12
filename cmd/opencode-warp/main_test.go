package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pritkr/opencode-warp-proxy/internal/config"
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
	if env["HTTP_PROXY"] != "http://127.0.0.1:18118" || env["HTTPS_PROXY"] != "http://127.0.0.1:18118" {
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
