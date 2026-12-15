package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestAppDir(t *testing.T) {
	base, err := os.UserConfigDir()
	if err != nil {
		t.Fatalf("os.UserConfigDir() error: %v", err)
	}
	got, err := AppDir()
	if err != nil {
		t.Fatalf("AppDir() error: %v", err)
	}
	want := filepath.Join(base, "opencode-warp")
	if got != want {
		t.Fatalf("AppDir() = %q, want %q", got, want)
	}
}

func TestOpenCodeConfigDir(t *testing.T) {
	xdgDir := filepath.Join(t.TempDir(), "xdg")
	t.Setenv("XDG_CONFIG_HOME", xdgDir)

	got, err := OpenCodeConfigDir()
	if err != nil {
		t.Fatalf("OpenCodeConfigDir() with XDG_CONFIG_HOME error: %v", err)
	}
	want := filepath.Join(xdgDir, "opencode")
	if got != want {
		t.Fatalf("OpenCodeConfigDir() = %q, want %q", got, want)
	}

	t.Setenv("XDG_CONFIG_HOME", "")
	homeDir := filepath.Join(t.TempDir(), "home")
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", homeDir)
	} else {
		t.Setenv("HOME", homeDir)
	}

	got, err = OpenCodeConfigDir()
	if err != nil {
		t.Fatalf("OpenCodeConfigDir() without XDG_CONFIG_HOME error: %v", err)
	}
	want = filepath.Join(homeDir, ".config", "opencode")
	if got != want {
		t.Fatalf("OpenCodeConfigDir() = %q, want %q", got, want)
	}
}

func TestServiceJSONPath(t *testing.T) {
	xdgDir := filepath.Join(t.TempDir(), "xdg")
	t.Setenv("XDG_CONFIG_HOME", xdgDir)

	got, err := ServiceJSONPath()
	if err != nil {
		t.Fatalf("ServiceJSONPath() error: %v", err)
	}
	want := filepath.Join(xdgDir, "opencode", "service.json")
	if got != want {
		t.Fatalf("ServiceJSONPath() = %q, want %q", got, want)
	}
}

func TestControlAddr(t *testing.T) {
	got := ControlAddr()
	if runtime.GOOS == "windows" {
		appDir, err := AppDir()
		if err != nil {
			t.Fatalf("AppDir() error: %v", err)
		}
		want := filepath.Join(appDir, "control.json")
		if got != want {
			t.Fatalf("ControlAddr() = %q, want %q", got, want)
		}
		return
	}
	if !strings.HasPrefix(got, "/tmp/opencode-warp-") || !strings.HasSuffix(got, ".sock") {
		t.Fatalf("ControlAddr() = %q, want /tmp/opencode-warp-<uid>.sock", got)
	}
}

func TestSetServiceProxy_PreservesKeysAndRemovesAllProxy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "service.json")

	initial := `{
  "port": 4096,
  "pid": 9007199254740993,
  "mdns": true,
  "url": "http://127.0.0.1:4096/?a=1&b=2",
  "cors": ["http://localhost:3000"],
  "nested": {"enabled": true, "count": 2},
  "env": {
    "ALL_PROXY": "socks5://127.0.0.1:40000",
    "all_proxy": "socks5://127.0.0.1:40000",
    "HTTP_PROXY": "http://127.0.0.1:9999",
    "CUSTOM_TOKEN": "keep-me",
    "WEBHOOK_URL": "https://example.com/hook?x=1&y=2"
  }
}
`
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatalf("write initial service.json: %v", err)
	}

	if err := SetServiceProxy(path, "127.0.0.1:8118"); err != nil {
		t.Fatalf("SetServiceProxy() error: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read updated service.json: %v", err)
	}
	if strings.Contains(string(raw), `\u0026`) {
		t.Fatalf("unexpected HTML escaping in output:\n%s", raw)
	}

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal updated service.json: %v", err)
	}

	// Top-level unrelated fields must be preserved identically.
	if string(doc["port"]) != "4096" {
		t.Fatalf("port = %s, want 4096", doc["port"])
	}
	if string(doc["pid"]) != "9007199254740993" {
		t.Fatalf("pid = %s, want 9007199254740993", doc["pid"])
	}
	if string(doc["mdns"]) != "true" {
		t.Fatalf("mdns = %s, want true", doc["mdns"])
	}
	if string(doc["url"]) != `"http://127.0.0.1:4096/?a=1&b=2"` {
		t.Fatalf("url = %s, want preserved url", doc["url"])
	}

	var cors []string
	if err := json.Unmarshal(doc["cors"], &cors); err != nil {
		t.Fatalf("unmarshal cors: %v", err)
	}
	if !reflect.DeepEqual(cors, []string{"http://localhost:3000"}) {
		t.Fatalf("cors = %v, want [http://localhost:3000]", cors)
	}

	var nested map[string]any
	if err := json.Unmarshal(doc["nested"], &nested); err != nil {
		t.Fatalf("unmarshal nested: %v", err)
	}
	if nested["enabled"] != true || nested["count"] != float64(2) {
		t.Fatalf("nested = %v, want preserved object", nested)
	}

	var env map[string]string
	if err := json.Unmarshal(doc["env"], &env); err != nil {
		t.Fatalf("unmarshal env: %v", err)
	}

	wantEnv := map[string]string{
		"OPENCODE_WARP_PROXY": "http://127.0.0.1:8118",
		"CUSTOM_TOKEN":        "keep-me",
		"WEBHOOK_URL":         "https://example.com/hook?x=1&y=2",
	}
	if !reflect.DeepEqual(env, wantEnv) {
		t.Fatalf("env = %#v, want %#v", env, wantEnv)
	}
	if _, exists := env["ALL_PROXY"]; exists {
		t.Fatalf("ALL_PROXY should have been deleted")
	}
	if _, exists := env["all_proxy"]; exists {
		t.Fatalf("all_proxy should have been deleted")
	}

	assertNoTempFiles(t, dir, "service.json")
}

func TestSetServiceProxy_CreatesMissingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "opencode", "service.json")

	if err := SetServiceProxy(path, "127.0.0.1:8118"); err != nil {
		t.Fatalf("SetServiceProxy() on missing file error: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat created service.json: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("permissions = %o, want 600", info.Mode().Perm())
	}

	got, err := ReadServiceProxy(path)
	if err != nil {
		t.Fatalf("ReadServiceProxy() error: %v", err)
	}
	want := map[string]string{
		"OPENCODE_WARP_PROXY": "http://127.0.0.1:8118",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ReadServiceProxy() = %#v, want %#v", got, want)
	}

	assertNoTempFiles(t, filepath.Dir(path), "service.json")
}

func TestSetServiceProxy_NormalizationAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "service.json")

	if err := SetServiceProxy(path, "   "); err == nil {
		t.Fatalf("expected error for empty proxyAddr")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected file not to be created on invalid input, stat err = %v", err)
	}

	if err := SetServiceProxy(path, "http://127.0.0.1:8118"); err != nil {
		t.Fatalf("SetServiceProxy() error: %v", err)
	}
	got, err := ReadServiceProxy(path)
	if err != nil {
		t.Fatalf("ReadServiceProxy() error: %v", err)
	}
	if got["OPENCODE_WARP_PROXY"] != "http://127.0.0.1:8118" {
		t.Fatalf("OPENCODE_WARP_PROXY = %q, want http://127.0.0.1:8118", got["OPENCODE_WARP_PROXY"])
	}
}

func TestClearServiceProxy_RemovesProxyKeysPreservesOthers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "service.json")

	initial := `{
  "port": 4096,
  "password": "secret",
  "env": {
    "HTTP_PROXY": "http://127.0.0.1:8118",
    "HTTPS_PROXY": "http://127.0.0.1:8118",
    "ALL_PROXY": "socks5://127.0.0.1:40000",
    "NO_PROXY": "localhost,127.0.0.1,::1",
    "http_proxy": "http://127.0.0.1:8118",
    "https_proxy": "http://127.0.0.1:8118",
    "all_proxy": "socks5://127.0.0.1:40000",
    "no_proxy": "localhost",
    "OTHER_ENV": "keep",
    "PATH": "/usr/local/bin:/usr/bin"
  }
}
`
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatalf("write initial service.json: %v", err)
	}

	if err := ClearServiceProxy(path); err != nil {
		t.Fatalf("ClearServiceProxy() error: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read cleared service.json: %v", err)
	}

	var doc struct {
		Port     int               `json:"port"`
		Password string            `json:"password"`
		Env      map[string]string `json:"env"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal cleared service.json: %v", err)
	}

	if doc.Port != 4096 || doc.Password != "secret" {
		t.Fatalf("top-level fields clobbered: port=%d password=%q", doc.Port, doc.Password)
	}
	wantEnv := map[string]string{
		"NO_PROXY":  "localhost,127.0.0.1,::1",
		"no_proxy":  "localhost",
		"OTHER_ENV": "keep",
		"PATH":      "/usr/local/bin:/usr/bin",
	}
	if !reflect.DeepEqual(doc.Env, wantEnv) {
		t.Fatalf("env = %#v, want %#v", doc.Env, wantEnv)
	}

	proxyVars, err := ReadServiceProxy(path)
	if err != nil {
		t.Fatalf("ReadServiceProxy() after clear error: %v", err)
	}
	wantProxyAfterClear := map[string]string{
		"NO_PROXY": "localhost,127.0.0.1,::1",
		"no_proxy": "localhost",
	}
	if !reflect.DeepEqual(proxyVars, wantProxyAfterClear) {
		t.Fatalf("ReadServiceProxy() after clear = %#v, want %#v", proxyVars, wantProxyAfterClear)
	}

	assertNoTempFiles(t, dir, "service.json")
}

func TestClearServiceProxy_MissingAndNoOp(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.json")

	if err := ClearServiceProxy(missing); err != nil {
		t.Fatalf("ClearServiceProxy(missing) error: %v", err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("ClearServiceProxy(missing) created file unexpectedly")
	}

	noProxyPath := filepath.Join(dir, "service.json")
	orig := `{"port":4096,"env":{"FOO":"bar"}}`
	if err := os.WriteFile(noProxyPath, []byte(orig), 0o600); err != nil {
		t.Fatalf("write service.json: %v", err)
	}
	if err := ClearServiceProxy(noProxyPath); err != nil {
		t.Fatalf("ClearServiceProxy(no-op) error: %v", err)
	}
	got, err := os.ReadFile(noProxyPath)
	if err != nil {
		t.Fatalf("read service.json: %v", err)
	}
	if string(got) != orig {
		t.Fatalf("ClearServiceProxy(no-op) modified file: got %q, want %q", got, orig)
	}
}

func TestReadServiceProxy_EdgeCases(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.json")

	got, err := ReadServiceProxy(missing)
	if err != nil {
		t.Fatalf("ReadServiceProxy(missing) error: %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Fatalf("ReadServiceProxy(missing) = %#v, want empty non-nil map", got)
	}

	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write bad.json: %v", err)
	}
	if _, err := ReadServiceProxy(badPath); err == nil {
		t.Fatalf("expected error on malformed JSON")
	}
	if err := SetServiceProxy(badPath, "127.0.0.1:8118"); err == nil {
		t.Fatalf("expected SetServiceProxy error on malformed JSON")
	}
	if err := ClearServiceProxy(badPath); err == nil {
		t.Fatalf("expected ClearServiceProxy error on malformed JSON")
	}
	raw, _ := os.ReadFile(badPath)
	if string(raw) != "{not-json" {
		t.Fatalf("malformed file was overwritten: %q", raw)
	}
}

func TestSetServiceProxy_PreservesCorporateAndSupportsGlobalMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "service.json")

	initial := `{
  "env": {
    "HTTPS_PROXY": "http://corp-proxy:3128",
    "http_proxy": "http://127.0.0.1:8118",
    "NO_PROXY": "corp.internal",
    "ALL_PROXY": "socks5://127.0.0.1:40000"
  }
}`
	if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
		t.Fatalf("write initial: %v", err)
	}
	if err := SetServiceProxy(path, "127.0.0.1:8118"); err != nil {
		t.Fatalf("SetServiceProxy: %v", err)
	}
	got, err := ReadServiceProxy(path)
	if err != nil {
		t.Fatalf("ReadServiceProxy: %v", err)
	}
	want := map[string]string{
		"OPENCODE_WARP_PROXY": "http://127.0.0.1:8118",
		"HTTPS_PROXY":         "http://corp-proxy:3128",
		"NO_PROXY":            "corp.internal",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("scoped env = %#v, want %#v", got, want)
	}

	if err := ClearServiceProxy(path); err != nil {
		t.Fatalf("ClearServiceProxy: %v", err)
	}
	got, err = ReadServiceProxy(path)
	if err != nil {
		t.Fatalf("ReadServiceProxy after clear: %v", err)
	}
	wantAfterClear := map[string]string{
		"HTTPS_PROXY": "http://corp-proxy:3128",
		"NO_PROXY":    "corp.internal",
	}
	if !reflect.DeepEqual(got, wantAfterClear) {
		t.Fatalf("after clear = %#v, want %#v", got, wantAfterClear)
	}

	t.Setenv("OPENCODE_WARP_GLOBAL_PROXY", "1")
	globalPath := filepath.Join(dir, "global.json")
	if err := SetServiceProxy(globalPath, "127.0.0.1:8118"); err != nil {
		t.Fatalf("SetServiceProxy global: %v", err)
	}
	gotGlobal, err := ReadServiceProxy(globalPath)
	if err != nil {
		t.Fatalf("ReadServiceProxy global: %v", err)
	}
	for _, k := range []string{"OPENCODE_WARP_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if gotGlobal[k] != "http://127.0.0.1:8118" {
			t.Fatalf("global %s = %q, want http://127.0.0.1:8118", k, gotGlobal[k])
		}
	}
	if gotGlobal["NO_PROXY"] != "localhost,127.0.0.1,::1" {
		t.Fatalf("global NO_PROXY = %q", gotGlobal["NO_PROXY"])
	}
}

func assertNoTempFiles(t *testing.T, dir, expectedName string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q) error: %v", dir, err)
	}
	if len(entries) != 1 || entries[0].Name() != expectedName {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("dir %q entries = %v, want [%s]", dir, names, expectedName)
	}
}
