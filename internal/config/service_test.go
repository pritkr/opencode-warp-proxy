package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestInstallServiceProxyRestoresOnlyOwnedSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.json")
	initial := `{"env":{"ALL_PROXY":"socks5://old","HTTP_PROXY":"http://127.0.0.1:8118","https_proxy":"http://old","NO_PROXY":"old","DO_NOT_TRACK":"1","OTEL_SDK_DISABLED":"true"}}`
	if err := os.WriteFile(path, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	restore, err := InstallServiceProxy(path, "127.0.0.1:8118")
	if err != nil {
		t.Fatal(err)
	}
	root, mode, _, err := readServiceObject(path)
	if err != nil {
		t.Fatal(err)
	}
	env, err := parseEnvObject(root, path)
	if err != nil {
		t.Fatal(err)
	}
	root["port"] = json.RawMessage("1234")
	env["NO_PROXY"] = json.RawMessage(`"custom"`)
	env["KEEP"] = json.RawMessage(`"edited"`)
	if err := writeServiceEnv(path, root, env, mode); err != nil {
		t.Fatal(err)
	}
	if err := restore(); err != nil {
		t.Fatal(err)
	}
	if err := restore(); err != nil {
		t.Fatal(err)
	}
	root, _, _, err = readServiceObject(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(root["port"]) != "1234" {
		t.Fatal("unrelated field lost")
	}
	var got map[string]string
	if err := json.Unmarshal(root["env"], &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"ALL_PROXY": "socks5://old", "https_proxy": "http://old", "NO_PROXY": "custom", "KEEP": "edited", "DO_NOT_TRACK": "1", "OTEL_SDK_DISABLED": "true"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("restored env = %#v, want %#v", got, want)
	}
}

func TestInstallServiceProxyPreservesNewOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.json")
	restore, err := InstallServiceProxy(path, "127.0.0.1:8118")
	if err != nil {
		t.Fatal(err)
	}
	if err := SetServiceProxy(path, "127.0.0.1:8199"); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := restore(); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("old cleanup modified newer configuration")
	}
}

func TestInstallServiceProxyPreservesExistingNoProxyLocalhostOnRestore(t *testing.T) {
	t.Setenv("OPENCODE_WARP_GLOBAL_PROXY", "")
	path := filepath.Join(t.TempDir(), "service.json")
	if err := os.WriteFile(path, []byte(`{"env":{"NO_PROXY":"localhost","no_proxy":"127.0.0.1","KEEP":"1"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	restore, err := InstallServiceProxy(path, "127.0.0.1:8118")
	if err != nil {
		t.Fatal(err)
	}
	if err := restore(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(root["env"], &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"NO_PROXY": "localhost", "no_proxy": "127.0.0.1", "KEEP": "1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("restored env = %#v, want %#v", got, want)
	}
}
