package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/pritkr/opencode-warp-proxy/internal/atomicfile"
	"github.com/pritkr/opencode-warp-proxy/internal/runner"
)

const defaultNoProxy = "localhost,127.0.0.1,::1"

var (
	serviceMu sync.RWMutex

	proxyEnvKeys = []string{
		"OPENCODE_WARP_PROXY",
		"HTTP_PROXY",
		"HTTPS_PROXY",
		"ALL_PROXY",
		"NO_PROXY",
		"http_proxy",
		"https_proxy",
		"all_proxy",
		"no_proxy",
	}
)

// GlobalProxyEnabled reports whether legacy global HTTP_PROXY/HTTPS_PROXY
// injection is explicitly opted in via OPENCODE_WARP_GLOBAL_PROXY=1.
func GlobalProxyEnabled() bool {
	return strings.TrimSpace(os.Getenv("OPENCODE_WARP_GLOBAL_PROXY")) == "1"
}

// HasWarpProxy reports whether env contains OPENCODE_WARP_PROXY or any
// loopback HTTP(S)_PROXY/ALL_PROXY entry managed by opencode-warp.
func HasWarpProxy(env map[string]string) bool {
	if strings.TrimSpace(env["OPENCODE_WARP_PROXY"]) != "" {
		return true
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if runner.IsLoopbackProxyValue(env[k]) {
			return true
		}
	}
	return false
}

// SetServiceProxy atomically updates path (OpenCode's service.json) so its env
// object configures HTTP_PROXY, HTTPS_PROXY, and NO_PROXY while deleting
// ALL_PROXY and all_proxy (which Bun would otherwise leak directly for socks5).
// Any existing top-level JSON fields and unrelated env entries are preserved.
// If path or its parent directories do not exist, they are created.
func SetServiceProxy(path string, proxyAddr string) error {
	_, err := InstallServiceProxy(path, proxyAddr)
	return err
}

// InstallServiceProxy installs the daemon's temporary settings. The returned
// cleanup rereads the latest file and restores only fields we still own.
// A failed cleanup can be retried without republishing the settings.
func InstallServiceProxy(path, proxyAddr string) (func() error, error) {
	proxyURL, err := normalizeProxyURL(proxyAddr)
	if err != nil {
		return nil, err
	}

	serviceMu.Lock()
	defer serviceMu.Unlock()

	root, mode, exists, err := readServiceObject(path)
	if err != nil {
		return nil, err
	}
	if !exists {
		root = make(map[string]json.RawMessage)
		mode = 0o600
	}

	env, err := parseEnvObject(root, path)
	if err != nil {
		return nil, err
	}

	global := GlobalProxyEnabled()
	rawURL, err := marshalJSONRaw(proxyURL)
	if err != nil {
		return nil, err
	}
	previous := make(map[string]json.RawMessage)
	for _, key := range proxyEnvKeys {
		if key == "OPENCODE_WARP_PROXY" {
			continue
		}
		raw, exists := env[key]
		if !exists || bytes.Equal(raw, rawURL) {
			continue
		}
		if key != "NO_PROXY" && key != "no_proxy" {
			var s string
			if json.Unmarshal(raw, &s) == nil && runner.IsLoopbackProxyValue(s) {
				// Never resurrect stale loopback proxy env vars on restore.
				continue
			}
		}
		previous[key] = raw
	}

	env["OPENCODE_WARP_PROXY"] = rawURL
	// Bun silently leaks socks5/ALL_PROXY directly; never leave it set.
	delete(env, "ALL_PROXY")
	delete(env, "all_proxy")

	if global {
		var existingNoProxy []string
		for _, k := range []string{"NO_PROXY", "no_proxy"} {
			if raw, ok := env[k]; ok {
				var s string
				if json.Unmarshal(raw, &s) == nil && s != "" {
					existingNoProxy = append(existingNoProxy, s)
				}
			}
		}
		rawNoProxy, err := marshalJSONRaw(runner.MergeNoProxy(defaultNoProxy, existingNoProxy...))
		if err != nil {
			return nil, err
		}
		env["HTTP_PROXY"] = rawURL
		env["HTTPS_PROXY"] = rawURL
		env["NO_PROXY"] = rawNoProxy
		env["http_proxy"] = rawURL
		env["https_proxy"] = rawURL
		env["no_proxy"] = rawNoProxy
	} else {
		// Migrate off legacy global HTTP(S)_PROXY without disturbing non-loopback corporate proxies.
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
			if raw, ok := env[k]; ok {
				var s string
				if json.Unmarshal(raw, &s) == nil && runner.IsLoopbackProxyValue(s) {
					delete(env, k)
				}
			}
		}
	}

	if err := writeServiceEnv(path, root, env, mode); err != nil {
		return nil, err
	}
	installed := make(map[string]json.RawMessage)
	ownedKeys := []string{"OPENCODE_WARP_PROXY"}
	if global {
		ownedKeys = append(ownedKeys, "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy")
	}
	for _, key := range ownedKeys {
		if val, ok := env[key]; ok {
			installed[key] = val
		}
	}
	var restored bool
	return func() error {
		serviceMu.Lock()
		defer serviceMu.Unlock()
		if restored {
			return nil
		}
		root, mode, exists, err := readServiceObject(path)
		if err != nil {
			return err
		}
		if !exists {
			restored = true
			return nil
		}
		current, err := parseEnvObject(root, path)
		if err != nil {
			return err
		}
		owned := bytes.Equal(current["OPENCODE_WARP_PROXY"], rawURL)
		if !owned && global {
			for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
				if bytes.Equal(current[key], rawURL) {
					owned = true
					break
				}
			}
		}
		if owned {
			for _, key := range proxyEnvKeys {
				if _, ok := installed[key]; !ok {
					if key == "ALL_PROXY" || key == "all_proxy" {
						if old, hasOld := previous[key]; hasOld {
							if _, stillSet := current[key]; !stillSet {
								current[key] = old
							}
						}
					}
					continue
				}
				if !bytes.Equal(current[key], installed[key]) {
					continue
				}
				if old, ok := previous[key]; ok {
					current[key] = old
				} else {
					delete(current, key)
				}
			}
			if err := writeServiceEnv(path, root, current, mode); err != nil {
				return err
			}
		}
		restored = true
		return nil
	}, nil
}

// ClearServiceProxy atomically removes HTTP_PROXY, HTTPS_PROXY, ALL_PROXY,
// NO_PROXY, and their lowercase variants from service.json's env object while
// preserving all other env vars and top-level JSON fields.
// If path does not exist, ClearServiceProxy is a no-op and returns nil.
func ClearServiceProxy(path string) error {
	serviceMu.Lock()
	defer serviceMu.Unlock()

	root, mode, exists, err := readServiceObject(path)
	if err != nil {
		return err
	}
	if !exists || isMissingOrNull(root["env"]) {
		return nil
	}

	env, err := parseEnvObject(root, path)
	if err != nil {
		return err
	}

	changed := false
	if _, ok := env["OPENCODE_WARP_PROXY"]; ok {
		delete(env, "OPENCODE_WARP_PROXY")
		changed = true
	}
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		raw, ok := env[key]
		if !ok {
			continue
		}
		var s string
		if json.Unmarshal(raw, &s) == nil && runner.IsLoopbackProxyValue(s) {
			delete(env, key)
			changed = true
		}
	}
	if !changed {
		return nil
	}

	return writeServiceEnv(path, root, env, mode)
}

func writeServiceEnv(path string, root, env map[string]json.RawMessage, mode os.FileMode) error {
	rawEnv, err := marshalJSONRaw(env)
	if err != nil {
		return err
	}
	root["env"] = rawEnv

	data, err := marshalIndentedJSON(root)
	if err != nil {
		return err
	}
	return atomicfile.WriteFile(path, data, mode)
}

// ReadServiceProxy reads the proxy-related environment variables currently set
// in service.json's env object. If path does not exist, it returns an empty map
// and a nil error.
func ReadServiceProxy(path string) (map[string]string, error) {
	serviceMu.RLock()
	defer serviceMu.RUnlock()

	root, _, exists, err := readServiceObject(path)
	if err != nil {
		return nil, err
	}
	if !exists || isMissingOrNull(root["env"]) {
		return map[string]string{}, nil
	}

	env, err := parseEnvObject(root, path)
	if err != nil {
		return nil, err
	}

	out := make(map[string]string)
	for _, key := range proxyEnvKeys {
		raw, ok := env[key]
		if !ok || isMissingOrNull(raw) {
			continue
		}
		var val string
		if err := json.Unmarshal(raw, &val); err != nil {
			return nil, fmt.Errorf("parse %s env.%s: %w", path, key, err)
		}
		out[key] = val
	}
	return out, nil
}

func normalizeProxyURL(proxyAddr string) (string, error) {
	addr := strings.TrimSpace(proxyAddr)
	if addr == "" {
		return "", errors.New("config: proxy address must not be empty")
	}
	if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
		return addr, nil
	}
	return "http://" + addr, nil
}

func readServiceObject(path string) (map[string]json.RawMessage, os.FileMode, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, false, nil
		}
		return nil, 0, false, err
	}

	mode := os.FileMode(0o600)
	if info, statErr := os.Stat(path); statErr == nil {
		mode = info.Mode().Perm()
	}

	// Strip optional UTF-8 BOM if a Windows editor/tool wrote one.
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, 0, true, fmt.Errorf("parse %s: %w", path, err)
	}
	if root == nil {
		return nil, 0, true, fmt.Errorf("parse %s: expected JSON object", path)
	}
	return root, mode, true, nil
}

func parseEnvObject(root map[string]json.RawMessage, path string) (map[string]json.RawMessage, error) {
	rawEnv, ok := root["env"]
	if !ok || isMissingOrNull(rawEnv) {
		return make(map[string]json.RawMessage), nil
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(rawEnv, &env); err != nil {
		return nil, fmt.Errorf("parse %s env: %w", path, err)
	}
	if env == nil {
		return make(map[string]json.RawMessage), nil
	}
	return env, nil
}

func isMissingOrNull(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

func marshalJSONRaw(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimSpace(buf.Bytes())), nil
}

func marshalIndentedJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
