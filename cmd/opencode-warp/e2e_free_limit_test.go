package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pritkr/opencode-warp-proxy/internal/control"
	"github.com/pritkr/opencode-warp-proxy/internal/proxy"
	"github.com/pritkr/opencode-warp-proxy/internal/warp"
)

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse url %q: %v", raw, err)
	}
	return u
}

type stubPool struct {
	current   atomic.Uint64
	rotations atomic.Int64
	sess1Addr string
	sess2Addr string
}

func (p *stubPool) Acquire(ctx context.Context) (proxy.DialFunc, func(), error) {
	id := p.current.Load()
	targetAddr := p.sess1Addr
	if id >= 2 {
		targetAddr = p.sess2Addr
	}
	return func(dctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(dctx, "tcp", targetAddr)
	}, func() {}, nil
}

func (p *stubPool) Rotate(ctx context.Context) (warp.SessionInfo, error) {
	n := p.rotations.Add(1) + 1
	p.current.Store(uint64(n))
	return warp.SessionInfo{
		ID:       uint64(n),
		Endpoint: "162.159.198.2:443",
		EgressV6: "2a09:bac5:3c0a:1aa0::2",
		Colo:     "BOM",
		Active:   true,
	}, nil
}

// TestFreeLimitOccurrenceTriggersRotateAndRecovers verifies the end-to-end
// FreeUsageLimitError recovery pipeline:
//  1. Session 1 upstream returns HTTP 429 FreeUsageLimitError.
//  2. plugin/trigger.js receives session.error + session.status retry events
//     and triggers POST /rotate against the real control server.
//  3. Control server invokes pool.Rotate, swapping the active session behind
//     the persistent proxy listener without restarting it.
//  4. Next request through the same proxy hits Session 2 and returns 200 OK.
func TestFreeLimitOccurrenceTriggersRotateAndRecovers(t *testing.T) {
	if _, err := exec.LookPath("bun"); err != nil {
		t.Skip("bun not installed; skipping plugin trigger integration test")
	}

	// Upstream 1 (exhausted WARP IP): always returns OpenCode's 429 FreeUsageLimitError.
	up1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "61000")
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    "FreeUsageLimitError",
				"message": "Free usage limit reached.",
			},
		})
	}))
	defer up1.Close()

	// Upstream 2 (rotated WARP IP): succeeds with 200 OK.
	up2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer up2.Close()

	pool := &stubPool{
		sess1Addr: up1.Listener.Addr().String(),
		sess2Addr: up2.Listener.Addr().String(),
	}
	pool.current.Store(1)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	px := proxy.New(pool, ln.Addr().String())
	go func() { _ = px.Serve(ln) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = px.Shutdown(ctx)
	}()

	// Short dir: t.TempDir() path can exceed macOS's 103-byte sun_path limit.
	tmp := "/tmp"
	if runtime.GOOS == "windows" {
		tmp = ""
	}
	ctrlDir, err := os.MkdirTemp(tmp, "owp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(ctrlDir) })
	ctrlAddr := filepath.Join(ctrlDir, "c.sock")
	ctrl, err := control.NewServer(ctrlAddr, control.Config{
		OnStatus: func() control.Status {
			return control.Status{Running: true, ProxyAddr: ln.Addr().String()}
		},
		OnRotate: func(ctx context.Context) (control.RotateResponse, error) {
			info, err := pool.Rotate(ctx)
			if err != nil {
				return control.RotateResponse{}, err
			}
			return control.RotateResponse{Rotated: true, SessionID: "2", Message: info.Endpoint}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ctrl.Close() }()

	// 1. Initial request through proxy hits Session 1 -> 429 FreeUsageLimitError.
	proxyClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(mustParseURL(t, "http://"+ln.Addr().String())),
		},
		Timeout: 5 * time.Second,
	}
	resp1, err := proxyClient.Get("http://opencode.ai/inference/openai/v1/chat/completions")
	if err != nil {
		t.Fatalf("initial proxy request failed: %v", err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("initial status = %d (%s), want 429", resp1.StatusCode, body1)
	}

	// 2. Run plugin/trigger.js via Bun, feeding both session.error and session.status retry.
	pluginPath, err := filepath.Abs(filepath.Join("..", "..", "plugin", "trigger.js"))
	if err != nil {
		t.Fatal(err)
	}
	script := `
import plugin from ` + jsonQuote(pluginPath) + `;
const errBody = ` + jsonQuote(string(body1)) + `;
const events = [
  { type: "session.error", properties: { sessionID:"sess-test", error:errBody } },
  { type: "session.status", properties: { status: { type: "retry", message: "429 FreeUsageLimitError" } } },
];
let prompts=0;
await plugin.setup({ session: { prompt(){ prompts++ }, hook(){ } }, event: { async *subscribe() { for (const e of events) yield e; } } });
await Bun.sleep(400);
process.exit(prompts >= 1 ? 0 : 1);
`
	cmd := exec.Command("bun", "-e", script)
	cmd.Env = append(cmd.Environ(), "XDG_DATA_HOME="+t.TempDir(), "OPENCODE_WARP_CONTROL="+ctrlAddr)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bun plugin execution failed: %v\n%s", err, out)
	}

	if got := pool.rotations.Load(); got < 1 {
		t.Fatalf("rotations = %d, want >= 1 after FreeUsageLimitError", got)
	}

	// 3. Next request through the exact same persistent proxy hits Session 2 -> 200 OK.
	resp2, err := proxyClient.Get("http://opencode.ai/inference/openai/v1/chat/completions")
	if err != nil {
		t.Fatalf("post-rotate proxy request failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(body2) != `{"ok":true}` {
		t.Fatalf("post-rotate response = %d %q, want 200 {\"ok\":true}", resp2.StatusCode, body2)
	}
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// Exercise Bun's real CONNECT serialization. The stub terminates negotiation
// locally, so this test never needs an upstream connection or a certificate.
func TestBunSessionConnectIdentity(t *testing.T) {
	if _, err := exec.LookPath("bun"); err != nil {
		t.Skip("bun not installed")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	keys := make(chan string, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			req, err := http.ReadRequest(bufio.NewReader(conn))
			if err == nil && req.Method == http.MethodConnect {
				encoded := strings.TrimPrefix(req.Header.Get("Proxy-Authorization"), "Basic ")
				raw, _ := base64.StdEncoding.DecodeString(encoded)
				name, _, _ := strings.Cut(string(raw), ":")
				select {
				case keys <- name:
				default:
				}
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			_ = conn.Close()
		}
	}()
	pluginPath, err := filepath.Abs(filepath.Join("..", "..", "plugin", "trigger.js"))
	if err != nil {
		t.Fatal(err)
	}
	script := `
import plugin from ` + jsonQuote(pluginPath) + `;
await plugin.setup({});
await Promise.all([
  { hdr: { "x-opencode-session": "ses_0", "x-opencode-project": "shared" } },
  { hdr: { "x-opencode-session-id": "ses_3", "x-opencode-project": "shared" } },
  { hdr: { "x-session-id": "ignored_1", "x-opencode-project": "shared" } },
].map(async ({ hdr }) => {
  try {
    await fetch("https://example.invalid/model", {
      headers: hdr,
      signal: AbortSignal.timeout(2000),
    });
  } catch {}
}));
`
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bun", "-e", script)
	cmd.Env = append(cmd.Environ(), "OPENCODE_WARP_PROXY=http://"+ln.Addr().String(), "NO_PROXY=", "no_proxy=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bun error: %v %s", err, out)
	}
	_ = ln.Close()
	<-done
	close(keys)
	seen := map[string]bool{}
	for k := range keys {
		seen[k] = true
	}
	for _, id := range []string{"ses_0", "ses_3", "shared"} {
		if !seen[id] {
			t.Fatalf("missing %s in CONNECT identities %v", id, seen)
		}
	}
	if seen["ignored_1"] {
		t.Fatalf("unexpected generic x-session-id in CONNECT identities %v", seen)
	}
}

func TestPluginTransportFailover(t *testing.T) {
	dir, err := os.MkdirTemp("", "ocw-f-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	addr := filepath.Join(dir, "c.sock")
	var calls atomic.Int32
	srv, err := control.NewServer(addr, control.Config{OnFailover: func(ctx context.Context, key string) (control.RotateResponse, error) {
		if key != "ses_transport" {
			t.Errorf("key %q", key)
		}
		calls.Add(1)
		return control.RotateResponse{Rotated: true}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	pluginPath, err := filepath.Abs("../../plugin/trigger.js")
	if err != nil {
		t.Fatal(err)
	}
	script := `
 import plugin from ` + jsonQuote(pluginPath) + `;
 const failure={type:"session.execution.failed",data:{sessionID:"ses_transport",error:"ECONNRESET"}};
 await plugin.setup({session:{prompt(){process.exit(0)}},event:{async *subscribe(){yield failure; yield failure;await new Promise(()=>{});}}});
 setTimeout(()=>process.exit(1),4000);
 `
	cmd := exec.CommandContext(t.Context(), "bun", "-e", script)
	cmd.Env = append(cmd.Environ(), "OPENCODE_WARP_CONTROL="+addr, "XDG_DATA_HOME="+dir, "TMPDIR="+dir, "TEMP="+dir, "TMP="+dir)
	if out, err := cmd.CombinedOutput(); err != nil || calls.Load() != 1 {
		b, _ := os.ReadFile(filepath.Join(dir, "opencode/log/opencode-warp-trigger.log"))
		t.Fatalf("calls=%d err=%v output=%s log=%s", calls.Load(), err, out, b)
	}
}
