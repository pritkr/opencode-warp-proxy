package control

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pritkr/opencode-warp-proxy/internal/config"
)

// DefaultCooldown is the minimum interval between accepted /rotate calls.
const DefaultCooldown = 250 * time.Millisecond

const (
	clientTimeout = 15 * time.Second
	maxBodyBytes  = 1 << 20
	shutdownDelay = 10 * time.Millisecond
)

func newControlFileClient(addr string) (*http.Client, string, string, error) {
	raw, err := os.ReadFile(addr)
	if err != nil {
		return nil, "", "", fmt.Errorf("read control file: %w", err)
	}
	var info controlInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return nil, "", "", fmt.Errorf("parse control file: %w", err)
	}
	if info.Addr == "" {
		return nil, "", "", fmt.Errorf("control file missing addr: %s", addr)
	}
	host, _, err := net.SplitHostPort(info.Addr)
	if err != nil {
		return nil, "", "", fmt.Errorf("invalid control addr %q: %w", info.Addr, err)
	}
	if host != "127.0.0.1" && host != "::1" && host != "localhost" {
		return nil, "", "", fmt.Errorf("refusing non-loopback control addr %q", info.Addr)
	}
	return &http.Client{
		Timeout:   clientTimeout,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
	}, "http://" + info.Addr, info.Token, nil
}

// SessionSummary mirrors per-session egress details returned by /status.
type SessionSummary struct {
	State       string `json:"state,omitempty"`
	ID          uint64 `json:"id"`
	Endpoint    string `json:"endpoint"`
	Transport   string `json:"transport"`
	EgressV4    string `json:"egress_v4,omitempty"`
	EgressV6    string `json:"egress_v6,omitempty"`
	Colo        string `json:"colo,omitempty"`
	ActiveConns int64  `json:"active_conns"`
	Active      bool   `json:"active"`
}

// Status describes the current state of the proxy daemon.
type Status struct {
	ReadyActive        int              `json:"ready_active"`
	ReadyStandby       int              `json:"ready_standby"`
	Draining           int              `json:"draining"`
	Unhealthy          int              `json:"unhealthy"`
	Connecting         int              `json:"connecting"`
	PendingDials       int64            `json:"pending_dials"`
	DialTimeouts       uint64           `json:"dial_timeouts"`
	LastSuccessfulDial int64            `json:"last_successful_dial,omitempty"`
	LastRefreshError   string           `json:"last_refresh_error,omitempty"`
	OldestDrainAge     int64            `json:"oldest_drain_seconds"`
	Reconnects         uint64           `json:"reconnects"`
	Running            bool             `json:"running"`
	ProxyAddr          string           `json:"proxy_addr,omitempty"`
	SessionID          string           `json:"session_id,omitempty"`
	EgressIP           string           `json:"egress_ip,omitempty"`
	DistinctEgress     int              `json:"distinct_egress,omitempty"`
	Sessions           []SessionSummary `json:"sessions,omitempty"`
	Rotations          int64            `json:"rotations"`
	LastRotateAt       time.Time        `json:"last_rotate_at,omitempty"`
	UptimeSeconds      int64            `json:"uptime_seconds"`
}

// RotateResponse is returned by POST /rotate.
type RotateResponse struct {
	Rotated   bool   `json:"rotated"`
	Debounced bool   `json:"debounced,omitempty"`
	Failed    bool   `json:"failed,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	Message   string `json:"message,omitempty"`
}

// StopResponse is returned by POST /stop.
type StopResponse struct {
	Stopping bool `json:"stopping"`
}

// Config configures a control Server.
type Config struct {
	// Cooldown sets the debounce window for POST /rotate.
	// Zero defaults to DefaultCooldown; negative values disable debouncing.
	Cooldown time.Duration

	OnStatus    func() Status
	OnRotate    func(ctx context.Context) (RotateResponse, error)
	OnFailover  func(ctx context.Context, key string) (RotateResponse, error)
	OnRotateKey func(ctx context.Context, key string) (RotateResponse, error)
	OnReset     func(ctx context.Context) (RotateResponse, error)
	OnStop      func()
	OnFailure   func(error)
}

type controlInfo struct {
	Addr  string `json:"addr"`
	Token string `json:"token,omitempty"`
}

// Server exposes the local daemon control HTTP API.
type Server struct {
	addr      string
	token     string
	cooldown  time.Duration
	cfg       Config
	startedAt time.Time

	ln   net.Listener
	http *http.Server

	mu              sync.Mutex
	stopOnce        sync.Once
	inflightRotates map[string]*controlRotateFlight
	lastRotateByKey map[string]lastRotateEntry
	rotations       int64
	lastRotate      time.Time

	closeOnce sync.Once
	cleanup   func()
}

type controlRotateFlight struct {
	done chan struct{}
	resp RotateResponse
	err  error
}

type lastRotateEntry struct {
	at     time.Time
	failed bool
	errMsg string
}

// DefaultAddr returns the default platform-specific control endpoint path,
// delegating to config.ControlAddr so both packages share one source of truth.
func DefaultAddr() (string, error) {
	return config.ControlAddr(), nil
}

// NewServer starts a local control HTTP server bound to addr.
// On Unix, addr is a Unix domain socket path. On Windows, addr is the path to
// a control JSON file recording the ephemeral localhost port and bearer token.
func NewServer(addr string, cfg Config) (*Server, error) {
	if addr == "" {
		var err error
		addr, err = DefaultAddr()
		if err != nil {
			return nil, err
		}
	}

	cooldown := cfg.Cooldown
	if cooldown == 0 {
		cooldown = DefaultCooldown
	} else if cooldown < 0 {
		cooldown = 0
	}

	ln, token, cleanup, err := listenControl(addr)
	if err != nil {
		return nil, err
	}

	s := &Server{
		addr:            addr,
		token:           token,
		cooldown:        cooldown,
		cfg:             cfg,
		startedAt:       time.Now(),
		ln:              ln,
		cleanup:         cleanup,
		inflightRotates: make(map[string]*controlRotateFlight),
		lastRotateByKey: make(map[string]lastRotateEntry),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/status", s.handleStatus)
	mux.HandleFunc("/rotate", s.handleRotate)
	mux.HandleFunc("/failover", s.handleRotate)
	mux.HandleFunc("/reset", s.handleReset)
	mux.HandleFunc("/stop", s.handleStop)

	s.http = &http.Server{
		Handler:           s.authMiddleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	go func() {
		if err := s.http.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			if cfg.OnFailure != nil {
				cfg.OnFailure(err)
			}
			_ = s.Close()
		}
	}()

	return s, nil
}

// Addr returns the configured control address or file path.
func (s *Server) Addr() string {
	return s.addr
}

// Close shuts down the control server and removes its socket or control file.
func (s *Server) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		closeErr = s.http.Close()
		if s.cleanup != nil {
			s.cleanup()
		}
	})
	return closeErr
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	if s.token == "" {
		return next
	}
	expected := "Bearer " + s.token
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Authorization")
		if len(got) != len(expected) || subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var st Status
	if s.cfg.OnStatus != nil {
		st = s.cfg.OnStatus()
	} else {
		st = Status{Running: true}
	}
	if st.UptimeSeconds == 0 {
		st.UptimeSeconds = int64(time.Since(s.startedAt).Seconds())
	}
	s.mu.Lock()
	if st.Rotations == 0 {
		st.Rotations = s.rotations
	}
	if st.LastRotateAt.IsZero() && !s.lastRotate.IsZero() {
		st.LastRotateAt = s.lastRotate
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, st)
}

type rotateRequest struct {
	Key   string `json:"key,omitempty"`
	Force bool   `json:"force,omitempty"`
}

func (s *Server) handleRotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	var reqBody rotateRequest
	if r.Body != nil {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil || (len(bytes.TrimSpace(b)) > 0 && json.Unmarshal(b, &reqBody) != nil) {
			http.Error(w, "invalid rotation request", http.StatusBadRequest)
			return
		}
		reqBody.Key = strings.TrimSpace(reqBody.Key)
	}
	failover := r.URL.Path == "/failover"
	if failover && s.cfg.OnFailover == nil {
		http.Error(w, "session failover unavailable", http.StatusBadRequest)
		return
	}
	debounceTarget := reqBody.Key
	if debounceTarget == "" {
		debounceTarget = "_global"
	}
	debounceKey := r.URL.Path + ":" + debounceTarget

	// IPC-level coalescing/debounce intentionally stays on control.Server so
	// callers without warp.Pool still get per-key storm protection and cached
	// failure cooldowns; warp.Pool separately coalesces per-slot replacements.
	s.mu.Lock()
	now := time.Now()
	if flight := s.inflightRotates[debounceKey]; flight != nil {
		s.mu.Unlock()
		select {
		case <-flight.done:
			if flight.err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": flight.err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, RotateResponse{
				Rotated:   false,
				Debounced: true,
				SessionID: flight.resp.SessionID,
				Message:   flight.resp.Message,
			})
		case <-r.Context().Done():
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": r.Context().Err().Error()})
		}
		return
	}
	last := s.lastRotateByKey[debounceKey]
	if !reqBody.Force && s.cooldown > 0 && !last.at.IsZero() && now.Sub(last.at) < s.cooldown {
		s.mu.Unlock()
		if last.failed {
			msg := last.errMsg
			if msg == "" {
				msg = "rotation recently failed"
			}
			writeJSON(w, http.StatusOK, RotateResponse{
				Rotated:   false,
				Debounced: true,
				Failed:    true,
				Message:   msg,
			})
			return
		}
		writeJSON(w, http.StatusOK, RotateResponse{
			Rotated:   false,
			Debounced: true,
			Message:   "rotation debounced",
		})
		return
	}
	flight := &controlRotateFlight{done: make(chan struct{})}
	s.inflightRotates[debounceKey] = flight
	s.mu.Unlock()

	var (
		resp RotateResponse
		err  error
	)
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				err = fmt.Errorf("rotate panic: %v", rec)
			}
		}()
		rotCtx, rotCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 35*time.Second)
		defer rotCancel()
		if failover {
			resp, err = s.cfg.OnFailover(rotCtx, reqBody.Key)
		} else if s.cfg.OnRotateKey != nil {
			resp, err = s.cfg.OnRotateKey(rotCtx, reqBody.Key)
		} else if s.cfg.OnRotate != nil {
			resp, err = s.cfg.OnRotate(rotCtx)
		} else {
			resp = RotateResponse{Rotated: true}
		}
	}()

	flight.resp = resp
	flight.err = err

	s.mu.Lock()
	delete(s.inflightRotates, debounceKey)
	close(flight.done)
	// Stamp every attempt (including errors/panics) so a failing rotate
	// path cannot be hammered without cooldown, while preserving failure status
	// so callers never mistake a cooled-down failure for a successful debounce.
	nowDone := time.Now()
	entry := lastRotateEntry{at: nowDone, failed: err != nil}
	if err != nil {
		entry.errMsg = err.Error()
	}
	s.lastRotateByKey[debounceKey] = entry
	if len(s.lastRotateByKey) > 1024 {
		for k, e := range s.lastRotateByKey {
			if nowDone.Sub(e.at) > s.cooldown*4 {
				delete(s.lastRotateByKey, k)
			}
		}
	}
	if err == nil && resp.Rotated {
		s.lastRotate = nowDone
		s.rotations++
	}
	s.mu.Unlock()

	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if s.cfg.OnReset == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "pool reset unavailable"})
		return
	}
	var (
		resp RotateResponse
		err  error
	)
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				err = fmt.Errorf("reset panic: %v", rec)
			}
		}()
		resetCtx, resetCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 45*time.Second)
		defer resetCancel()
		resp, err = s.cfg.OnReset(resetCtx)
	}()
	s.mu.Lock()
	clear(s.lastRotateByKey)
	if err == nil && resp.Rotated {
		s.rotations++
		s.lastRotate = time.Now()
	}
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, StopResponse{Stopping: true})
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	s.stopOnce.Do(func() {
		go func() {
			time.Sleep(shutdownDelay)
			func() {
				defer func() {
					if rec := recover(); rec != nil {
						log.Printf("control: OnStop panic: %v", rec)
					}
				}()
				if s.cfg.OnStop != nil {
					s.cfg.OnStop()
				}
			}()
			_ = s.Close()
		}()
	})
}

// GetStatus queries GET /status on the daemon at addr.
func GetStatus(addr string) (Status, error) {
	return GetStatusContext(context.Background(), addr)
}

func GetStatusContext(ctx context.Context, addr string) (Status, error) {
	var st Status
	if err := doJSONContext(ctx, http.MethodGet, addr, "/status", &st); err != nil {
		return Status{}, err
	}
	return st, nil
}

// Rotate triggers POST /rotate on the daemon at addr.
func Rotate(addr string) (RotateResponse, error) {
	var resp RotateResponse
	if err := doJSON(http.MethodPost, addr, "/rotate", &resp); err != nil {
		return RotateResponse{}, err
	}
	return resp, nil
}

// Reset triggers POST /reset on the daemon at addr, flushing stale sessions
// and cooldowns and establishing a fresh verified active tunnel.
func Reset(addr string) (RotateResponse, error) {
	var resp RotateResponse
	if err := doJSON(http.MethodPost, addr, "/reset", &resp); err != nil {
		return RotateResponse{}, err
	}
	return resp, nil
}

// Stop triggers POST /stop on the daemon at addr.
func Stop(addr string) error {
	var resp StopResponse
	return doJSON(http.MethodPost, addr, "/stop", &resp)
}

func doJSON(method, addr, path string, out any) error {
	return doJSONContext(context.Background(), method, addr, path, out)
}
func doJSONContext(ctx context.Context, method, addr, path string, out any) error {
	if addr == "" {
		var err error
		addr, err = DefaultAddr()
		if err != nil {
			return err
		}
	}

	client, baseURL, token, err := newControlClient(addr)
	if err != nil {
		return err
	}

	var body io.Reader
	if method == http.MethodPost {
		body = bytes.NewReader(nil)
	}
	if path == "/rotate" || path == "/failover" || path == "/reset" {
		client.Timeout = 50 * time.Second
	}
	req, err := http.NewRequestWithContext(ctx, method, baseURL+path, body)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errBody struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &errBody) == nil && errBody.Error != "" {
			return fmt.Errorf("control %s %s: %s (status %d)", method, path, errBody.Error, resp.StatusCode)
		}
		return fmt.Errorf("control %s %s: status %d", method, path, resp.StatusCode)
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode %s %s response: %w", method, path, err)
		}
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
