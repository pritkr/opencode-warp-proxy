// Package warp provides an endpoint-diverse, egress-verified pool of
// Cloudflare WARP MASQUE (L4) sessions over a single registration.
//
// Rotation opens a NEW session behind the same listener and swaps atomically;
// egress is verified per session via cdn-cgi/trace because a new session (or
// even a new registration) does not guarantee a new egress IP — Cloudflare
// assigns egress per PoP NAT pool, and IPv4 in particular was measured pinned
// within a PoP. Rotate therefore cycles endpoints until egress actually
// changes, falling back to the best candidate after exhausting attempts.
package warp

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Diniboy1123/usque/api"
	quic "github.com/quic-go/quic-go"
)

var errClosed = errors.New("warp pool closed")

// SessionInfo is a snapshot of one pooled session.
type SessionInfo struct {
	ID          uint64 `json:"id"`
	Endpoint    string `json:"endpoint"`
	Transport   string `json:"transport"`
	EgressV4    string `json:"egress_v4,omitempty"`
	EgressV6    string `json:"egress_v6,omitempty"`
	Colo        string `json:"colo,omitempty"`
	ActiveConns int64  `json:"active_conns"`
	Active      bool   `json:"active"`
}

// DialFunc dials a target (host:port) through a pooled session.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type sessionDialer interface {
	DialContext(ctx context.Context, target string) (net.Conn, error)
	Close() error
}

type endpoint struct {
	udp       *net.UDPAddr
	label     string
	transport string
	direct    bool
	upstream  string
}

type sessionFactory func(ctx context.Context, ep endpoint) (sessionDialer, error)
type probeFunc func(ctx context.Context, d sessionDialer) (v4, v6, colo string)

type sessionState struct {
	info     SessionInfo
	dialer   sessionDialer
	refs     atomic.Int64
	draining atomic.Bool
	done     atomic.Bool
	connMu   sync.Mutex
	conns    map[*trackedConn]struct{}
}

type trackedConn struct {
	net.Conn
	sess *sessionState
	once sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.sess.untrackConn(c)
	})
	return c.Conn.Close()
}

func (s *sessionState) dialTracked(ctx context.Context, addr string) (net.Conn, error) {
	conn, err := s.dialer.DialContext(ctx, addr)
	if err != nil {
		return nil, err
	}
	tc := &trackedConn{Conn: conn, sess: s}
	s.connMu.Lock()
	if s.draining.Load() || s.done.Load() {
		s.connMu.Unlock()
		_ = conn.Close()
		return nil, errClosed
	}
	if s.conns == nil {
		s.conns = make(map[*trackedConn]struct{})
	}
	s.conns[tc] = struct{}{}
	s.connMu.Unlock()
	return tc, nil
}

func (s *sessionState) untrackConn(c *trackedConn) {
	s.connMu.Lock()
	if s.conns != nil {
		delete(s.conns, c)
	}
	s.connMu.Unlock()
}

func (s *sessionState) closeConns() {
	s.connMu.Lock()
	if len(s.conns) == 0 {
		s.connMu.Unlock()
		return
	}
	conns := make([]*trackedConn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.conns = nil
	s.connMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// Pool holds a set of WARP sessions behind one stable dial surface.
type Pool struct {
	mu                  sync.Mutex
	createMu            sync.Mutex
	sessions            []*sessionState
	current             *sessionState
	nextID              uint64
	epIdx               int
	endpoints           []endpoint
	factory             sessionFactory
	probe               probeFunc
	closed              bool
	directCooldownUntil time.Time
	v6Cooldown          map[string]time.Time
}

// NewPool loads (or registers, non-interactively) the WARP profile at
// configPath and creates the first session eagerly.
func NewPool(ctx context.Context, configPath string) (*Pool, error) {
	idn, err := loadOrRegisterIdentity(configPath)
	if err != nil {
		return nil, err
	}
	cert, err := api.GenerateCert(idn.priv, &idn.priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("generate cert: %w", err)
	}
	tlsCfg, err := api.PrepareTlsConfig(idn.priv, idn.peer, cert, api.L4ConnectSNI, false)
	if err != nil {
		return nil, fmt.Errorf("prepare TLS: %w", err)
	}
	eps := buildEndpoints(idn.cfg)
	if envUp := strings.TrimSpace(os.Getenv("OPENCODE_WARP_UPSTREAMS")); envUp != "" {
		for _, u := range strings.Split(envUp, ",") {
			if u = strings.TrimSpace(u); u != "" {
				eps = append(eps, endpoint{upstream: u, label: redactProxyLabel(u), transport: "upstream-http"})
			}
		}
	}
	eps = append(eps, endpoint{direct: true, label: "direct", transport: "direct"})
	if len(eps) == 0 {
		return nil, fmt.Errorf("no usable endpoints in profile")
	}
	pool := newPoolWithFactory(eps, realFactory(tlsCfg), probeEgress)
	pool.createMu.Lock()
	sess, err := pool.createSessionLocked(ctx)
	pool.createMu.Unlock()
	if err != nil {
		return nil, err
	}
	pool.mu.Lock()
	pool.current = sess
	pool.mu.Unlock()
	return pool, nil
}

func newPoolWithFactory(eps []endpoint, factory sessionFactory, probe probeFunc) *Pool {
	return &Pool{endpoints: eps, factory: factory, probe: probe}
}

func realFactory(tlsCfg *tls.Config) sessionFactory {
	qcfg := &quic.Config{
		EnableDatagrams:                false,
		KeepAlivePeriod:                30 * time.Second,
		InitialConnectionReceiveWindow: 10_000_000,
		MaxConnectionReceiveWindow:     10_000_000,
		InitialStreamReceiveWindow:     1_000_000,
		MaxStreamReceiveWindow:         1_000_000,
		MaxIncomingStreams:             100,
		MaxIncomingUniStreams:          100,
	}
	return func(ctx context.Context, ep endpoint) (sessionDialer, error) {
		if ep.direct {
			return directDialer{}, nil
		}
		if ep.upstream != "" {
			return newHTTPUpstreamDialer(ep.upstream)
		}
		// ResolveLocally with the OS resolver matches stock usque l4-http-proxy
		// defaults; hostname targets are resolved locally before CONNECT.
		return api.NewL4Proxy(api.L4ProxyConfig{
			TLSConfig:      tlsCfg,
			QUICConfig:     qcfg,
			Endpoint:       ep.udp,
			DNSResolver:    &api.TunnelDNSResolver{UseOSResolver: true, PreferIPv6: true},
			ResolveLocally: true,
		})
	}
}

// createSessionLocked creates a session on the next endpoint in cycle, probes
// its egress (best effort), and appends it to the pool. Caller holds createMu;
// the new session is NOT made current here.
func (p *Pool) createSessionLocked(ctx context.Context) (*sessionState, error) {
	p.mu.Lock()
	var ep endpoint
	now := time.Now()
	for range len(p.endpoints) {
		cand := p.endpoints[p.epIdx%len(p.endpoints)]
		p.epIdx++
		ep = cand
		if !cand.direct || !now.Before(p.directCooldownUntil) {
			break
		}
	}
	p.mu.Unlock()

	dialer, err := p.factory(ctx, ep)
	if err != nil {
		return nil, fmt.Errorf("create session on %s: %w", ep.label, err)
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	v4, v6, colo := p.probe(pctx, dialer)
	cancel()

	p.mu.Lock()
	if p.closed {
		// Pool closed while the session was being created: do not store it.
		p.mu.Unlock()
		_ = dialer.Close()
		return nil, errClosed
	}
	transport := ep.transport
	if transport == "" {
		transport = "masque-l4"
	}
	p.nextID++
	st := &sessionState{
		info: SessionInfo{
			ID: p.nextID, Endpoint: ep.label, Transport: transport,
			EgressV4: v4, EgressV6: v6, Colo: colo, Active: true,
		},
		dialer: dialer,
	}
	p.sessions = append(p.sessions, st)
	p.mu.Unlock()
	return st, nil
}

// usable reports whether s can serve new acquisitions.
func usable(s *sessionState) bool {
	return s != nil && !s.done.Load() && !s.draining.Load()
}

// acquireSession selects the current session, validates it, and reserves a
// reference in one critical section: Rotate can never observe refs == 0 for a
// session it is about to drain while an Acquire is between selection and use.
// The caller must release the returned session.
func (p *Pool) acquireSession(ctx context.Context) (*sessionState, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errClosed
	}
	if cur := p.current; usable(cur) {
		cur.refs.Add(1)
		p.mu.Unlock()
		return cur, nil
	}
	p.mu.Unlock()

	p.createMu.Lock()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		p.createMu.Unlock()
		return nil, errClosed
	}
	if cur := p.current; usable(cur) {
		cur.refs.Add(1)
		p.mu.Unlock()
		p.createMu.Unlock()
		return cur, nil
	}
	p.mu.Unlock()

	sess, err := p.createSessionLocked(ctx)
	if err != nil {
		p.createMu.Unlock()
		return nil, err
	}
	p.mu.Lock()
	if p.closed {
		// Close raced with creation: discard instead of storing or returning.
		p.mu.Unlock()
		p.createMu.Unlock()
		p.closeSession(sess)
		return nil, errClosed
	}
	p.current = sess
	sess.refs.Add(1)
	p.mu.Unlock()
	p.createMu.Unlock()
	return sess, nil
}

// Acquire binds the caller to the current session. The returned DialFunc is
// pinned to that session across later rotations, except that a failed dial
// (stale session after sleep/Wi-Fi switch) makes one recovery attempt: it
// rotates once if the bound session is still current, then dials once
// through the new current session. A successful recovery holds a ref on the
// new session until release, which decrements the bound and any recovered
// sessions exactly once. release must be called when the caller no longer
// needs the bound dialer (deferred by the proxy).
func (p *Pool) Acquire(ctx context.Context) (DialFunc, func(), error) {
	sess, err := p.acquireSession(ctx)
	if err != nil {
		return nil, nil, err
	}
	if sess.done.Load() {
		// Close raced with acquisition; the dialer is already closed.
		sess.release(p)
		return nil, nil, errClosed
	}
	var once sync.Once
	var recMu sync.Mutex
	var recovered []*sessionState
	var bindingReleased bool
	release := func() {
		once.Do(func() {
			recMu.Lock()
			rec := recovered
			recovered = nil
			bindingReleased = true
			recMu.Unlock()
			sess.release(p)
			for _, s := range rec {
				s.release(p)
			}
		})
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch network {
		case "", "tcp", "tcp4", "tcp6":
		default:
			return nil, fmt.Errorf("unsupported network %q", network)
		}
		conn, err := sess.dialTracked(ctx, addr)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errClosed) {
			return nil, err
		}
		// One recovery attempt per call, serialized for this DialFunc so
		// concurrent callers share a single rotate decision. No pool locks
		// are held across Rotate or the retry dial. If another goroutine
		// already rotated (bound session no longer current), skip Rotate
		// and dial the new current session directly.
		recMu.Lock()
		defer recMu.Unlock()
		if bindingReleased {
			return nil, err
		}
		p.mu.Lock()
		closed := p.closed
		stillCurrent := p.current == sess
		p.mu.Unlock()
		if closed {
			return nil, err
		}
		if stillCurrent {
			if _, rerr := p.Rotate(ctx); rerr != nil {
				return nil, err
			}
		}
		if ctx.Err() != nil {
			return nil, err
		}
		next, aerr := p.acquireSession(ctx)
		if aerr != nil {
			return nil, err
		}
		conn, derr := next.dialTracked(ctx, addr)
		if derr != nil {
			next.release(p)
			return nil, err
		}
		if bindingReleased {
			next.release(p)
			_ = conn.Close()
			return nil, errClosed
		}
		recovered = append(recovered, next)
		return conn, nil
	}
	return dial, release, nil
}

func (s *sessionState) release(p *Pool) {
	if s.refs.Add(-1) == 0 && s.draining.Load() {
		p.closeSession(s)
	}
}

// Rotate opens a new session on the next endpoint(s) until egress verifiably
// changes (or attempts run out — best effort session is kept). The previous
// session drains: it stays open while it has bound conns, then closes.
func (p *Pool) Rotate(ctx context.Context) (SessionInfo, error) {
	p.createMu.Lock()
	defer p.createMu.Unlock()

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return SessionInfo{}, errClosed
	}
	prev := p.current
	now := time.Now()
	if prev != nil && prev.info.Transport == "direct" {
		p.directCooldownUntil = now.Add(2 * time.Minute)
	}
	if prev != nil && prev.info.EgressV6 != "" {
		if p.v6Cooldown == nil {
			p.v6Cooldown = make(map[string]time.Time)
		}
		p.v6Cooldown[v6Prefix32(prev.info.EgressV6)] = now.Add(60 * time.Second)
	}
	p.mu.Unlock()

	attempts := 2 * len(p.endpoints)
	if attempts < 2 {
		attempts = 2
	}
	var cand *sessionState
	for i := range attempts {
		if err := ctx.Err(); err != nil {
			return SessionInfo{}, err
		}
		c, err := p.createSessionLocked(ctx)
		if err != nil {
			return SessionInfo{}, err
		}
		cand = c
		if prev == nil {
			break
		}
		if !egressKnown(c.info) {
			if i == attempts-1 {
				break // accept unverified as last resort
			}
			p.closeSession(c)
			continue
		}
		if egressDiffers(prev.info, c.info) {
			if i == attempts-1 || !p.isV6CooledDown(c.info.EgressV6) {
				break
			}
		}
		if i == attempts-1 {
			break
		}
		p.closeSession(c) // same egress: discard, try next endpoint/session
	}

	p.mu.Lock()
	if p.closed {
		// Close raced with rotation: discard the candidate instead of storing it.
		p.mu.Unlock()
		p.closeSession(cand)
		return SessionInfo{}, errClosed
	}
	old := p.current
	p.current = cand
	closeOld := false
	if old != nil && old != cand {
		// Mark draining and decide whether to close in the same critical
		// section Acquire uses to select and reference sessions.
		old.draining.Store(true)
		closeOld = old.refs.Load() == 0
	}
	p.mu.Unlock()
	if old != nil && old != cand {
		// Sever existing keep-alive tunnels (e.g. Bun HTTP/2 pools) pinned
		// to the retired session so retries immediately open fresh tunnels
		// on the new egress instead of reusing the rate-limited IP.
		old.closeConns()
	}
	if closeOld {
		p.closeSession(old)
	}
	info := cand.info
	info.Active = true
	info.ActiveConns = cand.refs.Load()
	return info, nil
}

// Status snapshots all live (not yet closed) sessions, oldest first.
func (p *Pool) Status() []SessionInfo {
	p.mu.Lock()
	cur := p.current
	states := append([]*sessionState(nil), p.sessions...)
	p.mu.Unlock()

	sort.Slice(states, func(i, j int) bool { return states[i].info.ID < states[j].info.ID })
	out := make([]SessionInfo, 0, len(states))
	for _, s := range states {
		if s.done.Load() {
			continue
		}
		info := s.info
		info.Active = s == cur && !s.draining.Load()
		info.ActiveConns = s.refs.Load()
		out = append(out, info)
	}
	return out
}

// Close closes every session and rejects future Acquire/Rotate calls. Idempotent.
func (p *Pool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	all := append([]*sessionState(nil), p.sessions...)
	p.sessions = nil
	p.current = nil
	p.mu.Unlock()

	var firstErr error
	for _, s := range all {
		if err := p.dialerClose(s); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (p *Pool) dialerClose(s *sessionState) error {
	if !s.done.CompareAndSwap(false, true) {
		return nil
	}
	s.closeConns()
	return s.dialer.Close()
}

func (p *Pool) closeSession(s *sessionState) {
	if err := p.dialerClose(s); err != nil {
		_ = err
	}
	p.mu.Lock()
	for i, x := range p.sessions {
		if x == s {
			p.sessions = append(p.sessions[:i], p.sessions[i+1:]...)
			break
		}
	}
	if p.current == s {
		p.current = nil
	}
	p.mu.Unlock()
}

func egressKnown(i SessionInfo) bool {
	return i.EgressV4 != "" || i.EgressV6 != "" || i.Colo != ""
}

// egressDiffers reports whether any comparable egress field changed.
// IPv6 is compared at /64 granularity (the quota block granularity).
func egressDiffers(a, b SessionInfo) bool {
	aHasIP := a.EgressV4 != "" || a.EgressV6 != ""
	bHasIP := b.EgressV4 != "" || b.EgressV6 != ""
	if aHasIP && bHasIP && ((a.EgressV4 != "") != (b.EgressV4 != "") || (a.EgressV6 != "") != (b.EgressV6 != "")) {
		return true
	}
	if a.EgressV4 != "" && b.EgressV4 != "" && a.EgressV4 != b.EgressV4 {
		return true
	}
	if a.Colo != "" && b.Colo != "" && a.Colo != b.Colo {
		return true
	}
	if a.EgressV6 != "" && b.EgressV6 != "" && v6Prefix64(a.EgressV6) != v6Prefix64(b.EgressV6) {
		return true
	}
	return false
}

func (p *Pool) isV6CooledDown(v6 string) bool {
	if v6 == "" {
		return false
	}
	p.mu.Lock()
	until, ok := p.v6Cooldown[v6Prefix32(v6)]
	p.mu.Unlock()
	return ok && time.Now().Before(until)
}

func v6Prefix32(s string) string {
	ip := net.ParseIP(s)
	if ip == nil {
		return s
	}
	b := ip.To16()
	if len(b) < 4 {
		return s
	}
	return hex.EncodeToString(b[:4])
}

func v6Prefix64(s string) string {
	ip := net.ParseIP(s)
	if ip == nil {
		return s
	}
	b := ip.To16()
	if len(b) < 8 {
		return s
	}
	return hex.EncodeToString(b[:8])
}

// probeEgress fetches /cdn-cgi/trace through the session dialer (plain HTTP
// to www.cloudflare.com:80 is served by Cloudflare and avoids inner TLS).
// Failures return empty fields — egress is best-effort verified.
func probeEgress(ctx context.Context, d sessionDialer) (v4, v6, colo string) {
	conn, err := d.DialContext(ctx, "www.cloudflare.com:80")
	if err != nil {
		return "", "", ""
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.WriteString(conn, "GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nUser-Agent: opencode-warp\r\nConnection: close\r\n\r\n"); err != nil {
		return "", "", ""
	}
	b, _ := io.ReadAll(io.LimitReader(conn, 8192))
	return parseTrace(string(b))
}

func parseTrace(body string) (v4, v6, colo string) {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ip="):
			ip := strings.TrimPrefix(line, "ip=")
			if strings.Contains(ip, ":") {
				v6 = ip
			} else {
				v4 = ip
			}
		case strings.HasPrefix(line, "colo="):
			colo = strings.TrimPrefix(line, "colo=")
		}
	}
	return v4, v6, colo
}

type directDialer struct{}

func (directDialer) DialContext(ctx context.Context, target string) (net.Conn, error) {
	d := net.Dialer{Timeout: 15 * time.Second}
	return d.DialContext(ctx, "tcp", target)
}

func (directDialer) Close() error { return nil }

type httpUpstreamDialer struct {
	proxyAddr string
	auth      string
}

func newHTTPUpstreamDialer(rawURL string) (*httpUpstreamDialer, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid http upstream %q", rawURL)
	}
	addr := u.Host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		port := "80"
		if u.Scheme == "https" {
			port = "443"
		}
		addr = net.JoinHostPort(addr, port)
	}
	var auth string
	if u.User != nil {
		pw, _ := u.User.Password()
		auth = "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pw))
	}
	return &httpUpstreamDialer{proxyAddr: addr, auth: auth}, nil
}

func (d *httpUpstreamDialer) DialContext(ctx context.Context, target string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: 15 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", d.proxyAddr)
	if err != nil {
		return nil, err
	}
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if d.auth != "" {
		req += "Proxy-Authorization: " + d.auth + "\r\n"
	}
	req += "\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream CONNECT %s: %s", target, resp.Status)
	}
	return conn, nil
}

func (*httpUpstreamDialer) Close() error { return nil }

func redactProxyLabel(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "upstream"
	}
	return u.Scheme + "://" + u.Host
}
