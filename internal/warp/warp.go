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
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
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
	State       string
	Reconnects  uint64
	DrainAge    int64
	ID          uint64    `json:"id"`
	Endpoint    string    `json:"endpoint"`
	Transport   string    `json:"transport"`
	EgressV4    string    `json:"egress_v4,omitempty"`
	EgressV6    string    `json:"egress_v6,omitempty"`
	Colo        string    `json:"colo,omitempty"`
	ActiveConns int64     `json:"active_conns"`
	Active      bool      `json:"active"`
	CreatedAt   time.Time `json:"-"`
}

// DialFunc dials a target (host:port) through a pooled session.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type sessionDialer interface {
	DialContext(ctx context.Context, target string) (net.Conn, error)
	Close() error
}

type endpoint struct {
	udp       *net.UDPAddr
	tcp       *net.TCPAddr
	label     string
	transport string
	direct    bool
	upstream  string
	chained   bool
	colo      string
}

type sessionFactory func(ctx context.Context, ep endpoint) (sessionDialer, error)
type probeFunc func(ctx context.Context, d sessionDialer) (v4, v6, colo string)

type sessionState struct {
	info       SessionInfo
	upstream   string
	epColo     string
	dialer     sessionDialer
	refs       atomic.Int64
	lastUsed   atomic.Int64
	draining   atomic.Bool
	drainingAt atomic.Int64
	validating atomic.Bool
	done       atomic.Bool
	connMu     sync.Mutex
	conns      map[*trackedConn]struct{}
}

// retire prevents new registrations. The final lease owns normal cleanup.
func (s *sessionState) retire() {
	s.drainingAt.CompareAndSwap(0, time.Now().UnixNano())
	s.draining.Store(true)
}

type trackedConn struct {
	net.Conn
	sess *sessionState
	key  string
	once sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.sess.untrackConn(c)
	})
	return c.Conn.Close()
}

func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

func (s *sessionState) dialTracked(ctx context.Context, addr string) (net.Conn, error) {
	return s.dialTrackedForKey(ctx, addr, "")
}

func (s *sessionState) dialTrackedForKey(ctx context.Context, addr, key string) (net.Conn, error) {
	conn, err := s.dialer.DialContext(ctx, addr)
	if err != nil {
		return nil, err
	}
	tc := &trackedConn{Conn: conn, sess: s, key: key}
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

func (s *sessionState) hasKey(key string) bool {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	for c := range s.conns {
		if c.key == key {
			return true
		}
	}
	return false
}

func (s *sessionState) closeConns() {
	s.closeConnsForKey("")
}

// closeConnsForKey closes tracked tunnels belonging to key (or all tracked
// tunnels when key is empty) so rotating one session doesn't ECONNRESET
// sibling sessions sharing the draining slot mid-stream.
func (s *sessionState) closeConnsForKey(key string) int {
	s.connMu.Lock()
	if len(s.conns) == 0 {
		s.connMu.Unlock()
		return 0
	}
	var conns []*trackedConn
	if key == "" {
		conns = make([]*trackedConn, 0, len(s.conns))
		for c := range s.conns {
			conns = append(conns, c)
		}
		s.conns = nil
	} else {
		for c := range s.conns {
			if c.key == key {
				conns = append(conns, c)
				delete(s.conns, c)
			}
		}
	}
	s.connMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	return len(conns)
}

func (s *sessionState) closeOnlyUnkeyedConns() {
	s.connMu.Lock()
	if len(s.conns) == 0 {
		s.connMu.Unlock()
		return
	}
	var conns []*trackedConn
	for c := range s.conns {
		if c.key == "" {
			conns = append(conns, c)
			delete(s.conns, c)
		}
	}
	s.connMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *sessionState) unkeyedConnCount() int {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	n := 0
	for c := range s.conns {
		if c.key == "" {
			n++
		}
	}
	return n
}

type bindingEntry struct {
	sess        *sessionState
	lastSeen    time.Time
	keyed       bool
	autoRebound bool
}

// Pool holds a set of WARP sessions behind one stable dial surface.
type rotateFlight struct {
	done          chan struct{}
	waiters       int
	cancel        context.CancelFunc
	debounced     bool
	quotaRecorded bool
	info          SessionInfo
	err           error
}

type Pool struct {
	pendingDials     atomic.Int64
	lastSuccess      atomic.Int64
	dialTimeouts     atomic.Uint64
	maintainSkipped  atomic.Bool
	refreshError     string
	mu               sync.Mutex
	createSem        chan struct{}
	coldCreate       chan struct{}
	sessions         []*sessionState
	active           []*sessionState
	standby          []*sessionState
	bindings         map[string]bindingEntry
	replacedBy       map[uint64]*sessionState
	inflightRotates  map[uint64]*rotateFlight
	nextID           uint64
	epIdx            int
	rrIdx            int
	minActive        int
	maxActive        int
	standbyTarget    int
	maintainFails    int
	bgEnabled        bool
	stopOnce         sync.Once
	stopCh           chan struct{}
	wakeCh           chan struct{}
	ctx              context.Context
	cancel           context.CancelFunc
	endpoints        []endpoint
	chainedEndpoints []endpoint
	chainedIdx       int
	cooldowns        map[string]time.Time
	coloHits         map[string][]time.Time
	upstreamFails    map[string]int
	factory          sessionFactory
	probe            probeFunc
	closed           bool
	tlsCfg           *tls.Config
	masqueTCPEP      *net.TCPAddr
	localColo        string
	upstreamsPath    string
	lastUpstreamsMod time.Time
	curateMu         sync.Mutex
}

func (p *Pool) coolLocked(key string, ttl time.Duration, now time.Time) {
	if key == "" || ttl <= 0 {
		return
	}
	if p.cooldowns == nil {
		p.cooldowns = make(map[string]time.Time)
	}
	p.cooldowns[key] = now.Add(ttl)
}

func (p *Pool) isCooledLocked(key string, now time.Time) bool {
	if key == "" || p.cooldowns == nil {
		return false
	}
	until, ok := p.cooldowns[key]
	if !ok {
		return false
	}
	if !now.Before(until) {
		delete(p.cooldowns, key)
		return false
	}
	return true
}

func (p *Pool) clearCooldownPrefixLocked(prefix string, keep map[string]struct{}) {
	for k := range p.cooldowns {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		raw := strings.TrimPrefix(k, prefix)
		if _, ok := keep[raw]; !ok {
			delete(p.cooldowns, k)
		}
	}
}

const (
	coloQuotaWindow    = 24 * time.Hour
	coloQuotaThreshold = 100
	coloCooldownTTL    = 30 * time.Minute
)

func (p *Pool) recordColoQuotaHitLocked(colo string, now time.Time) {
	if colo == "" {
		return
	}
	if p.coloHits == nil {
		p.coloHits = make(map[string][]time.Time)
	}
	cutoff := now.Add(-coloQuotaWindow)
	hits := p.coloHits[colo]
	keep := 0
	for keep < len(hits) && hits[keep].Before(cutoff) {
		keep++
	}
	if keep > 0 {
		hits = append(hits[:0], hits[keep:]...)
	}
	hits = append(hits, now)
	if len(hits) >= coloQuotaThreshold {
		p.coolLocked("colo:"+colo, coloCooldownTTL, now)
		if len(hits) > coloQuotaThreshold {
			hits = hits[len(hits)-coloQuotaThreshold:]
		}
	}
	p.coloHits[colo] = hits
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
	wrapAutoRefreshClientCert(tlsCfg, idn, cert)
	eps := buildEndpoints(idn.cfg)
	if os.Getenv("OPENCODE_WARP_ALLOW_DIRECT") == "1" {
		eps = append(eps, endpoint{direct: true, label: "direct", transport: "direct"})
	}
	if len(eps) == 0 {
		return nil, fmt.Errorf("no usable endpoints in profile")
	}
	pool := newPoolWithFactory(eps, realFactory(tlsCfg, idn), probeEgress)
	pool.bgEnabled = true
	pool.tlsCfg = tlsCfg
	pool.masqueTCPEP = masqueTCPEndpoint(idn)
	if upPath, err := UpstreamsFilePath(); err == nil {
		pool.upstreamsPath = upPath
		if st, err := os.Stat(upPath); err == nil {
			pool.lastUpstreamsMod = st.ModTime()
		}
	}
	// Seed cached upstreams synchronously so OPENCODE_WARP_PREFER_UPSTREAMS=1
	// starts directly on warp-over-proxy before background re-curation finishes.
	if raw := LoadUpstreamList(pool.upstreamsPath); len(raw) > 0 {
		chained := make([]endpoint, 0, len(raw))
		for _, u := range raw {
			chained = append(chained, endpoint{
				tcp:       pool.masqueTCPEP,
				label:     "warp+" + redactProxyLabel(u),
				transport: "warp-over-proxy",
				upstream:  u,
				chained:   true,
			})
		}
		pool.chainedEndpoints = chained
	}
	if err := pool.lockCreate(ctx); err != nil {
		return nil, err
	}
	sess, err := pool.createSessionLocked(ctx)
	pool.unlockCreate()
	if err != nil {
		return nil, err
	}
	pool.mu.Lock()
	pool.active = []*sessionState{sess}
	pool.mu.Unlock()

	if sess.upstream == "" {
		pool.localColo = sess.info.Colo
	}
	pool.startBackground()
	return pool, nil
}

// NewIdentityTLSConfig loads the WARP profile and prepares its MASQUE TLS config.
func NewIdentityTLSConfig(configPath string) (*tls.Config, string, error) {
	idn, err := loadOrRegisterIdentity(configPath)
	if err != nil {
		return nil, "", err
	}
	cert, err := api.GenerateCert(idn.priv, &idn.priv.PublicKey)
	if err != nil {
		return nil, "", fmt.Errorf("generate cert: %w", err)
	}
	tlsCfg, err := api.PrepareTlsConfig(idn.priv, idn.peer, cert, api.L4ConnectSNI, false)
	if err != nil {
		return nil, "", fmt.Errorf("prepare TLS: %w", err)
	}
	wrapAutoRefreshClientCert(tlsCfg, idn, cert)
	return tlsCfg, masqueTCPEndpoint(idn).String(), nil
}

func wrapAutoRefreshClientCert(tlsCfg *tls.Config, idn *identity, initial [][]byte) {
	if tlsCfg == nil || idn == nil || len(initial) == 0 {
		return
	}
	var notAfter time.Time
	var leaf *x509.Certificate
	if parsed, err := x509.ParseCertificate(initial[0]); err == nil {
		leaf = parsed
		notAfter = parsed.NotAfter
	}
	var mu sync.Mutex
	cur := &tls.Certificate{
		Certificate: initial,
		PrivateKey:  idn.priv,
		Leaf:        leaf,
	}
	tlsCfg.Certificates = nil
	tlsCfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		if cur != nil && !notAfter.IsZero() && time.Until(notAfter) > 2*time.Hour {
			return cur, nil
		}
		der, err := api.GenerateCert(idn.priv, &idn.priv.PublicKey)
		if err != nil {
			if cur != nil {
				return cur, nil
			}
			return nil, err
		}
		var newLeaf *x509.Certificate
		var newNotAfter time.Time
		if len(der) > 0 {
			if parsed, perr := x509.ParseCertificate(der[0]); perr == nil {
				newLeaf = parsed
				newNotAfter = parsed.NotAfter
			}
		}
		cur = &tls.Certificate{
			Certificate: der,
			PrivateKey:  idn.priv,
			Leaf:        newLeaf,
		}
		notAfter = newNotAfter
		return cur, nil
	}
}

func masqueTCPEndpoint(idn *identity) *net.TCPAddr {
	if idn != nil && idn.cfg.EndpointH2V4 != "" {
		if ip := net.ParseIP(idn.cfg.EndpointH2V4); ip != nil {
			return &net.TCPAddr{IP: ip, Port: 443}
		}
	}
	return &net.TCPAddr{IP: net.ParseIP("162.159.198.1"), Port: 443}
}

func reCurateIntervalFromEnv() time.Duration {
	const def = 10 * time.Minute
	if v := strings.TrimSpace(os.Getenv("OPENCODE_WARP_RECURATE_INTERVAL")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= 5*time.Second {
			return d
		}
	}
	return def
}

func (p *Pool) reCurateLoop() {
	if p.upstreamsPath != "" || strings.TrimSpace(os.Getenv("OPENCODE_WARP_UPSTREAMS")) != "" {
		p.reCurateOnce()
	}
	watchTicker := time.NewTicker(15 * time.Second)
	defer watchTicker.Stop()
	periodicTicker := time.NewTicker(reCurateIntervalFromEnv())
	defer periodicTicker.Stop()

	for {
		select {
		case <-p.stopCh:
			return
		case <-watchTicker.C:
			if p.upstreamsPath == "" {
				continue
			}
			st, err := os.Stat(p.upstreamsPath)
			changed := false
			p.curateMu.Lock()
			if err != nil {
				if os.IsNotExist(err) && !p.lastUpstreamsMod.IsZero() {
					p.lastUpstreamsMod = time.Time{}
					changed = true
				}
			} else if !st.ModTime().Equal(p.lastUpstreamsMod) {
				p.lastUpstreamsMod = st.ModTime()
				changed = true
			}
			p.curateMu.Unlock()
			if changed {
				p.reCurateOnce()
			}
		case <-periodicTicker.C:
			p.reCurateOnce()
		}
	}
}

func (p *Pool) setRefreshError(msg string) { p.mu.Lock(); p.refreshError = msg; p.mu.Unlock() }

func (p *Pool) reCurateOnce() {
	if p.tlsCfg == nil || p.masqueTCPEP == nil {
		return
	}
	if !p.curateMu.TryLock() {
		return
	}
	defer p.curateMu.Unlock()

	select {
	case <-p.stopCh:
		return
	default:
	}

	if p.upstreamsPath != "" {
		if st, err := os.Stat(p.upstreamsPath); err == nil {
			p.lastUpstreamsMod = st.ModTime()
		} else if os.IsNotExist(err) {
			p.lastUpstreamsMod = time.Time{}
		}
	}

	raw, fileOnly, snapshot, readErr := loadUpstreamSnapshot(p.upstreamsPath)
	if readErr != nil {
		p.setRefreshError(readErr.Error())
		return
	}
	p.setRefreshError("")
	if len(raw) == 0 {
		p.mu.Lock()
		if !p.closed {
			p.chainedEndpoints = nil
			p.chainedIdx = 0
			p.clearCooldownPrefixLocked("up:", nil)
			p.clearCooldownPrefixLocked("dead:", nil)
			p.upstreamFails = nil
		}
		p.mu.Unlock()
		return
	}

	ctx, cancel := context.WithTimeout(p.poolCtx(), 30*time.Second)
	defer cancel()

	p.mu.Lock()
	localColo := p.localColo
	p.mu.Unlock()

	verified := FilterUpstreams(ctx, raw, FilterOptions{
		LocalColo:    localColo,
		TLSConfig:    p.tlsCfg,
		MasqueTarget: p.masqueTCPEP.String(),
	})
	if p.poolCtx().Err() != nil {
		return
	}
	if len(verified) == 0 {
		p.setRefreshError("no upstream passed validation")
		return
	}

	partial := ctx.Err() != nil
	chained := make([]endpoint, 0, len(verified))
	keep := make(map[string]struct{}, len(verified))
	for _, u := range verified {
		keep[u.RawURL] = struct{}{}
		chained = append(chained, endpoint{
			tcp:       p.masqueTCPEP,
			label:     fmt.Sprintf("warp+%s(%s)", u.Label, u.Colo),
			transport: "warp-over-proxy",
			upstream:  u.RawURL,
			chained:   true,
			colo:      u.Colo,
		})
	}
	p.mu.Lock()
	if !p.closed {
		if partial {
			for _, old := range p.chainedEndpoints {
				if _, ok := keep[old.upstream]; !ok {
					keep[old.upstream] = struct{}{}
					chained = append(chained, old)
				}
			}
		}
		p.chainedEndpoints = chained
		p.chainedIdx = 0
		p.clearCooldownPrefixLocked("up:", keep)
		p.clearCooldownPrefixLocked("dead:", keep)
		for _, u := range verified {
			// Freshly verified proxies proved reachable; clear reachability
			// quarantines (and quarantine-originated up: backoffs) while
			// preserving genuine 429 up: cooldowns on non-quarantined proxies.
			if _, wasDead := p.cooldowns["dead:"+u.RawURL]; wasDead {
				delete(p.cooldowns, "dead:"+u.RawURL)
				delete(p.cooldowns, "up:"+u.RawURL)
			}
			delete(p.upstreamFails, u.RawURL)
		}
		for k := range p.upstreamFails {
			if _, ok := keep[k]; !ok {
				delete(p.upstreamFails, k)
			}
		}
	}
	p.mu.Unlock()
	p.triggerWake()

	if !partial && os.Getenv("OPENCODE_WARP_AUTO_PRUNE") == "1" && p.upstreamsPath != "" {
		if len(fileOnly) > 0 {
			fileSet := make(map[string]struct{}, len(fileOnly))
			for _, u := range fileOnly {
				fileSet[u] = struct{}{}
			}
			var fileVerified []FilteredUpstream
			for _, v := range verified {
				if _, ok := fileSet[v.RawURL]; ok {
					fileVerified = append(fileVerified, v)
				}
			}
			if len(fileVerified) > 0 {
				if err := pruneUnchanged(p.upstreamsPath, snapshot, fileVerified); err != nil {
					p.setRefreshError(err.Error())
					return
				}
				if st, err := os.Stat(p.upstreamsPath); err == nil {
					p.lastUpstreamsMod = st.ModTime()
				}
			}
		}
	}
}

func newPoolWithFactory(eps []endpoint, factory sessionFactory, probe probeFunc) *Pool {
	minA, maxA := poolBoundsFromEnv()
	standby := 1
	if maxA >= 4 {
		standby = max(2, maxA/2)
	}
	if v := strings.TrimSpace(os.Getenv("OPENCODE_WARP_STANDBY_SIZE")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 16 {
			standby = n
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Pool{
		endpoints:       eps,
		factory:         factory,
		probe:           probe,
		minActive:       minA,
		maxActive:       maxA,
		standbyTarget:   standby,
		bindings:        make(map[string]bindingEntry),
		replacedBy:      make(map[uint64]*sessionState),
		inflightRotates: make(map[uint64]*rotateFlight),
		stopCh:          make(chan struct{}),
		wakeCh:          make(chan struct{}, 1),
		createSem:       make(chan struct{}, 4),
		ctx:             ctx,
		cancel:          cancel,
	}
}

func (p *Pool) lockCreate(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case p.createSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *Pool) tryLockCreate() bool {
	select {
	case p.createSem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (p *Pool) unlockCreate() {
	<-p.createSem
	if p.maintainSkipped.Swap(false) {
		p.triggerWake()
	}
}

func (p *Pool) poolCtx() context.Context {
	if p.ctx != nil {
		return p.ctx
	}
	return context.Background()
}

func poolBoundsFromEnv() (int, int) {
	minA, maxA := 1, 4
	if v := strings.TrimSpace(os.Getenv("OPENCODE_WARP_POOL_SIZE")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 16 {
			maxA = n
			if minA > maxA {
				minA = maxA
			}
		}
	}
	if v := strings.TrimSpace(os.Getenv("OPENCODE_WARP_POOL_MIN")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= maxA {
			minA = n
		}
	}
	return minA, maxA
}

func (p *Pool) startBackground() {
	p.triggerWake()
	go p.maintenanceLoop()
	if !UpstreamsDisabled() && (p.upstreamsPath != "" || strings.TrimSpace(os.Getenv("OPENCODE_WARP_UPSTREAMS")) != "") {
		go p.reCurateLoop()
	}
}

func (p *Pool) triggerWake() {
	if !p.bgEnabled || p.wakeCh == nil {
		return
	}
	select {
	case p.wakeCh <- struct{}{}:
	default:
	}
}

func wakeDetected(last, now time.Time) bool {
	const threshold = 90 * time.Second
	return now.Sub(last) > threshold || now.Round(0).Sub(last.Round(0)) > threshold
}

func (p *Pool) maintenanceLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	lastTick := time.Now()
	for {
		now := time.Now()
		if wakeDetected(lastTick, now) {
			p.handleWake()
		}
		lastTick = now
		p.maintainOnce()
		select {
		case <-p.stopCh:
			return
		case <-p.wakeCh:
		case <-ticker.C:
		}
	}
}

// handleWake flushes pre-sleep standby tunnels and triggers upstream re-curation
// so sessions recover cleanly after OS sleep/wake or prolonged suspension.
func (p *Pool) handleWake() {
	var toClose []*sessionState
	p.mu.Lock()
	if !p.closed {
		for _, sb := range p.standby {
			sb.retire()
			toClose = append(toClose, sb)
		}
		p.standby = nil
		var kept []*sessionState
		for _, s := range p.active {
			if s.refs.Load() == 0 {
				s.retire()
				toClose = append(toClose, s)
			} else {
				kept = append(kept, s)
				if p.bgEnabled && s.validating.CompareAndSwap(false, true) {
					s.refs.Add(1)
					go p.validateAfterWake(s)
				}
			}
		}
		p.active = kept
	}
	hasUpstreams := p.upstreamsPath != "" || strings.TrimSpace(os.Getenv("OPENCODE_WARP_UPSTREAMS")) != ""
	p.mu.Unlock()

	for _, s := range toClose {
		p.closeSession(s)
	}
	if hasUpstreams && !UpstreamsDisabled() {
		go p.reCurateOnce()
	}
}

func (p *Pool) validateAfterWake(s *sessionState) {
	defer s.release(p)
	defer s.validating.Store(false)
	ctx, cancel := context.WithTimeout(p.poolCtx(), 8*time.Second)
	defer cancel()
	v4, v6, _ := p.probe(ctx, s.dialer)
	if v4 != "" || v6 != "" || p.poolCtx().Err() != nil {
		return
	}
	// A failed validation makes the route suspect. Drain existing streams normally.
	p.mu.Lock()
	for i, a := range p.active {
		if a == s {
			s.retire()
			p.active = append(p.active[:i], p.active[i+1:]...)
			break
		}
	}
	p.mu.Unlock()
	p.triggerWake()
}

func (p *Pool) maintainOnce() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	// Scale down excess idle slots above minActive after 5 minutes unused,
	// evict unhealthy or dropped-upstream active slots, and sweep stale,
	// cooled-down, or superseded standby slots.
	var toDrain []*sessionState
	var failed []*sessionState
	now := time.Now()

	var chainedSet map[string]struct{}
	if len(p.chainedEndpoints) > 0 {
		chainedSet = make(map[string]struct{}, len(p.chainedEndpoints))
		for _, ep := range p.chainedEndpoints {
			chainedSet[ep.upstream] = struct{}{}
		}
	}

	if len(p.active) > 0 {
		var kept []*sessionState
		for _, s := range p.active {
			if !usable(s) {
				if rc, ok := s.dialer.(interface{ Reconnecting() bool }); ok && rc.Reconnecting() && s.refs.Load() > 0 && !s.draining.Load() {
					kept = append(kept, s)
					continue
				}
				s.retire()
				if s.refs.Load() == 0 {
					toDrain = append(toDrain, s)
				} else {
					failed = append(failed, s)
				}
				continue
			}
			droppedUpstream := false
			if s.upstream != "" && len(chainedSet) > 0 {
				_, ok := chainedSet[s.upstream]
				droppedUpstream = !ok
			}
			if droppedUpstream && s.refs.Load() == 0 {
				s.retire()
				toDrain = append(toDrain, s)
				continue
			}
			kept = append(kept, s)
		}
		p.active = kept
	}

	if len(p.active) > p.minActive {
		var kept []*sessionState
		for _, s := range p.active {
			if len(kept) >= p.minActive && s.refs.Load() == 0 && !s.info.CreatedAt.IsZero() && now.Sub(s.info.CreatedAt) > 5*time.Minute && now.Sub(time.Unix(0, s.lastUsed.Load())) > 5*time.Minute {
				toDrain = append(toDrain, s)
			} else {
				kept = append(kept, s)
			}
		}
		if len(toDrain) > 0 || len(kept) != len(p.active) {
			p.active = kept
			for _, d := range toDrain {
				d.retire()
			}
		}
	}
	var toCloseStandby []*sessionState
	if len(p.standby) > 0 {
		hasUsableChained := p.localV6ExhaustedLocked() && p.hasUsableChainedLocked(now)
		keptStandby := p.standby[:0]
		for _, sb := range p.standby {
			stale := !sb.info.CreatedAt.IsZero() && now.Sub(sb.info.CreatedAt) > 10*time.Minute
			superseded := sb.upstream == "" && hasUsableChained
			droppedUpstream := false
			if sb.upstream != "" && len(chainedSet) > 0 {
				_, ok := chainedSet[sb.upstream]
				droppedUpstream = !ok
			}
			if !usable(sb) || stale || p.isSessionCooledLocked(sb, now) || superseded || droppedUpstream {
				sb.retire()
				toCloseStandby = append(toCloseStandby, sb)
				continue
			}
			keptStandby = append(keptStandby, sb)
		}
		p.standby = keptStandby
	}
	// Proactively rotate at most one stale idle active slot (>30m old, >10m idle)
	// when a healthy standby slot is ready to take its place seamlessly.
	if len(p.standby) > 0 {
		for i, s := range p.active {
			if s.refs.Load() == 0 && !s.info.CreatedAt.IsZero() && now.Sub(s.info.CreatedAt) > 30*time.Minute && now.Sub(time.Unix(0, s.lastUsed.Load())) > 10*time.Minute {
				if sb := p.popStandbyWithModeLocked(s, false); sb != nil {
					s.retire()
					p.active[i] = sb
					for k, b := range p.bindings {
						if b.sess == s {
							p.bindings[k] = bindingEntry{sess: sb, lastSeen: now, keyed: b.keyed, autoRebound: true}
						}
					}
					p.replacedBy[s.info.ID] = sb
					toDrain = append(toDrain, s)
					break
				}
			}
		}
	}

	// Reap retired sessions pinned open indefinitely by idle keep-alive sockets.
	for _, s := range p.sessions {
		if !s.draining.Load() || s.done.Load() {
			continue
		}
		since := s.drainingAt.Load()
		if since == 0 {
			continue
		}
		drainAge := now.Sub(time.Unix(0, since))
		idleAge := now.Sub(time.Unix(0, s.lastUsed.Load()))
		if drainAge > 5*time.Minute || (drainAge > 3*time.Minute && idleAge > time.Minute) {
			toDrain = append(toDrain, s)
		}
	}

	usableActive := 0
	for _, s := range p.active {
		if usable(s) {
			usableActive++
		}
	}
	needActive := usableActive < p.minActive
	needStandby := len(p.standby) < p.standbyTarget && p.maxActive > 1
	p.mu.Unlock()

	for _, s := range failed {
		s.closeConns()
	}
	for _, d := range toDrain {
		d.closeConns()
		p.closeSession(d)
	}
	for _, sb := range toCloseStandby {
		p.closeSession(sb)
	}

	if !needActive && !needStandby {
		return
	}
	wantChainedStandby := false
	if !needActive && needStandby && !UpstreamsDisabled() {
		p.mu.Lock()
		if len(p.chainedEndpoints) > 0 {
			hasChainedStandby := false
			for _, sb := range p.standby {
				if sb.upstream != "" {
					hasChainedStandby = true
					break
				}
			}
			// Pre-warm at least one multi-colo chained standby once at least one
			// local slot exists so 429 bursts promote a clean non-local colo in <1ms.
			if !hasChainedStandby && len(p.active) > 0 {
				wantChainedStandby = true
			}
		}
		p.mu.Unlock()
	}
	ctx, cancel := context.WithTimeout(p.poolCtx(), 20*time.Second)
	defer cancel()
	if !p.tryLockCreate() {
		p.maintainSkipped.Store(true)
		if !p.tryLockCreate() {
			return
		}
		p.maintainSkipped.Store(false)
	}
	sess, err := p.createSessionWithModeLocked(ctx, wantChainedStandby)
	p.unlockCreate()
	if err != nil {
		if p.bgEnabled && p.poolCtx().Err() == nil {
			p.mu.Lock()
			p.maintainFails++
			fails := p.maintainFails
			p.mu.Unlock()
			delay := min(2*time.Second<<min(fails-1, 4), 30*time.Second)
			time.AfterFunc(delay, p.triggerWake)
		}
		return
	}
	p.mu.Lock()
	p.maintainFails = 0
	if p.closed {
		p.mu.Unlock()
		p.closeSession(sess)
		return
	}
	usableActiveNow := 0
	for _, s := range p.active {
		if usable(s) {
			usableActiveNow++
		}
	}
	if usableActiveNow < p.minActive && len(p.active) < p.maxActive {
		p.active = append(p.active, sess)
		p.mu.Unlock()
		p.triggerWake()
		return
	}
	if len(p.standby) < p.standbyTarget {
		p.standby = append(p.standby, sess)
		p.mu.Unlock()
		p.triggerWake()
		return
	}
	p.mu.Unlock()
	p.closeSession(sess)
}

type dnsCacheEntry struct {
	ip        net.IP
	expiresAt time.Time
}

type dnsFlight struct {
	done chan struct{}
	ip   net.IP
	err  error
}

type cachedDNSResolver struct {
	base api.DNSResolver
	ttl  time.Duration

	mu       sync.Mutex
	entries  map[string]dnsCacheEntry
	inflight map[string]*dnsFlight
}

func newCachedDNSResolver(base api.DNSResolver, ttl time.Duration) *cachedDNSResolver {
	return &cachedDNSResolver{
		base:     base,
		ttl:      ttl,
		entries:  make(map[string]dnsCacheEntry),
		inflight: make(map[string]*dnsFlight),
	}
}

func (c *cachedDNSResolver) Resolve(ctx context.Context, name string) (net.IP, error) {
	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	now := time.Now()
	c.mu.Lock()
	if ent, ok := c.entries[key]; ok && now.Before(ent.expiresAt) {
		c.mu.Unlock()
		return ent.ip, nil
	}
	if f := c.inflight[key]; f != nil {
		c.mu.Unlock()
		select {
		case <-f.done:
			return f.ip, f.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f := &dnsFlight{done: make(chan struct{})}
	c.inflight[key] = f
	c.mu.Unlock()

	go func() {
		qctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		ip, err := c.base.Resolve(qctx, name)
		cancel()
		f.ip, f.err = ip, err
		c.mu.Lock()
		delete(c.inflight, key)
		if err == nil && ip != nil {
			if len(c.entries) >= 512 {
				nowDone := time.Now()
				for k, e := range c.entries {
					if !nowDone.Before(e.expiresAt) {
						delete(c.entries, k)
					}
				}
			}
			c.entries[key] = dnsCacheEntry{ip: ip, expiresAt: time.Now().Add(c.ttl)}
		}
		close(f.done)
		c.mu.Unlock()
	}()

	select {
	case <-f.done:
		return f.ip, f.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func realFactory(tlsCfg *tls.Config, idn *identity) sessionFactory {
	qcfg := &quic.Config{
		EnableDatagrams:                false,
		HandshakeIdleTimeout:           6 * time.Second,
		MaxIdleTimeout:                 20 * time.Second,
		KeepAlivePeriod:                10 * time.Second,
		InitialConnectionReceiveWindow: 10_000_000,
		MaxConnectionReceiveWindow:     10_000_000,
		InitialStreamReceiveWindow:     1_000_000,
		MaxStreamReceiveWindow:         1_000_000,
		MaxIncomingStreams:             100,
		MaxIncomingUniStreams:          100,
	}
	dnsResolver := newCachedDNSResolver(&api.TunnelDNSResolver{
		DNSAddrs: []netip.Addr{
			netip.MustParseAddr("1.1.1.1"),
			netip.MustParseAddr("1.0.0.1"),
		},
		Timeout:    1500 * time.Millisecond,
		PreferIPv6: true,
	}, 45*time.Second)
	return func(ctx context.Context, ep endpoint) (sessionDialer, error) {
		if ep.direct {
			return directDialer{}, nil
		}
		if ep.upstream != "" && ep.chained {
			return newChainedWarpDialer(ctx, tlsCfg, idn, ep.tcp, ep.upstream)
		}
		if ep.upstream != "" {
			dialTCP, _, err := parseUpstreamTCPDialer(ep.upstream)
			if err != nil {
				return nil, err
			}
			return tcpSessionDialer{dialTCP}, nil
		}
		// Query public DNS with PreferIPv6 (cached with 45s TTL + singleflight)
		// so IPv4-only hosts get unique IPv6 /64 egresses without per-CONNECT UDP storms.
		return api.NewL4Proxy(api.L4ProxyConfig{
			TLSConfig:      tlsCfg,
			QUICConfig:     qcfg,
			Endpoint:       ep.udp,
			DNSResolver:    dnsResolver,
			ResolveLocally: true,
		})
	}
}

func (p *Pool) activeV6CooldownsLocked(now time.Time) int {
	activeCool := 0
	for k, until := range p.cooldowns {
		if !strings.HasPrefix(k, "v6:") {
			continue
		}
		if !now.Before(until) {
			delete(p.cooldowns, k)
			continue
		}
		activeCool++
	}
	return activeCool
}

func (p *Pool) activeLocalV6CooldownsLocked(now time.Time) int {
	n := 0
	for k, until := range p.cooldowns {
		if !strings.HasPrefix(k, "localv6:") {
			continue
		}
		if now.Before(until) {
			n++
		} else {
			delete(p.cooldowns, k)
		}
	}
	return n
}

func (p *Pool) localV6ExhaustedLocked() bool {
	if os.Getenv("OPENCODE_WARP_PREFER_UPSTREAMS") == "1" && !UpstreamsDisabled() {
		return len(p.chainedEndpoints) > 0
	}
	activeLocal := p.activeLocalV6CooldownsLocked(time.Now())
	if len(p.chainedEndpoints) > 0 && !UpstreamsDisabled() {
		return activeLocal >= 2
	}
	return activeLocal >= 4
}

func (p *Pool) activeV632CooldownsLocked(now time.Time) int {
	n := 0
	for k, until := range p.cooldowns {
		if !strings.HasPrefix(k, "v6_32:") {
			continue
		}
		if now.Before(until) {
			n++
		} else {
			delete(p.cooldowns, k)
		}
	}
	return n
}

func (p *Pool) hasUsableChainedLocked(now time.Time) bool {
	savedIdx := p.chainedIdx
	_, ok := p.pickChainedEndpointLocked(now)
	p.chainedIdx = savedIdx
	return ok
}

func (p *Pool) pickChainedEndpointLocked(now time.Time) (endpoint, bool) {
	if UpstreamsDisabled() {
		return endpoint{}, false
	}
	n := len(p.chainedEndpoints)
	if n == 0 {
		return endpoint{}, false
	}
	activeColos := make(map[string]bool, (len(p.active)+len(p.standby))*2)
	activeUpstreams := make(map[string]bool, len(p.active)+len(p.standby))
	for _, s := range p.active {
		if s.info.Colo != "" {
			activeColos[s.info.Colo] = true
		}
		if s.epColo != "" {
			activeColos[s.epColo] = true
		}
		if s.upstream != "" {
			activeUpstreams[s.upstream] = true
		}
	}
	for _, s := range p.standby {
		if s.info.Colo != "" {
			activeColos[s.info.Colo] = true
		}
		if s.epColo != "" {
			activeColos[s.epColo] = true
		}
		if s.upstream != "" {
			activeUpstreams[s.upstream] = true
		}
	}
	start := p.chainedIdx
	// Pass 0: non-dead, non-429-cooled upstream, non-cooled colo, not already open in active/standby.
	// Pass 1: non-dead, non-429-cooled upstream, non-cooled colo.
	// Pass 2: non-dead, non-429-cooled upstream.
	for pass := range 3 {
		for off := range n {
			idx := (start + off) % n
			cand := p.chainedEndpoints[idx]
			if p.isCooledLocked("dead:"+cand.upstream, now) {
				continue
			}
			if p.isCooledLocked("up:"+cand.upstream, now) {
				continue
			}
			if pass < 2 && cand.colo != "" && p.isCooledLocked("colo:"+cand.colo, now) {
				continue
			}
			if pass == 0 && (activeUpstreams[cand.upstream] || (cand.colo != "" && activeColos[cand.colo])) {
				continue
			}
			p.chainedIdx = idx + 1
			return cand, true
		}
	}
	// If all non-dead upstreams are currently 429-cooled, fall back to local
	// WARP endpoints unless OPENCODE_WARP_PREFER_UPSTREAMS=1 is set.
	if os.Getenv("OPENCODE_WARP_PREFER_UPSTREAMS") != "1" {
		return endpoint{}, false
	}
	bestIdx := -1
	var bestUntil time.Time
	for off := range n {
		idx := (start + off) % n
		cand := p.chainedEndpoints[idx]
		if p.isCooledLocked("dead:"+cand.upstream, now) {
			continue
		}
		until := p.cooldowns["up:"+cand.upstream]
		if bestIdx == -1 || until.Before(bestUntil) {
			bestIdx = idx
			bestUntil = until
		}
	}
	if bestIdx >= 0 {
		p.chainedIdx = bestIdx + 1
		return p.chainedEndpoints[bestIdx], true
	}
	return endpoint{}, false
}

func (p *Pool) quarantineUpstream(rawURL string) {
	p.quarantineUpstreamErr(rawURL, nil)
}

func (p *Pool) quarantineUpstreamErr(rawURL string, cause error) {
	if rawURL == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.upstreamFails == nil {
		p.upstreamFails = make(map[string]int)
	}
	fails := p.upstreamFails[rawURL] + 1
	// MITM / certificate-spoofing proxies (x509) should be quarantined immediately for 30m.
	if cause != nil && strings.Contains(cause.Error(), "x509:") && fails < 3 {
		fails = 3
	}
	p.upstreamFails[rawURL] = fails
	backoff := 2 * time.Minute
	switch {
	case fails == 2:
		backoff = 10 * time.Minute
	case fails >= 3:
		backoff = 30 * time.Minute
	}
	now := time.Now()
	p.coolLocked("up:"+rawURL, backoff, now)
	p.coolLocked("dead:"+rawURL, backoff, now)
}

func (p *Pool) pickLocalEndpointLocked(now time.Time) endpoint {
	var fallback endpoint
	for range len(p.endpoints) {
		cand := p.endpoints[p.epIdx%len(p.endpoints)]
		p.epIdx++
		if p.isCooledLocked("ep:"+cand.label, now) {
			continue
		}
		if fallback.label == "" {
			fallback = cand
		}
		if cand.direct && p.isCooledLocked("direct", now) {
			continue
		}
		return cand
	}
	if fallback.label != "" {
		return fallback
	}
	if len(p.endpoints) == 0 {
		return endpoint{}
	}
	cand := p.endpoints[p.epIdx%len(p.endpoints)]
	p.epIdx++
	return cand
}

// createSessionLocked creates a session on the next endpoint in cycle, probes
// its egress (best effort), and appends it to the pool. Caller holds createMu;
// the new session is NOT made current here.
func (p *Pool) createSessionLocked(ctx context.Context) (*sessionState, error) {
	return p.createSessionWithModeLocked(ctx, false)
}

func (p *Pool) createSessionWithModeLocked(ctx context.Context, preferChained bool) (*sessionState, error) {
	p.mu.Lock()
	var ep endpoint
	now := time.Now()
	useChained := len(p.chainedEndpoints) > 0 && !UpstreamsDisabled() && (preferChained || p.localV6ExhaustedLocked())
	if useChained {
		if c, ok := p.pickChainedEndpointLocked(now); ok {
			ep = c
		} else {
			useChained = false
		}
	}
	if !useChained {
		ep = p.pickLocalEndpointLocked(now)
	}
	p.mu.Unlock()

	dialer, err := p.factory(ctx, ep)
	if err != nil && useChained {
		type failedChained struct {
			rawURL string
			cause  error
		}
		var failedUpstreams []failedChained
		recordChainedFail := func(u string, cause error) {
			if ctx.Err() != nil || errors.Is(cause, context.Canceled) || errors.Is(cause, errClosed) {
				return
			}
			// MITM/x509 errors are proxy-specific even during network blips: quarantine immediately.
			if cause != nil && strings.Contains(cause.Error(), "x509:") {
				p.quarantineUpstreamErr(u, cause)
				return
			}
			failedUpstreams = append(failedUpstreams, failedChained{rawURL: u, cause: cause})
		}
		recordChainedFail(ep.upstream, err)
		// Try one more non-quarantined chained upstream before falling back to Tier 0.
		p.mu.Lock()
		nextChained, hasNext := p.pickChainedEndpointLocked(time.Now())
		p.mu.Unlock()
		if hasNext && nextChained.upstream != ep.upstream {
			ep = nextChained
			dialer, err = p.factory(ctx, ep)
			if err != nil {
				recordChainedFail(ep.upstream, err)
			}
		}
		if err != nil {
			p.mu.Lock()
			ep = p.pickLocalEndpointLocked(time.Now())
			p.mu.Unlock()
			dialer, err = p.factory(ctx, ep)
		}
		// Only quarantine failed upstreams if another route succeeded (i.e. host network is up).
		if err == nil {
			for _, f := range failedUpstreams {
				p.quarantineUpstreamErr(f.rawURL, f.cause)
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("create session on %s: %w", ep.label, err)
	}
	pctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	v4, v6, colo := p.probe(pctx, dialer)
	cancel()

	if p.bgEnabled && v4 == "" && v6 == "" && colo == "" {
		_ = dialer.Close()
		if ep.upstream != "" && ctx.Err() == nil {
			p.quarantineUpstream(ep.upstream)
		}
		p.mu.Lock()
		if ep.upstream == "" && ctx.Err() == nil {
			coolDur := 15 * time.Second
			if ep.udp != nil && ep.udp.IP != nil && ep.udp.IP.To4() == nil {
				coolDur = 30 * time.Minute
			}
			p.coolLocked("ep:"+ep.label, coolDur, time.Now())
		}
		var nextEP endpoint
		if ep.upstream != "" {
			if c, ok := p.pickChainedEndpointLocked(time.Now()); ok {
				nextEP = c
			}
		}
		if nextEP.label == "" {
			nextEP = p.pickLocalEndpointLocked(time.Now())
		}
		p.mu.Unlock()
		if nextEP.label == "" || nextEP.label == ep.label {
			return nil, fmt.Errorf("endpoint %s probe failed (no egress)", ep.label)
		}
		nd, nerr := p.factory(ctx, nextEP)
		if nerr != nil {
			if nextEP.upstream != "" && ctx.Err() == nil && !errors.Is(nerr, errClosed) && !errors.Is(nerr, context.Canceled) {
				p.quarantineUpstreamErr(nextEP.upstream, nerr)
			}
			return nil, fmt.Errorf("fallback session on %s: %w", nextEP.label, nerr)
		}
		dialer = nd
		ep = nextEP
		pctx2, cancel2 := context.WithTimeout(ctx, 8*time.Second)
		v4, v6, colo = p.probe(pctx2, dialer)
		cancel2()
		if v4 == "" && v6 == "" && colo == "" {
			_ = dialer.Close()
			if ep.upstream != "" && ctx.Err() == nil {
				p.quarantineUpstream(ep.upstream)
			} else if ep.upstream == "" && ctx.Err() == nil {
				coolDur := 15 * time.Second
				if ep.udp != nil && ep.udp.IP != nil && ep.udp.IP.To4() == nil {
					coolDur = 30 * time.Minute
				}
				p.mu.Lock()
				p.coolLocked("ep:"+ep.label, coolDur, time.Now())
				p.mu.Unlock()
			}
			return nil, fmt.Errorf("fallback endpoint %s probe failed (no egress)", ep.label)
		}
	}

	p.mu.Lock()
	if p.closed {
		// Pool closed while the session was being created: do not store it.
		p.mu.Unlock()
		_ = dialer.Close()
		return nil, errClosed
	}
	if ep.upstream == "" && colo != "" && p.localColo == "" {
		p.localColo = colo
	}
	if ep.upstream != "" && (v4 != "" || v6 != "" || colo != "") {
		delete(p.upstreamFails, ep.upstream)
	}
	transport := ep.transport
	if transport == "" {
		transport = "masque-l4"
	}
	p.nextID++
	now = time.Now()
	st := &sessionState{
		info: SessionInfo{
			ID: p.nextID, Endpoint: ep.label, Transport: transport,
			EgressV4: v4, EgressV6: v6, Colo: colo,
			CreatedAt: now,
		},
		upstream: ep.upstream,
		epColo:   ep.colo,
		dialer:   dialer,
	}
	st.lastUsed.Store(now.UnixNano())
	p.sessions = append(p.sessions, st)
	p.mu.Unlock()
	return st, nil
}

// usable reports whether s can serve new acquisitions.
type healthChecker interface {
	Healthy() bool
}

func usable(s *sessionState) bool {
	if s == nil || s.done.Load() || s.draining.Load() {
		return false
	}
	if hc, ok := s.dialer.(healthChecker); ok && !hc.Healthy() {
		return false
	}
	return true
}

func (p *Pool) isActiveLocked(s *sessionState) bool {
	if !usable(s) {
		return false
	}
	for _, a := range p.active {
		if a == s {
			return true
		}
	}
	return false
}

func (p *Pool) isSessionCooledLocked(s *sessionState, now time.Time) bool {
	if s == nil {
		return false
	}
	if s.info.EgressV6 != "" && p.isV6CooledDownLocked(s.info.EgressV6) {
		return true
	}
	if s.info.Transport == "direct" && p.isCooledLocked("direct", now) {
		return true
	}
	if s.upstream != "" && (p.isCooledLocked("up:"+s.upstream, now) || p.isCooledLocked("dead:"+s.upstream, now)) {
		return true
	}
	if s.info.Colo != "" && p.isCooledLocked("colo:"+s.info.Colo, now) {
		return true
	}
	if s.epColo != "" && s.epColo != s.info.Colo && p.isCooledLocked("colo:"+s.epColo, now) {
		return true
	}
	return false
}

func (p *Pool) pickLeastLoadedLocked() *sessionState {
	var best *sessionState
	var bestRefs int64
	var bestCool bool
	n := len(p.active)
	if n == 0 {
		return nil
	}
	now := time.Now()
	start := p.rrIdx % n
	p.rrIdx++
	unhealthySeen := false
	for i := range n {
		s := p.active[(start+i)%n]
		if !usable(s) {
			unhealthySeen = true
			continue
		}
		cool := p.isSessionCooledLocked(s, now)
		refs := s.refs.Load()
		if best == nil || (!cool && bestCool) || (cool == bestCool && refs < bestRefs) {
			best = s
			bestRefs = refs
			bestCool = cool
		}
	}
	if unhealthySeen {
		p.triggerWake()
	}
	return best
}

func (p *Pool) maybeScaleUpLocked(selected *sessionState) {
	if !p.bgEnabled || len(p.active) >= p.maxActive {
		return
	}
	var totalRefs int64
	for _, s := range p.active {
		totalRefs += s.refs.Load()
	}
	needScale := totalRefs >= int64(len(p.active)*2) || (selected != nil && selected.refs.Load() >= 2)
	if !needScale {
		return
	}
	if sb := p.popStandbyLocked(nil); sb != nil {
		sb.lastUsed.Store(time.Now().UnixNano())
		p.active = append(p.active, sb)
	}
	p.triggerWake()
}

func (p *Pool) setBindingLocked(key string, s *sessionState, now time.Time) {
	p.putBindingLocked(key, s, now, false)
}

func (p *Pool) setKeyedBindingLocked(key string, s *sessionState, now time.Time) {
	p.putBindingLocked(key, s, now, true)
}

func (p *Pool) putBindingLocked(key string, s *sessionState, now time.Time, keyed bool) {
	if key == "" || s == nil {
		return
	}
	if len(p.bindings) >= 2048 {
		cutoff := now.Add(-30 * time.Minute)
		for k, b := range p.bindings {
			if !p.isActiveLocked(b.sess) || b.lastSeen.Before(cutoff) {
				delete(p.bindings, k)
			}
		}
		if len(p.bindings) >= 2048 {
			type kv struct {
				k        string
				lastSeen time.Time
			}
			entries := make([]kv, 0, len(p.bindings))
			for k, b := range p.bindings {
				entries = append(entries, kv{k: k, lastSeen: b.lastSeen})
			}
			sort.Slice(entries, func(i, j int) bool {
				return entries[i].lastSeen.Before(entries[j].lastSeen)
			})
			evict := len(entries) - 1536
			for i := 0; i < evict; i++ {
				delete(p.bindings, entries[i].k)
			}
		}
	}
	if prev, ok := p.bindings[key]; ok && prev.keyed {
		keyed = true
	}
	p.bindings[key] = bindingEntry{sess: s, lastSeen: now, keyed: keyed}
}

// acquireSessionFor selects the sticky slot for key (or least-loaded active
// slot), validates it, and reserves a reference in one critical section.
func (p *Pool) acquireSessionFor(ctx context.Context, key string) (*sessionState, error) {
retry:
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errClosed
	}
	now := time.Now()
	var chosen *sessionState
	if key != "" {
		if b, ok := p.bindings[key]; ok && p.isActiveLocked(b.sess) {
			chosen = b.sess
			p.setKeyedBindingLocked(key, chosen, now)
		}
	}
	if chosen == nil {
		chosen = p.pickLeastLoadedLocked()
		if chosen != nil && key != "" {
			p.setKeyedBindingLocked(key, chosen, now)
		}
	}
	if chosen != nil {
		chosen.refs.Add(1)
		chosen.lastUsed.Store(now.UnixNano())
		p.maybeScaleUpLocked(chosen)
		p.mu.Unlock()
		return chosen, nil
	}
	if len(p.active) >= p.maxActive {
		if sb := p.popStandbyLocked(nil); sb != nil {
			evictIdx := -1
			for i, s := range p.active {
				if !usable(s) && s.refs.Load() == 0 {
					evictIdx = i
					break
				}
			}
			if evictIdx < 0 {
				bestRefs := int64(1<<62 - 1)
				for i, s := range p.active {
					if !usable(s) {
						if r := s.refs.Load(); r < bestRefs {
							bestRefs = r
							evictIdx = i
						}
					}
				}
			}
			if evictIdx >= 0 {
				evicted := p.active[evictIdx]
				evicted.retire()
				p.active[evictIdx] = sb
				for k, b := range p.bindings {
					if b.sess == evicted {
						p.bindings[k] = bindingEntry{sess: sb, lastSeen: now, keyed: b.keyed, autoRebound: k != key}
					}
				}
				p.replacedBy[evicted.info.ID] = sb
				if key != "" {
					p.setKeyedBindingLocked(key, sb, now)
				}
				sb.refs.Add(1)
				sb.lastUsed.Store(now.UnixNano())
				closeEvicted := evicted.refs.Load() == 0
				p.triggerWake()
				p.mu.Unlock()
				if closeEvicted {
					go p.closeSession(evicted)
				} else if key != "" {
					evicted.closeConnsForKey(key)
				} else {
					evicted.closeOnlyUnkeyedConns()
				}
				return sb, nil
			}
			p.standby = append(p.standby, sb)
		}
		// No standby ready while all active routes are unavailable (e.g., Reconnecting):
		// retire the least-referenced unavailable slot so we can cold-dial a healthy
		// replacement instead of 502-ing for up to 30s.
		evictIdx := -1
		bestRefs := int64(1<<62 - 1)
		for i, s := range p.active {
			if !usable(s) {
				if r := s.refs.Load(); r < bestRefs {
					bestRefs = r
					evictIdx = i
				}
			}
		}
		if evictIdx < 0 {
			p.mu.Unlock()
			p.triggerWake()
			return nil, fmt.Errorf("no ready sessions")
		}
		evicted := p.active[evictIdx]
		evicted.retire()
		p.active = append(p.active[:evictIdx], p.active[evictIdx+1:]...)
		if evicted.refs.Load() == 0 {
			go p.closeSession(evicted)
		}
		p.triggerWake()
	}
	if sb := p.popStandbyLocked(nil); sb != nil {
		p.active = append(p.active, sb)
		if key != "" {
			p.setKeyedBindingLocked(key, sb, now)
		}
		sb.refs.Add(1)
		sb.lastUsed.Store(now.UnixNano())
		p.triggerWake()
		p.mu.Unlock()
		return sb, nil
	}
	// One cold bootstrap per pool. Other callers reselect their sticky route
	// after publication, without consuming any construction permits.
	if ready := p.coldCreate; ready != nil {
		p.mu.Unlock()
		select {
		case <-ready:
			goto retry
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-p.poolCtx().Done():
			return nil, errClosed
		}
	}
	p.coldCreate = make(chan struct{})
	defer func() { p.mu.Lock(); close(p.coldCreate); p.coldCreate = nil; p.mu.Unlock() }()
	p.mu.Unlock()

	if err := p.lockCreate(ctx); err != nil {
		return nil, err
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		p.unlockCreate()
		return nil, errClosed
	}
	now = time.Now()
	if cur := p.pickLeastLoadedLocked(); cur != nil {
		if key != "" {
			p.setKeyedBindingLocked(key, cur, now)
		}
		cur.refs.Add(1)
		cur.lastUsed.Store(now.UnixNano())
		p.mu.Unlock()
		p.unlockCreate()
		return cur, nil
	}
	p.mu.Unlock()

	sess, err := p.createSessionLocked(ctx)
	if err != nil {
		p.unlockCreate()
		return nil, err
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		p.unlockCreate()
		p.closeSession(sess)
		return nil, errClosed
	}
	now = time.Now()
	// Maintenance may have replenished the pool while the probe ran.
	cur := p.pickLeastLoadedLocked()
	if b, ok := p.bindings[key]; ok && p.isActiveLocked(b.sess) {
		cur = b.sess
	}
	if cur != nil || len(p.active) >= p.maxActive || ctx.Err() != nil {
		if ctx.Err() != nil {
			cur = nil
		}
		if cur != nil {
			p.setKeyedBindingLocked(key, cur, now)
			cur.refs.Add(1)
			cur.lastUsed.Store(now.UnixNano())
		}
		p.mu.Unlock()
		p.unlockCreate()
		p.closeSession(sess)
		if cur != nil {
			return cur, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("no ready sessions")
	}
	p.active = append(p.active, sess)
	if key != "" {
		p.setKeyedBindingLocked(key, sess, now)
	}
	sess.refs.Add(1)
	sess.lastUsed.Store(now.UnixNano())
	p.mu.Unlock()
	p.unlockCreate()
	return sess, nil
}

func isLocalTargetDNSError(err error, target string) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		host, _, splitErr := net.SplitHostPort(target)
		if splitErr != nil {
			host = target
		}
		return host == "" || strings.EqualFold(dnsErr.Name, host)
	}
	return false
}

// Acquire binds the caller to an active session from the pool.
func (p *Pool) Acquire(ctx context.Context) (DialFunc, func(), error) {
	return p.AcquireFor(ctx, "")
}

// AcquireFor binds the caller to the sticky session for key (or least-loaded
// active session when key is empty). Failed dials recover by rotating only the
// bound session rather than disrupting other active slots.
func (p *Pool) AcquireFor(ctx context.Context, key string) (DialFunc, func(), error) {
	sess, err := p.acquireSessionFor(ctx, key)
	if err != nil {
		return nil, nil, err
	}
	if sess.done.Load() {
		sess.release(p)
		return nil, nil, errClosed
	}
	var once sync.Once
	var recMu sync.Mutex
	var recovered []*sessionState
	var bindingReleased bool
	var sessReleased bool
	release := func() {
		once.Do(func() {
			recMu.Lock()
			rec := recovered
			recovered = nil
			bindingReleased = true
			dropSess := !sessReleased
			sessReleased = true
			recMu.Unlock()
			if dropSess {
				sess.release(p)
			}
			for _, s := range rec {
				s.release(p)
			}
		})
	}
	dial := func(ctx context.Context, network, addr string) (out net.Conn, dialErr error) {
		p.pendingDials.Add(1)
		defer func() {
			p.pendingDials.Add(-1)
			if dialErr == nil {
				p.lastSuccess.Store(time.Now().Unix())
			} else if errors.Is(dialErr, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded {
				p.dialTimeouts.Add(1)
			}
		}()
		switch network {
		case "", "tcp", "tcp4", "tcp6":
		default:
			return nil, fmt.Errorf("unsupported network %q", network)
		}
		// Leave time for a warm alternative when the first path blackholes.
		first := ctx
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) > 4*time.Second {
			p.mu.Lock()
			warm := false
			for _, a := range p.active {
				if a != sess && usable(a) && !p.isSessionCooledLocked(a, time.Now()) {
					warm = true
					break
				}
			}
			p.mu.Unlock()
			if warm {
				var cancel context.CancelFunc
				first, cancel = context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
			}
		}
		conn, err := sess.dialTrackedForKey(first, addr, key)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || isLocalTargetDNSError(err, addr) {
			return nil, err
		}
		recMu.Lock()
		defer recMu.Unlock()
		if bindingReleased {
			return nil, err
		}
		p.mu.Lock()
		closed := p.closed
		stillActive := p.isActiveLocked(sess)
		p.mu.Unlock()
		if closed {
			return nil, err
		}
		// Only CONNECT establishment is retried. No application bytes have been sent.
		// Try up to two distinct healthy alternatives so a second hiccuping/draining
		// slot during a rotation storm does not exhaust the remaining dial budget.
		tried := []*sessionState{sess}
		var lastAltErr error
		for altAttempt := 0; altAttempt < 2; altAttempt++ {
			if ctx.Err() != nil {
				break
			}
			p.mu.Lock()
			if p.closed {
				p.mu.Unlock()
				return nil, err
			}
			now := time.Now()
			var alt *sessionState
			if altAttempt == 0 {
				if b, ok := p.bindings[key]; ok && b.sess != sess && p.isActiveLocked(b.sess) {
					alt = b.sess
				}
			}
			if alt == nil {
				var best *sessionState
				bestScore := int64(1 << 60)
				for _, cand := range p.active {
					if !usable(cand) || p.isSessionCooledLocked(cand, now) {
						continue
					}
					skip := false
					for _, prev := range tried {
						if cand == prev {
							skip = true
							break
						}
					}
					if skip {
						continue
					}
					score := int64(p.countBindingsLocked(cand))*1000 + cand.refs.Load()
					if best == nil || score < bestScore {
						best = cand
						bestScore = score
					}
				}
				alt = best
			}
			moreAlts := false
			if alt != nil {
				alt.refs.Add(1)
				alt.lastUsed.Store(now.UnixNano())
				if altAttempt == 0 {
					for _, cand := range p.active {
						if cand != sess && cand != alt && usable(cand) && !p.isSessionCooledLocked(cand, now) {
							moreAlts = true
							break
						}
					}
				}
			}
			p.mu.Unlock()
			if alt == nil {
				break
			}
			tried = append(tried, alt)
			altCtx := ctx
			var altCancel context.CancelFunc
			if moreAlts {
				if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) > 4*time.Second {
					altCtx, altCancel = context.WithTimeout(ctx, 3*time.Second)
				}
			}
			c, e := alt.dialTrackedForKey(altCtx, addr, key)
			if altCancel != nil {
				altCancel()
			}
			if e == nil {
				p.mu.Lock()
				if b, ok := p.bindings[key]; ok && b.sess == sess && p.isActiveLocked(alt) {
					p.setKeyedBindingLocked(key, alt, time.Now())
				}
				if errors.Is(err, context.DeadlineExceeded) && p.bgEnabled && p.isActiveLocked(sess) && sess.validating.CompareAndSwap(false, true) {
					sess.refs.Add(1)
					go p.validateAfterWake(sess)
				}
				p.mu.Unlock()
				recovered = append(recovered, alt)
				if !sessReleased && alt != sess {
					sessReleased = true
					sess.release(p)
				}
				return c, nil
			}
			lastAltErr = e
			alt.release(p)
			if errors.Is(e, context.DeadlineExceeded) && p.bgEnabled {
				p.mu.Lock()
				if p.isActiveLocked(alt) && alt.validating.CompareAndSwap(false, true) {
					alt.refs.Add(1)
					go p.validateAfterWake(alt)
				}
				p.mu.Unlock()
			}
			if ctx.Err() != nil || errors.Is(e, context.Canceled) || isLocalTargetDNSError(e, addr) {
				return nil, e
			}
		}
		if lastAltErr != nil {
			return nil, lastAltErr
		}
		if stillActive {
			if _, _, rerr := p.rotateSlot(ctx, sess, key, false); rerr != nil {
				return nil, err
			}
		}
		if ctx.Err() != nil {
			return nil, err
		}
		next, aerr := p.acquireSessionFor(ctx, key)
		if aerr != nil {
			return nil, err
		}
		conn, derr := next.dialTrackedForKey(ctx, addr, key)
		if derr != nil {
			next.release(p)
			return nil, err
		}
		recovered = append(recovered, next)
		if !sessReleased && next != sess {
			sessReleased = true
			sess.release(p)
		}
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
	info, _, err := p.RotateKey(ctx, "")
	return info, err
}

// RotateKey rotates only the active slot bound to key (or the primary/busiest
// active slot when key is empty). If key's slot was already rotated by a
// concurrent caller, RotateKey rebinds key to the replacement and returns
// debounced=true without disrupting other active slots.
func (p *Pool) RotateKey(ctx context.Context, key string) (SessionInfo, bool, error) {
	return p.rotateKey(ctx, key, true)
}

// RecoverTransport handles a broken stream without applying quota cooldowns.
func (p *Pool) RecoverTransport(ctx context.Context, key string) (SessionInfo, bool, error) {
	return p.rotateKey(ctx, key, false)
}

func (p *Pool) FailoverKey(ctx context.Context, key string) {
	_, _, _ = p.rotateKey(ctx, key, false)
}

func (p *Pool) countBindingsLocked(s *sessionState) int {
	if s == nil {
		return 0
	}
	n := 0
	for _, b := range p.bindings {
		if b.sess == s {
			n++
		}
	}
	return n
}

// pickLeastBoundActiveLocked picks the healthy, non-cooled active session
// (excluding exclude) with the fewest bound keys, breaking ties by refs.
func (p *Pool) pickLeastBoundActiveLocked(exclude *sessionState, now time.Time) *sessionState {
	var best *sessionState
	bestScore := int64(1 << 60)
	for _, s := range p.active {
		if s == exclude || !usable(s) || p.isSessionCooledLocked(s, now) {
			continue
		}
		score := int64(p.countBindingsLocked(s))*1000 + s.refs.Load()
		if best == nil || score < bestScore {
			best = s
			bestScore = score
		}
	}
	return best
}

func (p *Pool) pickUnkeyedActiveLocked() *sessionState {
	var best *sessionState
	bestUnkeyed := 0
	for _, s := range p.active {
		if !usable(s) {
			continue
		}
		u := s.unkeyedConnCount()
		if u == 0 {
			continue
		}
		if best == nil ||
			(best.upstream != "" && s.upstream == "") ||
			((best.upstream == "") == (s.upstream == "") && (u > bestUnkeyed || (u == bestUnkeyed && s.refs.Load() > best.refs.Load()))) {
			best = s
			bestUnkeyed = u
		}
	}
	return best
}

func (p *Pool) rotateKey(ctx context.Context, key string, quotaHit bool) (SessionInfo, bool, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return SessionInfo{}, false, errClosed
	}
	now := time.Now()
	var stale []*sessionState
	if key != "" {
		for _, s := range p.sessions {
			if s.draining.Load() && !s.done.Load() && s.hasKey(key) {
				stale = append(stale, s)
			}
		}
	}
	closeStale := func() {
		for _, s := range stale {
			s.closeConnsForKey(key)
		}
	}
	var target *sessionState
	if key != "" {
		if b, ok := p.bindings[key]; ok && b.sess != nil {
			if !p.isActiveLocked(b.sess) {
				if !usable(b.sess) {
					p.triggerWake()
				}
				repl := p.replacedBy[b.sess.info.ID]
				for hops := 0; hops < 16 && repl != nil && !p.isActiveLocked(repl); hops++ {
					repl = p.replacedBy[repl.info.ID]
				}
				if p.isActiveLocked(repl) {
					if !p.isSessionCooledLocked(repl, now) {
						chosen := repl
						if p.countBindingsLocked(repl) >= 2 && len(p.active) > 1 {
							if alt := p.pickLeastBoundActiveLocked(b.sess, now); alt != nil {
								chosen = alt
							}
						}
						p.setBindingLocked(key, chosen, now)
						info := chosen.info
						info.Active = true
						info.ActiveConns = chosen.refs.Load()
						p.mu.Unlock()
						closeStale()
						return info, true, nil
					}
					target = repl
				} else if next := p.pickLeastLoadedLocked(); next != nil {
					p.setBindingLocked(key, next, now)
					info := next.info
					info.Active = true
					info.ActiveConns = next.refs.Load()
					p.mu.Unlock()
					closeStale()
					return info, true, nil
				}
			} else {
				// A late sibling notification can arrive after another caller already
				// rotated its previous slot and auto-rebound this key onto a clean replacement.
				// Never cool or rotate the untouched replacement slot — but clear autoRebound
				// once consumed so an immediate subsequent 429 on the replacement rotates it.
				if (b.autoRebound || len(stale) > 0) && !b.sess.hasKey(key) && !p.isSessionCooledLocked(b.sess, now) {
					if b.autoRebound {
						p.setBindingLocked(key, b.sess, now)
					}
					info := b.sess.info
					info.Active = true
					info.ActiveConns = b.sess.refs.Load()
					p.mu.Unlock()
					closeStale()
					return info, true, nil
				}
				if !quotaHit && now.Sub(b.sess.info.CreatedAt) < 3*time.Second {
					info := b.sess.info
					info.Active = true
					info.ActiveConns = b.sess.refs.Load()
					p.mu.Unlock()
					closeStale()
					return info, true, nil
				}
				target = b.sess
				if quotaHit && !b.keyed && !b.sess.hasKey(key) && !b.sess.hasKey("") {
					if u := p.pickUnkeyedActiveLocked(); u != nil {
						target = u
					}
				}
			}
		}
	}
	if target == nil && key != "" && !quotaHit {
		// Unbound key on /failover (e.g. daemon restarted or initial request went unkeyed):
		// bind it immediately to a healthy least-loaded slot instead of returning HTTP 500.
		if next := p.pickLeastLoadedLocked(); next != nil {
			p.setBindingLocked(key, next, now)
			info := next.info
			info.Active = true
			info.ActiveConns = next.refs.Load()
			p.mu.Unlock()
			closeStale()
			return info, false, nil
		}
		p.mu.Unlock()
		closeStale()
		return SessionInfo{}, false, fmt.Errorf("no active binding for session")
	}
	if target == nil && len(p.active) > 0 {
		// Unkeyed client (no Proxy-Authorization) or unbound key: prefer
		// rotating a slot that actually holds open unkeyed CONNECT tunnels,
		// then busiest by refs, preferring local/DEL over escalated upstreams.
		if u := p.pickUnkeyedActiveLocked(); u != nil {
			target = u
		} else {
			var busiest *sessionState
			for _, s := range p.active {
				if s.refs.Load() == 0 {
					continue
				}
				if busiest == nil || (busiest.upstream != "" && s.upstream == "") || ((busiest.upstream == "") == (s.upstream == "") && s.refs.Load() > busiest.refs.Load()) {
					busiest = s
				}
			}
			if busiest != nil {
				target = busiest
			} else {
				target = p.active[0]
			}
		}
	}
	p.mu.Unlock()
	closeStale()
	return p.rotateSlot(ctx, target, key, quotaHit)
}

func (p *Pool) popStandbyLocked(prev *sessionState) *sessionState {
	return p.popStandbyWithModeLocked(prev, true)
}

func (p *Pool) popStandbyWithModeLocked(prev *sessionState, quotaHit bool) *sessionState {
	now := time.Now()
	prevV632 := ""
	if prev != nil && prev.info.EgressV6 != "" {
		prevV632 = v6Prefix32(prev.info.EgressV6)
	}
	skipLocal := p.localV6ExhaustedLocked() && p.hasUsableChainedLocked(now)
	bothV632Cooled := p.activeV632CooldownsLocked(now) >= 2
	// Pass 0 prefers a standby whose /32 prefix is neither cooled nor equal to prev's /32
	// (or exits via a different colo/upstream). Pass 1 falls back to any usable non-/64-cooled
	// standby only on non-quota rotations or once both local /32 prefixes are already cooled.
	for pass := range 2 {
		kept := p.standby[:0]
		var chosen *sessionState
		for _, sb := range p.standby {
			if !usable(sb) || p.isSessionCooledLocked(sb, now) {
				kept = append(kept, sb)
				p.triggerWake()
				continue
			}
			if chosen == nil {
				ok := true
				if prev != nil {
					ok = egressKnown(sb.info) && egressDiffers(prev.info, sb.info) && !p.isV6CooledDownLocked(sb.info.EgressV6)
					if ok && sb.upstream == "" && skipLocal {
						ok = false
					}
					if ok && pass == 0 && quotaHit && sb.info.EgressV6 != "" && sb.upstream == "" && !bothV632Cooled {
						sb32 := v6Prefix32(sb.info.EgressV6)
						if (prevV632 != "" && sb32 == prevV632) || p.isCooledLocked("v6_32:"+sb32, now) {
							ok = false
						}
					}
				}
				if ok {
					chosen = sb
					continue
				}
			}
			kept = append(kept, sb)
		}
		clear(p.standby[len(kept):])
		p.standby = kept
		if chosen != nil {
			return chosen
		}
	}
	return nil
}

func (p *Pool) rotateSlot(ctx context.Context, prev *sessionState, key string, quotaHit bool) (retInfo SessionInfo, retDebounced bool, retErr error) {
	if err := ctx.Err(); err != nil {
		return SessionInfo{}, false, err
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return SessionInfo{}, false, errClosed
	}
	var id uint64
	if prev != nil {
		id = prev.info.ID
	}
	f := p.inflightRotates[id]
	joined := f != nil
	if !joined {
		work, cancel := context.WithTimeout(p.poolCtx(), 35*time.Second)
		f = &rotateFlight{done: make(chan struct{}), cancel: cancel}
		if p.inflightRotates == nil {
			p.inflightRotates = make(map[uint64]*rotateFlight)
		}
		p.inflightRotates[id] = f
		go func() {
			defer cancel()
			defer func() {
				if v := recover(); v != nil {
					f.err = fmt.Errorf("rotate: %v", v)
				}
				p.mu.Lock()
				if p.inflightRotates[id] == f {
					delete(p.inflightRotates, id)
				}
				close(f.done)
				p.mu.Unlock()
			}()
			f.info, f.debounced, f.err = p.replaceSlot(work, prev, key, quotaHit, f)
		}()
	}
	f.waiters++
	p.mu.Unlock()
	select {
	case <-ctx.Done():
		p.mu.Lock()
		f.waiters--
		if f.waiters == 0 && p.inflightRotates[id] == f {
			delete(p.inflightRotates, id)
			f.cancel()
		}
		p.mu.Unlock()
		return SessionInfo{}, false, ctx.Err()
	case <-f.done:
		if joined {
			p.mu.Lock()
			if quotaHit && prev != nil && !f.quotaRecorded {
				f.quotaRecorded = true
				p.recordQuotaCooldownsLocked(prev, time.Now())
			}
			p.mu.Unlock()
		}
		if f.err != nil {
			return SessionInfo{}, false, f.err
		}
		if joined && prev != nil {
			if key != "" {
				prev.closeConnsForKey(key)
			} else if quotaHit {
				prev.closeOnlyUnkeyedConns()
			}
			if key != "" {
				p.mu.Lock()
				defer p.mu.Unlock()
				if b, ok := p.bindings[key]; ok && p.isActiveLocked(b.sess) {
					info := b.sess.info
					info.Active = true
					info.ActiveConns = b.sess.refs.Load()
					return info, true, nil
				}
				repl := p.replacedBy[prev.info.ID]
				for hops := 0; hops < 16 && repl != nil && !p.isActiveLocked(repl); hops++ {
					repl = p.replacedBy[repl.info.ID]
				}
				if p.isActiveLocked(repl) {
					p.setBindingLocked(key, repl, time.Now())
					info := repl.info
					info.Active = true
					info.ActiveConns = repl.refs.Load()
					return info, true, nil
				}
			}
			return f.info, true, nil
		}
		return f.info, joined || f.debounced, nil
	}
}

func (p *Pool) recordQuotaCooldownsLocked(prev *sessionState, now time.Time) {
	if prev == nil {
		return
	}
	if prev.upstream != "" {
		p.coolLocked("up:"+prev.upstream, 2*time.Minute, now)
		if prev.info.Colo != "" {
			p.recordColoQuotaHitLocked(prev.info.Colo, now)
		}
		if prev.epColo != "" && prev.epColo != prev.info.Colo {
			p.recordColoQuotaHitLocked(prev.epColo, now)
		}
	}
	if prev.info.Transport == "direct" {
		p.coolLocked("direct", 2*time.Minute, now)
	}
	if prev.info.EgressV6 != "" {
		p.coolLocked("v6:"+v6Prefix64(prev.info.EgressV6), 30*time.Minute, now)
		if prev.upstream == "" {
			p.coolLocked("localv6:"+v6Prefix64(prev.info.EgressV6), 30*time.Minute, now)
			p.coolLocked("v6_32:"+v6Prefix32(prev.info.EgressV6), 90*time.Second, now)
		}
	}
}

func (p *Pool) replaceSlot(ctx context.Context, prev *sessionState, key string, quotaHit bool, flight *rotateFlight) (SessionInfo, bool, error) {
	closePrevForKey := func() {
		if prev == nil {
			return
		}
		if quotaHit || key != "" {
			if prev.closeConnsForKey(key) == 0 && quotaHit && key != "" {
				prev.closeOnlyUnkeyedConns()
			}
		}
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return SessionInfo{}, false, errClosed
	}
	// A concurrent replacement or maintenance pass can retire this
	// generation while we wait. Never chase a stale error onto a new slot.
	if prev != nil && !p.isActiveLocked(prev) {
		if quotaHit && (flight == nil || !flight.quotaRecorded) {
			if flight != nil {
				flight.quotaRecorded = true
			}
			p.recordQuotaCooldownsLocked(prev, time.Now())
		}
		repl := p.replacedBy[prev.info.ID]
		for hops := 0; hops < 16 && repl != nil && !p.isActiveLocked(repl); hops++ {
			repl = p.replacedBy[repl.info.ID]
		}
		if b, ok := p.bindings[key]; ok && p.isActiveLocked(b.sess) && (repl == nil || b.keyed || b.sess.hasKey(key)) {
			repl = b.sess
		}
		if !p.isActiveLocked(repl) {
			repl = p.pickLeastLoadedLocked()
		}
		if !p.isActiveLocked(repl) {
			p.mu.Unlock()
			return SessionInfo{}, false, fmt.Errorf("no ready sessions")
		}
		if key != "" {
			p.setBindingLocked(key, repl, time.Now())
		}
		p.replacedBy[prev.info.ID] = repl
		info := repl.info
		info.Active = true
		info.ActiveConns = repl.refs.Load()
		p.mu.Unlock()
		closePrevForKey()
		return info, true, nil
	}
	now := time.Now()
	if quotaHit && prev != nil {
		if flight != nil {
			flight.quotaRecorded = true
		}
		p.recordQuotaCooldownsLocked(prev, now)
	} else if prev != nil && prev.upstream != "" {
		p.coolLocked("up:"+prev.upstream, 10*time.Second, now)
	}
	cand := p.popStandbyWithModeLocked(prev, quotaHit)
	prevV632 := ""
	if prev != nil && prev.info.EgressV6 != "" {
		prevV632 = v6Prefix32(prev.info.EgressV6)
	}
	attempts := 2 * len(p.endpoints)
	if (p.localV6ExhaustedLocked() && p.hasUsableChainedLocked(now)) || ((len(p.chainedEndpoints) == 0 || UpstreamsDisabled()) && p.activeV6CooldownsLocked(now) >= 16) {
		attempts = 2
	}
	if attempts < 2 {
		attempts = 2
	}
	if attempts > 4 {
		attempts = 4
	}
	p.mu.Unlock()

	if cand == nil {
		// Only acquire a creation permit on the cold-dial path so warm standby
		// promotions complete in microseconds without blocking behind slow dials.
		if err := p.lockCreate(ctx); err != nil {
			return SessionInfo{}, false, err
		}
		var lastErr error
		for i := range attempts {
			if err := ctx.Err(); err != nil {
				p.unlockCreate()
				return SessionInfo{}, false, err
			}
			c, err := p.createSessionLocked(ctx)
			if err != nil {
				if errors.Is(err, errClosed) {
					p.unlockCreate()
					return SessionInfo{}, false, err
				}
				lastErr = err
				continue
			}
			cand = c
			if prev == nil {
				break
			}
			if !egressKnown(c.info) {
				if i == attempts-1 {
					break
				}
				p.closeSession(c)
				cand = nil
				continue
			}
			if egressDiffers(prev.info, c.info) {
				p.mu.Lock()
				nowTry := time.Now()
				v6Cooled := p.isV6CooledDownLocked(c.info.EgressV6)
				sameOrCooled32 := false
				if quotaHit && c.upstream == "" && c.info.EgressV6 != "" && p.activeV632CooldownsLocked(nowTry) < 2 {
					c32 := v6Prefix32(c.info.EgressV6)
					sameOrCooled32 = (prevV632 != "" && c32 == prevV632) || p.isCooledLocked("v6_32:"+c32, nowTry)
				}
				p.mu.Unlock()
				if i == attempts-1 || (!v6Cooled && !sameOrCooled32) {
					break
				}
			}
			if i == attempts-1 {
				break
			}
			p.closeSession(c)
			cand = nil
		}
		p.unlockCreate()
		if cand == nil {
			if lastErr == nil {
				lastErr = fmt.Errorf("no usable session created")
			}
			return SessionInfo{}, false, lastErr
		}
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		p.closeSession(cand)
		return SessionInfo{}, false, errClosed
	}
	if ctx.Err() != nil || !usable(cand) {
		p.mu.Unlock()
		p.closeSession(cand)
		if ctx.Err() != nil {
			return SessionInfo{}, false, ctx.Err()
		}
		return SessionInfo{}, false, fmt.Errorf("replacement session unusable")
	}
	if prev != nil && !p.isActiveLocked(prev) {
		nowAfter := time.Now()
		if len(p.active) < p.maxActive {
			cand.lastUsed.Store(nowAfter.UnixNano())
			p.active = append(p.active, cand)
			if key != "" {
				p.setBindingLocked(key, cand, nowAfter)
			}
			p.replacedBy[prev.info.ID] = cand
			info := cand.info
			info.Active = true
			info.ActiveConns = cand.refs.Load()
			p.mu.Unlock()
			closePrevForKey()
			return info, true, nil
		}
		repl := p.replacedBy[prev.info.ID]
		for hops := 0; hops < 16 && repl != nil && !p.isActiveLocked(repl); hops++ {
			repl = p.replacedBy[repl.info.ID]
		}
		if !p.isActiveLocked(repl) {
			repl = p.pickLeastLoadedLocked()
		}
		if p.isActiveLocked(repl) {
			if key != "" {
				p.setBindingLocked(key, repl, nowAfter)
			}
			p.replacedBy[prev.info.ID] = repl
			info := repl.info
			info.Active = true
			info.ActiveConns = repl.refs.Load()
			p.mu.Unlock()
			p.closeSession(cand)
			closePrevForKey()
			return info, true, nil
		}
		p.mu.Unlock()
		p.closeSession(cand)
		return SessionInfo{}, false, fmt.Errorf("no ready sessions")
	}
	replaced := false
	for i, s := range p.active {
		if s == prev {
			p.active[i] = cand
			replaced = true
			break
		}
	}
	var extraDrain []*sessionState
	if !replaced {
		if len(p.active) < p.maxActive {
			p.active = append(p.active, cand)
		} else {
			evicted := p.active[0]
			p.active[0] = cand
			if evicted != nil && evicted != cand && evicted != prev {
				evicted.retire()
				extraDrain = append(extraDrain, evicted)
			}
		}
	}
	nowAfter := time.Now()
	cand.lastUsed.Store(nowAfter.UnixNano())
	if key != "" {
		p.setBindingLocked(key, cand, nowAfter)
	}
	if prev != nil {
		// Precompute binding counts in O(B) so rebinding stays O(B·M) under p.mu.
		counts := make(map[*sessionState]int, len(p.active))
		for _, b := range p.bindings {
			if b.sess != nil {
				counts[b.sess]++
			}
		}
		for k, b := range p.bindings {
			if b.sess == prev {
				dest := cand
				if len(p.active) > 1 && counts[cand] >= 2 {
					var best *sessionState
					bestScore := int64(1 << 60)
					for _, s := range p.active {
						if s == prev || !usable(s) || p.isSessionCooledLocked(s, nowAfter) {
							continue
						}
						score := int64(counts[s])*1000 + s.refs.Load()
						if best == nil || score < bestScore {
							best = s
							bestScore = score
						}
					}
					if best != nil {
						dest = best
					}
				}
				counts[prev]--
				counts[dest]++
				p.bindings[k] = bindingEntry{sess: dest, lastSeen: nowAfter, keyed: b.keyed, autoRebound: k != key}
			}
		}
		if len(p.replacedBy) > 256 {
			for id, target := range p.replacedBy {
				cur := target
				for hops := 0; hops < 16 && cur != nil && !p.isActiveLocked(cur); hops++ {
					cur = p.replacedBy[cur.info.ID]
				}
				if !p.isActiveLocked(cur) {
					delete(p.replacedBy, id)
				}
			}
		}
		p.replacedBy[prev.info.ID] = cand
	}
	for _, s := range extraDrain {
		if s != nil && s != cand {
			for k, b := range p.bindings {
				if b.sess == s {
					p.bindings[k] = bindingEntry{sess: cand, lastSeen: nowAfter, keyed: b.keyed, autoRebound: k != key}
				}
			}
			p.replacedBy[s.info.ID] = cand
		}
	}
	closeOld := false
	if prev != nil && prev != cand {
		prev.retire()
		closeOld = prev.refs.Load() == 0
	}
	// Elastic scale-up on rate-limit rotation if below maxActive.
	if p.bgEnabled && len(p.active) < p.maxActive {
		if sb := p.popStandbyLocked(nil); sb != nil {
			sb.lastUsed.Store(nowAfter.UnixNano())
			p.active = append(p.active, sb)
		}
		p.triggerWake()
	}
	p.mu.Unlock()

	if prev != nil && prev != cand {
		// Sever existing keep-alive tunnels ONLY for the rotating key on the
		// retired slot so sibling sessions finish their in-flight streams cleanly.
		if quotaHit || key != "" {
			if prev.closeConnsForKey(key) == 0 && quotaHit && key != "" {
				prev.closeOnlyUnkeyedConns()
			}
		}
	}
	for _, s := range extraDrain {
		if key != "" {
			s.closeConnsForKey(key)
		}
		if s.refs.Load() == 0 {
			p.closeSessionAsync(s)
		}
	}
	if closeOld {
		p.closeSessionAsync(prev)
	}

	info := cand.info
	info.Active = true
	info.ActiveConns = cand.refs.Load()
	return info, false, nil
}

type Metrics struct {
	PendingDials int64
	DialTimeouts uint64
	LastSuccess  int64
	RefreshError string
	Connecting   int
}

func (p *Pool) Metrics() Metrics {
	p.mu.Lock()
	defer p.mu.Unlock()
	return Metrics{PendingDials: p.pendingDials.Load(), DialTimeouts: p.dialTimeouts.Load(), LastSuccess: p.lastSuccess.Load(), RefreshError: p.refreshError, Connecting: len(p.createSem)}
}

// Status snapshots all live (not yet closed) sessions, oldest first.
func (p *Pool) Status() []SessionInfo {
	p.mu.Lock()
	activeSet := make(map[*sessionState]struct{}, len(p.active))
	for _, a := range p.active {
		activeSet[a] = struct{}{}
	}
	standby := make(map[*sessionState]bool, len(p.standby))
	for _, s := range p.standby {
		standby[s] = true
	}
	states := append([]*sessionState(nil), p.sessions...)
	p.mu.Unlock()

	sort.Slice(states, func(i, j int) bool { return states[i].info.ID < states[j].info.ID })
	out := make([]SessionInfo, 0, len(states))
	for _, s := range states {
		if s.done.Load() {
			continue
		}
		info := s.info
		_, isAct := activeSet[s]
		info.Active = isAct && usable(s)
		if rc, ok := s.dialer.(interface{ ReconnectCount() uint64 }); ok {
			info.Reconnects = rc.ReconnectCount()
		}
		switch {
		case s.draining.Load():
			info.State = "draining"
			if since := s.drainingAt.Load(); since != 0 {
				info.DrainAge = int64(time.Since(time.Unix(0, since)) / time.Second)
			}
		case !usable(s):
			info.State = "unhealthy"
		case isAct:
			info.State = "active"
		case standby[s]:
			info.State = "standby"
		default:
			info.State = "pending"
		}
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
	p.active = nil
	p.standby = nil
	p.bindings = nil
	p.replacedBy = nil
	p.mu.Unlock()

	p.stopOnce.Do(func() {
		if p.cancel != nil {
			p.cancel()
		}
		if p.stopCh != nil {
			close(p.stopCh)
		}
	})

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

func (p *Pool) closeSessionAsync(s *sessionState) {
	if s == nil {
		return
	}
	shouldClose := s.done.CompareAndSwap(false, true)
	p.mu.Lock()
	for i, x := range p.sessions {
		if x == s {
			p.sessions = append(p.sessions[:i], p.sessions[i+1:]...)
			break
		}
	}
	for i, x := range p.active {
		if x == s {
			p.active = append(p.active[:i], p.active[i+1:]...)
			break
		}
	}
	for i, x := range p.standby {
		if x == s {
			p.standby = append(p.standby[:i], p.standby[i+1:]...)
			break
		}
	}
	for id, target := range p.replacedBy {
		if target == s {
			delete(p.replacedBy, id)
		}
	}
	p.mu.Unlock()
	if shouldClose {
		go func() {
			s.closeConns()
			_ = s.dialer.Close()
		}()
	}
}

func (p *Pool) closeSession(s *sessionState) {
	done := make(chan struct{})
	go func() {
		_ = p.dialerClose(s)
		close(done)
	}()
	t := time.NewTimer(200 * time.Millisecond)
	select {
	case <-done:
		t.Stop()
	case <-t.C:
	}
	p.mu.Lock()
	for i, x := range p.sessions {
		if x == s {
			p.sessions = append(p.sessions[:i], p.sessions[i+1:]...)
			break
		}
	}
	for i, x := range p.active {
		if x == s {
			p.active = append(p.active[:i], p.active[i+1:]...)
			break
		}
	}
	for i, x := range p.standby {
		if x == s {
			p.standby = append(p.standby[:i], p.standby[i+1:]...)
			break
		}
	}
	for id, target := range p.replacedBy {
		if target == s {
			delete(p.replacedBy, id)
		}
	}
	if len(p.replacedBy) > 256 {
		for id, target := range p.replacedBy {
			cur := target
			for hops := 0; hops < 16 && cur != nil && !p.isActiveLocked(cur); hops++ {
				cur = p.replacedBy[cur.info.ID]
			}
			if !p.isActiveLocked(cur) {
				delete(p.replacedBy, id)
			}
		}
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
	defer p.mu.Unlock()
	return p.isV6CooledDownLocked(v6)
}

func (p *Pool) isV6CooledDownLocked(v6 string) bool {
	if v6 == "" {
		return false
	}
	return p.isCooledLocked("v6:"+v6Prefix64(v6), time.Now())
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

// probeEgress fetches /cdn-cgi/trace through the session dialer (plain HTTP
// to www.cloudflare.com:80 is served by Cloudflare and avoids inner TLS).
// Failures return empty fields — egress is best-effort verified.
func probeEgress(ctx context.Context, d sessionDialer) (v4, v6, colo string) {
	conn, err := d.DialContext(ctx, "www.cloudflare.com:80")
	if err != nil {
		return "", "", ""
	}
	defer func() { _ = conn.Close() }()
	dl := time.Now().Add(8 * time.Second)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	if _, err := io.WriteString(conn, "GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nUser-Agent: opencode-warp\r\nConnection: close\r\n\r\n"); err != nil {
		return "", "", ""
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		return "", "", ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", ""
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8193))
	if err != nil || len(b) > 8192 {
		return "", "", ""
	}
	v4, v6, colo = parseTrace(string(b))
	if v4 == "" && v6 == "" {
		return "", "", ""
	}
	return
}

func parseTrace(body string) (v4, v6, colo string) {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ip="):
			ip := strings.TrimPrefix(line, "ip=")
			addr, err := netip.ParseAddr(ip)
			if err != nil {
				continue
			}
			if addr.Is6() {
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
	proxyAddr  string
	auth       string
	isHTTPS    bool
	serverName string
}

func newHTTPUpstreamDialer(rawURL string) (*httpUpstreamDialer, error) {
	u, err := url.Parse(rawURL)
	scheme := ""
	if u != nil {
		scheme = strings.ToLower(u.Scheme)
	}
	if err != nil || (scheme != "http" && scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid http upstream %q", redactProxyLabel(rawURL))
	}
	addr := u.Host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		port := "80"
		if scheme == "https" {
			port = "443"
		}
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), port)
	}
	var auth string
	if u.User != nil {
		pw, _ := u.User.Password()
		auth = "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pw))
	}
	return &httpUpstreamDialer{
		proxyAddr:  addr,
		auth:       auth,
		isHTTPS:    scheme == "https",
		serverName: u.Hostname(),
	}, nil
}

func (d *httpUpstreamDialer) DialContext(ctx context.Context, target string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: 15 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", d.proxyAddr)
	if err != nil {
		return nil, err
	}
	var conn net.Conn = rawConn
	if d.isHTTPS {
		tlsConn := tls.Client(rawConn, &tls.Config{ServerName: d.serverName})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		conn = tlsConn
	}

	deadline := time.Now().Add(15 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	cancelDone := make(chan struct{})
	stopWatch := context.AfterFunc(ctx, func() {
		close(cancelDone)
		_ = conn.Close()
	})
	abortOnCancel := func(fallbackErr error) error {
		if !stopWatch() {
			<-cancelDone
			_ = conn.Close()
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		_ = conn.Close()
		return fallbackErr
	}

	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if d.auth != "" {
		req += "Proxy-Authorization: " + d.auth + "\r\n"
	}
	req += "\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, abortOnCancel(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, abortOnCancel(err)
	}
	if !stopWatch() {
		_ = resp.Body.Close()
		<-cancelDone
		_ = conn.Close()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, context.Canceled
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream CONNECT %s: %s", target, resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedUpstreamConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

type bufferedUpstreamConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedUpstreamConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *bufferedUpstreamConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

func (*httpUpstreamDialer) Close() error { return nil }

func redactProxyLabel(raw string) string {
	u, err := url.Parse(raw)
	if err == nil && u.Host != "" {
		return u.Scheme + "://" + u.Host
	}
	// Strip userinfo even when url.Parse fails (e.g. unescaped characters in password).
	if i := strings.Index(raw, "://"); i >= 0 {
		scheme := raw[:i]
		rest := raw[i+3:]
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			rest = rest[at+1:]
		}
		if rest != "" {
			return scheme + "://" + rest
		}
	}
	return "upstream"
}
