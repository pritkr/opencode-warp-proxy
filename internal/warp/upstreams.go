package warp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Diniboy1123/usque/api"
	"github.com/pritkr/opencode-warp-proxy/internal/atomicfile"
	"github.com/pritkr/opencode-warp-proxy/internal/config"
	"github.com/pritkr/opencode-warp-proxy/internal/netpolicy"
	"golang.org/x/net/proxy"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	defaultUpstreamFile = "upstreams.txt"
	defaultMaxRTT       = 1500 * time.Millisecond
)

// FilterOptions configures multi-stage proxy curation.
type FilterOptions struct {
	AllowSameColo bool
	LocalColo     string
	MaxRTT        time.Duration
	TLSConfig     *tls.Config
	MasqueTarget  string // defaults to "162.159.198.1:443"
	// Probe optionally replaces the Stage 1 Cloudflare trace probe for offline
	// testing. When non-nil and Stage2Probe is nil, Stage 2 is treated as passed
	// so FilterUpstreams never makes live network calls.
	Probe func(ctx context.Context, dialTCP func(ctx context.Context, network, addr string) (net.Conn, error)) (v4, v6, colo, loc string)
	// Stage2Probe optionally replaces the Stage 2 MASQUE H2 reachability check.
	Stage2Probe func(ctx context.Context, dialTCP func(ctx context.Context, network, addr string) (net.Conn, error), masqueTarget string) bool
}

// FilteredUpstream describes a verified, curated upstream proxy.
type FilteredUpstream struct {
	RawURL      string
	Label       string
	Colo        string
	ProxyEgress string
	RTT         time.Duration
}

// UpstreamsFilePath returns the default path for curated upstream proxies.
func UpstreamsFilePath() (string, error) {
	dir, err := config.AppDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, defaultUpstreamFile), nil
}

// UpstreamsDisabled reports whether OPENCODE_WARP_NO_UPSTREAMS=1 is set:
// chained warp-over-proxy upstreams are fully ignored (env list, curated
// file, and background re-curation) and only local/direct endpoints are used.
func UpstreamsDisabled() bool {
	return strings.TrimSpace(os.Getenv("OPENCODE_WARP_NO_UPSTREAMS")) == "1"
}

// LoadUpstreamList loads upstream proxy URLs from OPENCODE_WARP_UPSTREAMS and
// upstreamsFile (if non-empty and present), deduplicated in order.
// Returns nil when UpstreamsDisabled().
func LoadUpstreamList(upstreamsFile string) []string {
	raw, _, _, _ := loadUpstreamSnapshot(upstreamsFile)
	return raw
}

func loadUpstreamSnapshot(path string) (raw []string, fileOnly []string, snapshot []byte, err error) {
	if UpstreamsDisabled() {
		return nil, nil, nil, nil
	}
	fileOnly, snapshot, err = LoadUpstreamFileSnapshot(path)

	seen := make(map[string]struct{})
	var out []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "#") {
			return
		}
		if _, ok := seen[raw]; ok {
			return
		}
		seen[raw] = struct{}{}
		out = append(out, raw)
	}
	if env := strings.TrimSpace(os.Getenv("OPENCODE_WARP_UPSTREAMS")); env != "" {
		for _, item := range strings.FieldsFunc(env, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
			add(item)
		}
	}
	for _, item := range fileOnly {
		add(item)
	}
	return out, fileOnly, snapshot, err
}

// LoadUpstreamFileOnly loads upstream proxy URLs only from upstreamsFile.
func LoadUpstreamFileOnly(upstreamsFile string) []string {
	entries, _, _ := LoadUpstreamFileSnapshot(upstreamsFile)
	return entries
}

// LoadUpstreamFileSnapshot reads entries and their exact source bytes together.
// A missing file is intentionally empty. Failed reads must not authorize pruning.
func LoadUpstreamFileSnapshot(path string) ([]string, []byte, error) {
	if path == "" {
		return nil, nil, nil
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	seen := make(map[string]struct{})
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if _, ok := seen[line]; ok {
			continue
		}
		seen[line] = struct{}{}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, nil, fmt.Errorf("scan %s: %w", path, err)
	}
	return out, data, nil
}

// PruneUpstreamsIfUnchanged commits a completed scan only against its own input.
func PruneUpstreamsIfUnchanged(path string, snapshot []byte, verified []FilteredUpstream) error {
	return pruneUnchanged(path, snapshot, verified)
}

func pruneUnchanged(path string, snapshot []byte, verified []FilteredUpstream) error {
	if snapshot == nil {
		return fmt.Errorf("cannot prune without a file snapshot")
	}
	return writeUpstreams(path, snapshot, verified)
}

// PruneUpstreamsFile atomically writes verified proxies back to path.
func PruneUpstreamsFile(path string, verified []FilteredUpstream) error {
	return writeUpstreams(path, nil, verified)
}

// Serialize cooperating writers only during the final compare and replace.
// The external verification scan runs without holding this lock.
func writeUpstreams(path string, snapshot []byte, verified []FilteredUpstream) error {
	var sb strings.Builder
	sb.WriteString("# Curated by opencode-warp check-upstreams --prune\n")
	for _, u := range verified {
		fmt.Fprintf(&sb, "%s # colo=%s rtt=%dms ip=%s\n", u.RawURL, u.Colo, u.RTT.Milliseconds(), u.ProxyEgress)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	lock := path + ".prune.lock"
	f, err := os.OpenFile(lock, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("prune lock: %w", err)
	}
	// Keep the sidecar inode stable across atomic replacement of the list.
	defer f.Close()
	if err := lockPruneFile(f); err != nil {
		return fmt.Errorf("prune lock: %w", err)
	}
	if snapshot != nil {
		current, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(snapshot, current) {
			return fmt.Errorf("upstream list changed during verification")
		}
	}
	return atomicfile.WriteFile(path, []byte(sb.String()), 0o600)
}

type tcpDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// parseUpstreamTCPDialer builds a TCP DialContext function through socks5://,
// socks5h://, http://, or https:// proxies.
func parseUpstreamTCPDialer(rawURL string) (tcpDialFunc, string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return nil, "", fmt.Errorf("invalid upstream proxy %q", redactProxyLabel(rawURL))
	}
	scheme := strings.ToLower(u.Scheme)
	label := redactProxyLabel(rawURL)

	switch scheme {
	case "socks5", "socks5h":
		addr := u.Host
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(strings.Trim(addr, "[]"), "1080")
		}
		var auth *proxy.Auth
		if u.User != nil {
			pw, _ := u.User.Password()
			auth = &proxy.Auth{User: u.User.Username(), Password: pw}
		}
		base := &net.Dialer{Timeout: 10 * time.Second}
		pd, err := proxy.SOCKS5("tcp", addr, auth, base)
		if err != nil {
			return nil, "", fmt.Errorf("socks5 %s: %w", label, err)
		}
		cd, hasCtx := pd.(proxy.ContextDialer)
		return func(ctx context.Context, network, target string) (net.Conn, error) {
			if hasCtx {
				return cd.DialContext(ctx, network, target)
			}
			return pd.Dial(network, target)
		}, label, nil

	case "http", "https":
		hd, err := newHTTPUpstreamDialer(rawURL)
		if err != nil {
			return nil, "", err
		}
		return func(ctx context.Context, _ string, target string) (net.Conn, error) {
			return hd.DialContext(ctx, target)
		}, label, nil

	default:
		return nil, "", fmt.Errorf("unsupported upstream scheme %q (want socks5, socks5h, http, https)", u.Scheme)
	}
}

// FilterUpstreams runs a 3-stage curation pipeline concurrently:
//  1. Fast Cloudflare trace probe (colo, egress IP, RTT <= MaxRTT, non-DEL unless AllowSameColo).
//  2. MASQUE endpoint TCP+TLS reachability (162.159.198.1:443).
//  3. Sort by RTT and deduplicate by (colo, /24 or /64).
func FilterUpstreams(ctx context.Context, rawURLs []string, opts FilterOptions) []FilteredUpstream {
	if len(rawURLs) == 0 {
		return nil
	}
	maxRTT := opts.MaxRTT
	if maxRTT <= 0 {
		maxRTT = defaultMaxRTT
	}
	localColo := opts.LocalColo
	if localColo == "" && !opts.AllowSameColo && opts.Probe == nil {
		pctx, pcancel := context.WithTimeout(ctx, 4*time.Second)
		_, _, localColo, _ = probeTraceTCP(pctx, func(dctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(dctx, network, addr)
		})
		pcancel()
	}
	masqueTarget := opts.MasqueTarget
	if masqueTarget == "" {
		masqueTarget = "162.159.198.1:443"
	}

	const workers = 64
	jobs := make(chan string, len(rawURLs))
	for _, u := range rawURLs {
		jobs <- u
	}
	close(jobs)

	var mu sync.Mutex
	var passed []FilteredUpstream
	var wg sync.WaitGroup
	for range min(workers, len(rawURLs)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for raw := range jobs {
				if ctx.Err() != nil {
					return
				}
				fu, ok := checkOneUpstream(ctx, raw, maxRTT, localColo, masqueTarget, opts)
				if ok {
					mu.Lock()
					passed = append(passed, fu)
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()

	sort.Slice(passed, func(i, j int) bool {
		return passed[i].RTT < passed[j].RTT
	})

	// Stage 4: Deduplicate by (colo, /24) keeping the fastest per subnet per colo.
	seen := make(map[string]struct{}, len(passed))
	out := make([]FilteredUpstream, 0, len(passed))
	for _, u := range passed {
		key := u.Colo + "|" + ipSubnet24(u.ProxyEgress)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, u)
	}
	return out
}

func checkOneUpstream(ctx context.Context, raw string, maxRTT time.Duration, localColo, masqueTarget string, opts FilterOptions) (FilteredUpstream, bool) {
	dialTCP, label, err := parseUpstreamTCPDialer(raw)
	if err != nil {
		return FilteredUpstream{}, false
	}

	// Stage 1: Fast HTTPS trace + colo + RTT (uses :443 so port-443-only CONNECT proxies pass).
	c1, cancel1 := context.WithTimeout(ctx, 4*time.Second)
	start := time.Now()
	var v4, v6, colo, loc string
	if opts.Probe != nil {
		v4, v6, colo, loc = opts.Probe(c1, dialTCP)
	} else {
		v4, v6, colo, loc = probeTraceTCP(c1, dialTCP)
	}
	rtt := time.Since(start)
	cancel1()

	egress := v4
	if egress == "" {
		egress = v6
	}
	if !netpolicy.IsPublicIP(egress) || colo == "" || rtt > maxRTT {
		return FilteredUpstream{}, false
	}
	if !opts.AllowSameColo && localColo != "" && strings.EqualFold(colo, localColo) {
		return FilteredUpstream{}, false
	}
	if strings.EqualFold(colo, "HKG") || strings.EqualFold(colo, "MFM") || isRestrictedLoc(loc) {
		return FilteredUpstream{}, false
	}

	// Stage 2: MASQUE endpoint TCP+TLS+ALPN(h2)+HTTP/2 SETTINGS reachability.
	if opts.Stage2Probe != nil {
		c2, cancel2 := context.WithTimeout(ctx, 3*time.Second)
		ok := opts.Stage2Probe(c2, dialTCP, masqueTarget)
		cancel2()
		if !ok {
			return FilteredUpstream{}, false
		}
	} else if opts.Probe == nil {
		c2, cancel2 := context.WithTimeout(ctx, 3*time.Second)
		conn, err := dialTCP(c2, "tcp", masqueTarget)
		if err != nil {
			cancel2()
			return FilteredUpstream{}, false
		}
		tlsCfg := &tls.Config{ServerName: api.L4ConnectSNI, NextProtos: []string{"h2"}}
		if opts.TLSConfig != nil {
			tlsCfg = opts.TLSConfig.Clone()
			tlsCfg.NextProtos = []string{"h2"}
		}
		tlsConn := tls.Client(conn, tlsCfg)
		stopCancel := context.AfterFunc(c2, func() { _ = tlsConn.Close() })
		if dl, ok := c2.Deadline(); ok {
			_ = tlsConn.SetDeadline(dl)
		}
		if err := tlsConn.HandshakeContext(c2); err != nil {
			stopCancel()
			_ = tlsConn.Close()
			cancel2()
			return FilteredUpstream{}, false
		}
		negProto := tlsConn.ConnectionState().NegotiatedProtocol
		h2OK := negProto == "h2"
		if h2OK {
			// Send RFC 9113 client preface + empty SETTINGS frame; catches proxies
			// (e.g. port-80 transparent HTTP proxies) that allow CONNECT+TLS then
			// reset immediately on HTTP/2 application bytes.
			const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"
			if _, werr := io.WriteString(tlsConn, h2Preface); werr != nil {
				h2OK = false
			} else {
				var hdr [9]byte
				if _, rerr := io.ReadFull(tlsConn, hdr[:]); rerr != nil || hdr[3] != 0x04 ||
					(hdr[5]&0x7f) != 0 || hdr[6] != 0 || hdr[7] != 0 || hdr[8] != 0 {
					h2OK = false
				}
			}
		}
		stopCancel()
		_ = tlsConn.Close()
		cancel2()
		if !h2OK {
			return FilteredUpstream{}, false
		}
	}

	return FilteredUpstream{
		RawURL:      raw,
		Label:       label,
		Colo:        colo,
		ProxyEgress: egress,
		RTT:         rtt,
	}, true
}

func isRestrictedLoc(loc string) bool {
	switch strings.ToUpper(strings.TrimSpace(loc)) {
	case "CN", "HK", "MO", "RU", "BY", "IR", "KP", "CU", "SY":
		return true
	default:
		return false
	}
}

func parseTraceLoc(body string) string {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if val, ok := strings.CutPrefix(line, "loc="); ok {
			return strings.TrimSpace(val)
		}
	}
	return ""
}

func probeTraceTCP(ctx context.Context, dialTCP tcpDialFunc) (v4, v6, colo, loc string) {
	conn, err := dialTCP(ctx, "tcp", "www.cloudflare.com:443")
	if err != nil {
		return "", "", "", ""
	}
	tlsConn := tls.Client(conn, &tls.Config{ServerName: "www.cloudflare.com"})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return "", "", "", ""
	}
	defer func() { _ = tlsConn.Close() }()
	dl := time.Now().Add(4 * time.Second)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = tlsConn.SetDeadline(dl)
	stopCancel := context.AfterFunc(ctx, func() { _ = tlsConn.Close() })
	defer stopCancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return "", "", "", ""
	}
	req.Header.Set("User-Agent", "opencode-warp")
	req.Header.Set("Connection", "close")
	if err := req.Write(tlsConn); err != nil {
		return "", "", "", ""
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	if err != nil {
		return "", "", "", ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", "", "", ""
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return "", "", "", ""
	}
	raw := string(b)
	v4, v6, colo = ParseTrace(raw)
	return v4, v6, colo, parseTraceLoc(raw)
}

func ipSubnet24(rawIP string) string {
	ip := net.ParseIP(rawIP)
	if ip == nil {
		return rawIP
	}
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d", v4[0], v4[1], v4[2])
	}
	return v6Prefix64(rawIP)
}

// chainedWarpDialer runs a full usque HTTP/2 MASQUE tunnel over a TCP upstream
// proxy (SOCKS5/HTTP), exposing a userspace netstack DialContext without root.
type chainedWarpDialer struct {
	tnet       *netstack.Net
	releaseTun chan struct{}
	cancel     context.CancelFunc
	doneCh     chan struct{}
	lifetime   context.Context
	ready      atomic.Bool
	dead       atomic.Bool
	reconnects atomic.Uint64
	closeOnce  sync.Once
}

func isAlwaysFatalChainedErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "x509:") ||
		strings.Contains(msg, "tls: access denied") ||
		strings.Contains(msg, "407 Proxy Authentication Required") ||
		strings.Contains(msg, "403 Forbidden")
}

func isFatalInitialChainedErr(err error) bool {
	if err == nil {
		return false
	}
	if isAlwaysFatalChainedErr(err) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "general SOCKS server failure") ||
		strings.Contains(msg, "no route to host") ||
		strings.Contains(msg, "network is unreachable")
}

func newChainedWarpDialer(ctx context.Context, tlsCfg *tls.Config, idn *identity, ep *net.TCPAddr, proxyURL string) (sessionDialer, error) {
	dialTCP, label, err := parseUpstreamTCPDialer(proxyURL)
	if err != nil {
		return nil, err
	}
	var localAddrs []netip.Addr
	if a, err := netip.ParseAddr(idn.cfg.IPv4); err == nil {
		localAddrs = append(localAddrs, a)
	}
	if a, err := netip.ParseAddr(idn.cfg.IPv6); err == nil {
		localAddrs = append(localAddrs, a)
	}
	if len(localAddrs) == 0 {
		return nil, fmt.Errorf("chained %s: no tunnel addresses in profile", label)
	}
	dnsAddrs := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")}
	tunDev, tnet, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, 1280)
	if err != nil {
		return nil, fmt.Errorf("chained %s netstack: %w", label, err)
	}

	tctx, cancel := context.WithCancel(context.Background())
	readyCh := make(chan struct{})
	fatalCh := make(chan struct{})
	doneCh := make(chan struct{})
	releaseTun := make(chan struct{})
	var readyOnce sync.Once
	var fatalOnce sync.Once
	var everReady atomic.Bool
	var lastErrMu sync.Mutex
	var lastDialErr error
	d := &chainedWarpDialer{
		tnet:       tnet,
		releaseTun: releaseTun,
		cancel:     cancel,
		lifetime:   tctx,
		doneCh:     doneCh,
	}

	go func() {
		defer close(doneCh)
		defer cancel()
		// Supervisor callbacks run serially. A timed-out outage cannot be
		// retroactively marked ready by a handshake racing its timer.
		var outage *time.Timer
		defer func() {
			if outage != nil {
				outage.Stop()
			}
		}()
		var lastReady time.Time
		rapidFlaps := 0
		api.MaintainTunnel(tctx, api.MaintainTunnelConfig{
			TLSConfig:        tlsCfg,
			Endpoint:         ep,
			UseHTTP2:         true,
			DialContext:      api.DialContextFunc(dialTCP),
			MTU:              1280,
			AlwaysReconnect:  true,
			ReconnectDelay:   500 * time.Millisecond,
			EstablishTimeout: 5 * time.Second,
			KeepalivePeriod:  30 * time.Second,
			Device:           api.NewNetstackAdapter(tunDev),
			// Keep readDevice draining tunDev until Pool closes all tracked conns
			// and invokes chainedWarpDialer.Close(), preventing netstack WriteNotify
			// "send on closed channel" panics during outage/flap retirement.
			CloseDevice: func() {
				<-releaseTun
				_ = tunDev.Close()
			},
			OnConnectError: func(err error) bool {
				lastErrMu.Lock()
				lastDialErr = err
				lastErrMu.Unlock()
				if isAlwaysFatalChainedErr(err) || (!everReady.Load() && isFatalInitialChainedErr(err)) {
					d.dead.Store(true)
					fatalOnce.Do(func() { close(fatalCh) })
					cancel()
					return true
				}
				return false
			},
			OnUnavailable: func() {
				d.ready.Store(false)
				if outage != nil {
					outage.Stop()
					outage = nil
				}
				if tctx.Err() == nil {
					outage = time.AfterFunc(30*time.Second, func() {
						d.dead.Store(true)
						cancel()
					})
				}
			},
			OnReady: func() {
				now := time.Now()
				if outage != nil {
					if !outage.Stop() {
						d.dead.Store(true)
						cancel()
						return
					}
					outage = nil
					d.reconnects.Add(1)
					if now.Sub(lastReady) < 20*time.Second {
						rapidFlaps++
					} else {
						rapidFlaps = 0
					}
					if rapidFlaps >= 3 {
						d.dead.Store(true)
						cancel()
						return
					}
				}
				lastReady = now
				everReady.Store(true)
				d.ready.Store(true)
				readyOnce.Do(func() { close(readyCh) })
			},
		})
	}()

	waitDur := 5500 * time.Millisecond
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl) - 2*time.Second; rem > 2*time.Second && rem < waitDur {
			waitDur = rem
		}
	}
	waitCtx, waitCancel := context.WithTimeout(ctx, waitDur)
	defer waitCancel()
	select {
	case <-readyCh:
		return d, nil
	case <-fatalCh:
		_ = d.Close()
		lastErrMu.Lock()
		cause := lastDialErr
		lastErrMu.Unlock()
		if cause != nil {
			return nil, fmt.Errorf("chained %s tunnel failed: %w", label, cause)
		}
		return nil, fmt.Errorf("chained %s tunnel failed", label)
	case <-doneCh:
		_ = d.Close()
		lastErrMu.Lock()
		cause := lastDialErr
		lastErrMu.Unlock()
		if cause != nil {
			return nil, fmt.Errorf("chained %s tunnel failed: %w", label, cause)
		}
		return nil, fmt.Errorf("chained %s tunnel stopped before readiness", label)
	case <-waitCtx.Done():
		_ = d.Close()
		lastErrMu.Lock()
		cause := lastDialErr
		lastErrMu.Unlock()
		if cause != nil && ctx.Err() == nil {
			return nil, fmt.Errorf("chained %s tunnel timeout: %w", label, cause)
		}
		return nil, fmt.Errorf("chained %s tunnel timeout: %w", label, waitCtx.Err())
	}
}

func (c *chainedWarpDialer) Healthy() bool {
	return c.ready.Load() && !c.dead.Load() && c.lifetime.Err() == nil
}

func (c *chainedWarpDialer) Reconnecting() bool {
	return !c.ready.Load() && !c.dead.Load() && c.lifetime.Err() == nil
}

func (c *chainedWarpDialer) ReconnectCount() uint64 { return c.reconnects.Load() }

func (c *chainedWarpDialer) DialContext(ctx context.Context, target string) (net.Conn, error) {
	if !c.Healthy() {
		return nil, net.ErrClosed
	}
	return c.tnet.DialContext(ctx, "tcp", target)
}

func (c *chainedWarpDialer) Close() error {
	c.closeOnce.Do(func() {
		c.dead.Store(true)
		c.cancel()
		close(c.releaseTun)
		select {
		case <-c.doneCh:
		case <-time.After(250 * time.Millisecond):
		}
	})
	return nil
}

type tcpSessionDialer struct {
	dial tcpDialFunc
}

func (t tcpSessionDialer) DialContext(ctx context.Context, target string) (net.Conn, error) {
	return t.dial(ctx, "tcp", target)
}

func (tcpSessionDialer) Close() error { return nil }
