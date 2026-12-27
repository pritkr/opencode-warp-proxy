package warp

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Diniboy1123/usque/api"
	quic "github.com/quic-go/quic-go"
)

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

// ParseTrace parses a Cloudflare /cdn-cgi/trace response body and returns its
// IPv4 address, IPv6 address, and PoP colo code.
func ParseTrace(body string) (v4, v6, colo string) {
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

func parseTrace(body string) (v4, v6, colo string) {
	return ParseTrace(body)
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
