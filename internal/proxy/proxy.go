// Package proxy is a persistent HTTP CONNECT listener on loopback.
//
// It tunnels traffic through a warp.Pool-shaped dialer (Acquire) while
// bypassing literal loopback/private targets direct — decided from the
// CONNECT authority string only, never via DNS resolution. Plain-HTTP
// absolute-URI requests are forwarded origin-form over the same dial path.
package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pritkr/opencode-warp-proxy/internal/netpolicy"
)

// DefaultAddr is the loopback listen address used when none is configured.
const DefaultAddr = "127.0.0.1:8118"

const (
	defaultDialTimeout = 12 * time.Second
	upstreamDrainGrace = 2 * time.Second
	maxPendingDials    = 1024
)

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// DialFunc dials host:port through a pooled session.
// Declared as a type alias so warp.Pool satisfies Pool and KeyedPool directly
// without a glue adapter.
type DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

// Pool is the minimal surface Server needs from warp.Pool.
type Pool interface {
	Acquire(ctx context.Context) (DialFunc, func(), error)
}

// KeyedPool is an optional extension of Pool supporting per-session sticky
// slot selection keyed by Proxy-Authorization username.
type KeyedPool interface {
	AcquireFor(ctx context.Context, key string) (DialFunc, func(), error)
}

// FailoverPool is an optional extension of Pool that rotates away from a
// stalled or broken session when an initial dial fails before response headers.
type FailoverPool interface {
	FailoverKey(ctx context.Context, key string)
}

// DialRecoveryOwner is an optional extension of Pool signaling that the pool
// itself already owns dial failover and retry, disabling proxy-level retries.
type DialRecoveryOwner interface {
	HandlesDialRecovery() bool
}

// Server serves HTTP proxy requests.
type Server struct {
	pool        Pool
	addr        string
	warpHosts   []string
	bypassHosts []string
	dialTimeout time.Duration
	dialSlots   chan struct{}
	baseCtx     context.Context
	baseCancel  context.CancelFunc

	mu     sync.Mutex
	ln     net.Listener
	conns  map[net.Conn]struct{}
	ups    map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
}

// New creates a Server on addr (default DefaultAddr when empty).
func New(pool Pool, addr string) *Server {
	if addr == "" {
		addr = DefaultAddr
	}
	baseCtx, baseCancel := context.WithCancel(context.Background())
	return &Server{
		pool:        pool,
		warpHosts:   netpolicy.ParseWarpHosts(os.Getenv("OPENCODE_WARP_HOSTS")),
		bypassHosts: netpolicy.ParseHostList(os.Getenv("OPENCODE_WARP_BYPASS_HOSTS")),
		dialSlots:   make(chan struct{}, maxPendingDials),
		addr:        addr,
		baseCtx:     baseCtx,
		baseCancel:  baseCancel,
		conns:       map[net.Conn]struct{}{},
		ups:         map[net.Conn]struct{}{},
	}
}

// Addr returns the actual listener address once serving, else the configured one.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return s.ln.Addr().String()
	}
	return s.addr
}

// ListenAndServe binds and serves until Shutdown.
func (s *Server) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// Serve accepts connections on ln until Shutdown or a listener error.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	s.ln = ln
	closed := s.closed
	s.mu.Unlock()
	if closed {
		_ = ln.Close()
		return nil
	}
	var tempDelay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed = s.closed
			s.mu.Unlock()
			if closed {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Temporary() {
				if tempDelay == 0 {
					tempDelay = 5 * time.Millisecond
				} else {
					tempDelay *= 2
				}
				if tempDelay > time.Second {
					tempDelay = time.Second
				}
				time.Sleep(tempDelay)
				continue
			}
			return err
		}
		tempDelay = 0
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		// Register before the goroutine starts so Shutdown can never miss
		// the conn or observe wg.Add after Wait has begun.
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return nil
		}
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.handleConn(conn)
	}
}

// Shutdown closes the listener and waits for active conns to finish or ctx
// to expire (on expiry tracked conns are force-closed).
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	if s.baseCancel != nil {
		s.baseCancel()
	}
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		s.mu.Lock()
		pending := make([]net.Conn, 0, len(s.conns)+len(s.ups))
		for c := range s.conns {
			pending = append(pending, c)
		}
		for c := range s.ups {
			pending = append(pending, c)
		}
		s.mu.Unlock()
		for _, c := range pending {
			_ = c.Close()
		}
		return ctx.Err()
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()

	br := bufio.NewReaderSize(conn, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	clientSide := &bufferedConn{Conn: conn, r: br}
	if req.Method == http.MethodConnect {
		s.handleConnect(clientSide, req)
		return
	}
	s.handlePlain(clientSide, req)
}

func (s *Server) handleConnect(client net.Conn, req *http.Request) {
	target := req.URL.Host
	if target == "" {
		target = req.Host
	}
	if target == "" {
		writeStatus(client, http.StatusBadRequest, "missing CONNECT target")
		return
	}
	target = withDefaultPort(target, "443")
	key := proxyAuthUser(req.Header.Get("Proxy-Authorization"))
	dialCtx, cancelDial := s.requestContext(req.Context())
	defer cancelDial()
	up, release, err := s.dialTargetFor(dialCtx, target, key)
	if err != nil {
		writeStatus(client, http.StatusBadGateway, "proxy dial failed")
		return
	}
	defer func() {
		closeDial(up, release)
		s.untrackUp(up)
	}()
	if !s.trackUp(up) {
		return
	}
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	relay(client, up)
}

func (s *Server) handlePlain(client net.Conn, req *http.Request) {
	scheme := req.URL.Scheme
	host := req.URL.Host
	if scheme == "" {
		// Origin-form has no authoritative target; treating Host as one
		// would make the proxy dial itself (loop).
		writeStatus(client, http.StatusBadRequest, "proxy requires absolute-form request URI")
		return
	}
	if host == "" {
		host = req.Host
	}
	if host == "" || scheme != "http" {
		writeStatus(client, http.StatusMethodNotAllowed, "only http proxying or CONNECT supported")
		return
	}
	target := withDefaultPort(host, "80")
	key := proxyAuthUser(req.Header.Get("Proxy-Authorization"))
	dialCtx, cancelDial := s.requestContext(req.Context())
	defer cancelDial()
	up, release, err := s.dialTargetFor(dialCtx, target, key)
	if err != nil {
		writeStatus(client, http.StatusBadGateway, "proxy dial failed")
		return
	}
	defer func() {
		closeDial(up, release)
		s.untrackUp(up)
	}()
	if !s.trackUp(up) {
		return
	}

	req.URL.Scheme = ""
	req.URL.Host = ""
	req.RequestURI = req.URL.RequestURI()
	if req.RequestURI == "" {
		req.RequestURI = "/"
	}
	req.Close = true
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	if err := req.Write(up); err != nil {
		return
	}
	bufPtr := copyBufPool.Get().(*[]byte)
	_, _ = io.CopyBuffer(client, up, *bufPtr)
	copyBufPool.Put(bufPtr)
}

func (s *Server) dialTarget(ctx context.Context, target string) (net.Conn, func(), error) {
	return s.dialTargetFor(ctx, target, "")
}

func (s *Server) requestContext(reqCtx context.Context) (context.Context, context.CancelFunc) {
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	if s.baseCtx == nil {
		return context.WithCancel(reqCtx)
	}
	ctx, cancel := context.WithCancel(reqCtx)
	stop := context.AfterFunc(s.baseCtx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func isLocalTargetDNSError(err error, target string) bool {
	return netpolicy.IsLocalTargetDNSError(err, target)
}

func (s *Server) dialTargetFor(ctx context.Context, target, key string) (net.Conn, func(), error) {
	timeout := s.dialTimeout
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	if bypass(target) || s.shouldBypassTarget(target) || !s.shouldWarpTarget(target) {
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "tcp", target)
		return conn, nil, err
	}
	if s.pool == nil {
		return nil, nil, fmt.Errorf("no warp pool configured")
	}
	// A single budget includes admission, acquisition, failover and establishment.
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case s.dialSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	type result struct {
		conn    net.Conn
		release func()
		err     error
	}
	// Bound even dialers that ignore cancellation. The worker owns both the
	// connection and lease until the caller accepts the unbuffered handoff.
	ch := make(chan result)
	go func() {
		defer func() { <-s.dialSlots }()
		conn, release, err := s.dialPooled(ctx, target, key)
		select {
		case ch <- result{conn, release, err}:
		case <-ctx.Done():
			closeDial(conn, release)
		}
	}()
	select {
	case res := <-ch:
		if err := ctx.Err(); err != nil {
			closeDial(res.conn, res.release)
			return nil, nil, err
		}
		return res.conn, res.release, res.err
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
}

func (s *Server) shouldBypassTarget(target string) bool {
	host := netpolicy.NormalizeTargetHost(target)
	if host == "" {
		return false
	}
	if len(s.bypassHosts) > 0 && netpolicy.HostMatchesAny(host, s.bypassHosts) {
		return true
	}
	// When an explicit OPENCODE_WARP_HOSTS allowlist is set, it governs routing.
	if len(s.warpHosts) > 0 {
		return false
	}
	return netpolicy.HostMatchesAny(host, netpolicy.DefaultBypassHosts)
}

func (s *Server) shouldWarpTarget(target string) bool {
	if len(s.warpHosts) == 0 {
		return true
	}
	host := netpolicy.NormalizeTargetHost(target)
	if host == "" {
		return false
	}
	return netpolicy.HostMatchesAny(host, s.warpHosts)
}

func closeDial(conn net.Conn, release func()) {
	if conn != nil {
		_ = conn.Close()
	}
	if release != nil {
		release()
	}
}

func (s *Server) dialPooled(ctx context.Context, target, key string) (net.Conn, func(), error) {
	fp, canRetry := s.pool.(FailoverPool)
	if owner, ok := s.pool.(DialRecoveryOwner); ok && owner.HandlesDialRecovery() {
		canRetry = false
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		var dial DialFunc
		var release func()
		var err error
		if kp, ok := s.pool.(KeyedPool); ok {
			dial, release, err = kp.AcquireFor(ctx, key)
		} else {
			dial, release, err = s.pool.Acquire(ctx)
		}
		if err != nil {
			return nil, nil, err
		}
		if err = ctx.Err(); err != nil {
			closeDial(nil, release)
			return nil, nil, err
		}
		conn, err := dial(ctx, "tcp", target)
		if err == nil {
			return conn, release, nil
		}
		closeDial(conn, release)
		if !canRetry || ctx.Err() != nil || errors.Is(err, context.Canceled) || isLocalTargetDNSError(err, target) {
			return nil, nil, err
		}
		canRetry = false
		fp.FailoverKey(ctx, key)
	}
}

func proxyAuthUser(hdr string) string {
	const prefix = "Basic "
	if len(hdr) <= len(prefix) || !strings.EqualFold(hdr[:len(prefix)], prefix) {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdr[len(prefix):]))
	if err != nil {
		return ""
	}
	user, _, _ := strings.Cut(string(raw), ":")
	if unescaped, err := url.PathUnescape(user); err == nil {
		return unescaped
	}
	return user
}

func bypass(authority string) bool {
	return netpolicy.IsBypassAuthority(authority)
}

func withDefaultPort(authority, port string) string {
	if _, _, err := net.SplitHostPort(authority); err == nil {
		return authority
	}
	return net.JoinHostPort(strings.Trim(authority, "[]"), port)
}

// bufferedConn reads from r (which may hold bytes buffered past the request
// headers, e.g. a pipelined TLS ClientHello) and writes to the raw conn.
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func (s *Server) trackUp(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || c == nil {
		return false
	}
	s.ups[c] = struct{}{}
	return true
}

func (s *Server) untrackUp(c net.Conn) {
	if c == nil {
		return
	}
	s.mu.Lock()
	delete(s.ups, c)
	s.mu.Unlock()
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return b.Conn.Close()
}

// Client EOF can precede a long response. Upstream EOF bounds only the
// remaining upload. A fatal copy error interrupts both directions immediately.
func relay(client, upstream net.Conn) {
	done := make(chan error, 2)
	copyTo := func(dst, src net.Conn, response bool) {
		bufPtr := copyBufPool.Get().(*[]byte)
		_, err := io.CopyBuffer(dst, src, *bufPtr)
		copyBufPool.Put(bufPtr)
		if err == nil {
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				err = cw.CloseWrite()
			} else {
				err = dst.Close()
			}
		}
		if err == nil && response {
			deadline := time.Now().Add(upstreamDrainGrace)
			_ = client.SetReadDeadline(deadline)
			_ = upstream.SetWriteDeadline(deadline)
		}
		done <- err
	}
	go copyTo(upstream, client, false)
	go copyTo(client, upstream, true)
	if err := <-done; err != nil {
		_ = client.Close()
		_ = upstream.Close()
	}
	<-done
}

func writeStatus(w io.Writer, code int, msg string) {
	body := msg + "\n"
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(body), body)
}
