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
	"strings"
	"sync"
	"time"
)

// DefaultAddr is the loopback listen address used when none is configured.
const DefaultAddr = "127.0.0.1:8118"

const defaultDialTimeout = 8 * time.Second

// DialFunc dials host:port through a pooled session.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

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

// Server serves HTTP proxy requests.
type Server struct {
	pool        Pool
	addr        string
	dialTimeout time.Duration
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
		pool:       pool,
		addr:       addr,
		baseCtx:    baseCtx,
		baseCancel: baseCancel,
		conns:      map[net.Conn]struct{}{},
		ups:        map[net.Conn]struct{}{},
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
		for c := range s.conns {
			_ = c.Close()
		}
		for c := range s.ups {
			_ = c.Close()
		}
		s.mu.Unlock()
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
	s.trackUp(up)
	defer func() {
		_ = up.Close()
		s.untrackUp(up)
		if release != nil {
			release()
		}
	}()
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
	s.trackUp(up)
	defer func() {
		_ = up.Close()
		s.untrackUp(up)
		if release != nil {
			release()
		}
	}()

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
	_, _ = io.Copy(client, up)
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
	if err == nil {
		return false
	}
	if strings.Contains(err.Error(), "DNS resolution failed") {
		return true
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

func (s *Server) dialTargetFor(ctx context.Context, target, key string) (net.Conn, func(), error) {
	timeout := s.dialTimeout
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	if bypass(target) {
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "tcp", target)
		return conn, nil, err
	}
	if s.pool == nil {
		return nil, nil, fmt.Errorf("no warp pool configured")
	}
	acquire := func(acqCtx context.Context) (DialFunc, func(), error) {
		if kp, ok := s.pool.(KeyedPool); ok {
			return kp.AcquireFor(acqCtx, key)
		}
		return s.pool.Acquire(acqCtx)
	}
	acqTimeout := timeout
	if acqTimeout < 12*time.Second && s.dialTimeout <= 0 {
		acqTimeout = 12 * time.Second
	}
	for attempt := range 3 {
		acqCtx, acqCancel := context.WithTimeout(ctx, acqTimeout)
		dial, release, err := acquire(acqCtx)
		acqCancel()
		if err != nil {
			return nil, nil, err
		}
		dialCtx, dialCancel := context.WithTimeout(ctx, timeout)
		type dialRes struct {
			conn net.Conn
			err  error
		}
		ch := make(chan dialRes, 1)
		go func() {
			c, derr := dial(dialCtx, "tcp", target)
			ch <- dialRes{c, derr}
		}()
		timer := time.NewTimer(timeout)
		var conn net.Conn
		timedOut := false
		select {
		case res := <-ch:
			timer.Stop()
			conn, err = res.conn, res.err
		case <-timer.C:
			timedOut = true
			dialCancel()
			go func(rel func()) {
				defer func() {
					_ = recover()
					rel()
				}()
				if res := <-ch; res.conn != nil {
					_ = res.conn.Close()
				}
			}(release)
			err = fmt.Errorf("proxy dial timeout after %s", timeout)
		case <-ctx.Done():
			timedOut = true
			timer.Stop()
			dialCancel()
			go func(rel func()) {
				defer func() {
					_ = recover()
					rel()
				}()
				if res := <-ch; res.conn != nil {
					_ = res.conn.Close()
				}
			}(release)
			err = ctx.Err()
		}
		if err == nil {
			dialCancel()
			return conn, release, nil
		}
		dialCancel()
		if attempt < 2 && ctx.Err() == nil && !isLocalTargetDNSError(err, target) {
			if fp, ok := s.pool.(FailoverPool); ok {
				failCtx, failCancel := context.WithTimeout(ctx, 15*time.Second)
				fp.FailoverKey(failCtx, key)
				failCancel()
				if !timedOut {
					release()
				}
				continue
			}
		}
		if !timedOut {
			release()
		}
		return nil, nil, err
	}
	return nil, nil, fmt.Errorf("proxy dial failed")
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

// bypass reports whether authority (host or host:port) must be dialed
// direct. Decided from the literal authority string only — no DNS lookup:
// localhost names, and literal loopback/private/link-local/ULA/CGNAT IPs.
func bypass(authority string) bool {
	host := authority
	if h, _, err := net.SplitHostPort(authority); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	host = strings.Trim(host, "[]")
	if zoneIdx := strings.IndexByte(host, '%'); zoneIdx >= 0 {
		host = host[:zoneIdx]
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true // CGNAT 100.64.0.0/10
	}
	return false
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

func (s *Server) trackUp(c net.Conn) {
	if c == nil {
		return
	}
	s.mu.Lock()
	if s.ups != nil {
		s.ups[c] = struct{}{}
	}
	s.mu.Unlock()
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

// relay copies both directions, propagating half-closes, then returns when
// both directions have finished. Callers close both conns.
func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(b, a)
		closeWrite(b)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(a, b)
		closeWrite(a)
		done <- struct{}{}
	}()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else {
		_ = c.Close()
	}
}

func writeStatus(w io.Writer, code int, msg string) {
	body := msg + "\n"
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(body), body)
}
