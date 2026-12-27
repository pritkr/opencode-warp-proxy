package warp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	usqueconfig "github.com/Diniboy1123/usque/config"
)

type egressTriple struct{ v4, v6, colo string }

type fakeDialer struct {
	ep       string
	eg       egressTriple
	closed   atomic.Bool
	failNext atomic.Int32 // number of upcoming DialContext calls to fail
	mu       sync.Mutex
	targets  []string
}

func (f *fakeDialer) DialContext(ctx context.Context, target string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.closed.Load() {
		return nil, fmt.Errorf("dialer closed")
	}
	if f.failNext.Add(-1) >= 0 {
		return nil, fmt.Errorf("stale session %s: dial failed", f.ep)
	}
	f.mu.Lock()
	f.targets = append(f.targets, target)
	f.mu.Unlock()
	a, b := net.Pipe()
	_ = b.Close()
	return a, nil
}

func (f *fakeDialer) Close() error {
	f.closed.Store(true)
	return nil
}

func (f *fakeDialer) dialed() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.targets...)
}

type fakeFactory struct {
	mu       sync.Mutex
	created  []*fakeDialer
	egs      []egressTriple
	failNext atomic.Int32 // copied to each created dialer
}

func (f *fakeFactory) create(_ context.Context, ep endpoint) (sessionDialer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var eg egressTriple
	if len(f.created) < len(f.egs) {
		eg = f.egs[len(f.created)]
	}
	d := &fakeDialer{ep: ep.label, eg: eg}
	if n := f.failNext.Load(); n > 0 {
		d.failNext.Store(n)
	}
	f.created = append(f.created, d)
	return d, nil
}

func (f *fakeFactory) snapshot() []*fakeDialer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*fakeDialer(nil), f.created...)
}

func fakeProbe(_ context.Context, d sessionDialer) (string, string, string) {
	fd := d.(*fakeDialer)
	return fd.eg.v4, fd.eg.v6, fd.eg.colo
}

func mkEndpoint(ip string) endpoint {
	return endpoint{udp: &net.UDPAddr{IP: net.ParseIP(ip), Port: 443}, label: net.JoinHostPort(ip, "443")}
}

func newTestPool(ff *fakeFactory, ips ...string) *Pool {
	eps := make([]endpoint, len(ips))
	for i, ip := range ips {
		eps[i] = mkEndpoint(ip)
	}
	return newPoolWithFactory(eps, ff.create, fakeProbe)
}

func poolWithCurrent(t *testing.T, p *Pool) *sessionState {
	t.Helper()
	_ = p.lockCreate(context.Background())
	sess, err := p.createSessionLocked(context.Background())
	p.unlockCreate()
	if err != nil {
		t.Fatalf("create initial session: %v", err)
	}
	p.mu.Lock()
	p.active = []*sessionState{sess}
	p.mu.Unlock()
	return sess
}

func TestAcquireDialAndRelease(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{{v4: "203.0.113.7", colo: "DEL"}}}
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2")
	defer func() { _ = p.Close() }()

	dial, release, err := p.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	conn, err := dial(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("DialFunc: %v", err)
	}
	_ = conn.Close()
	if got := ff.snapshot()[0].dialed(); len(got) != 1 || got[0] != "example.com:443" {
		t.Fatalf("dialed targets = %v, want [example.com:443]", got)
	}
	st := p.Status()
	if len(st) != 1 || !st[0].Active || st[0].ActiveConns != 1 || st[0].EgressV4 != "203.0.113.7" || st[0].Colo != "DEL" {
		t.Fatalf("Status after acquire = %+v", st)
	}
	release()
	release() // idempotent
	st = p.Status()
	if st[0].ActiveConns != 0 {
		t.Fatalf("ActiveConns after release = %d, want 0", st[0].ActiveConns)
	}
}

func TestDialRecoveryAfterSessionFailure(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{
		{v4: "203.0.113.7", colo: "DEL"},
		{v4: "203.0.113.9", colo: "FRA"},
	}}
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2")
	defer func() { _ = p.Close() }()
	first := poolWithCurrent(t, p)

	dial, release, err := p.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	ff.snapshot()[0].failNext.Store(1) // bound session is stale
	conn, err := dial(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("DialFunc retry: %v", err)
	}
	_ = conn.Close()

	created := ff.snapshot()
	if len(created) != 2 {
		t.Fatalf("created %d sessions, want 2 (initial + one rotate)", len(created))
	}
	if got := created[0].dialed(); len(got) != 0 {
		t.Fatalf("old session dialed %v, want no successful dials", got)
	}
	if got := created[1].dialed(); len(got) != 1 || got[0] != "example.com:443" {
		t.Fatalf("new session dialed %v, want [example.com:443]", got)
	}
	p.mu.Lock()
	var second *sessionState
	if len(p.active) > 0 {
		second = p.active[0]
	}
	p.mu.Unlock()
	if second == nil || second == first {
		t.Fatalf("current after recovery = %v, want new session", second)
	}
	if first.refs.Load() != 0 || second.refs.Load() != 1 {
		t.Fatalf("refs before release = old %d new %d, want 0/1", first.refs.Load(), second.refs.Load())
	}
	if !created[0].closed.Load() {
		t.Fatal("expected old session closed immediately after recovery release")
	}
	st := p.Status()
	if len(st) != 1 || !st[0].Active || st[0].ActiveConns != 1 {
		t.Fatalf("Status before release = %+v, want single active new (1 conn)", st)
	}
	release()
	release() // idempotent
	if first.refs.Load() != 0 || second.refs.Load() != 0 {
		t.Fatalf("refs after release = old %d new %d, want 0/0", first.refs.Load(), second.refs.Load())
	}
	if !created[0].closed.Load() {
		t.Fatal("old session not closed after release drained it")
	}
	if created[1].closed.Load() {
		t.Fatal("new session closed after release")
	}
	if st := p.Status(); len(st) != 1 || !st[0].Active || st[0].ActiveConns != 0 {
		t.Fatalf("Status after release = %+v, want only new session with 0 conns", st)
	}
}

func TestDialRecoveryFailureReturnsOriginalError(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{
		{v4: "203.0.113.7", colo: "DEL"},
		{v4: "203.0.113.9", colo: "FRA"},
	}}
	ff.failNext.Store(1) // every created dialer fails its first dial
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2")
	defer func() { _ = p.Close() }()
	first := poolWithCurrent(t, p)

	dial, release, err := p.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if _, err := dial(context.Background(), "tcp", "example.com:443"); err == nil {
		t.Fatal("DialFunc succeeded, want error when all sessions fail dial")
	} else if !strings.Contains(err.Error(), "192.0.2.1:443") {
		t.Fatalf("DialFunc error = %q, want original bound-session error (192.0.2.1:443)", err)
	}
	created := ff.snapshot()
	if len(created) != 2 {
		t.Fatalf("created %d sessions, want 2 (initial + one rotate candidate, no retry loop)", len(created))
	}
	p.mu.Lock()
	var cur *sessionState
	if len(p.active) > 0 {
		cur = p.active[0]
	}
	p.mu.Unlock()
	if cur == nil || cur == first {
		t.Fatalf("current after failed recovery = %v, want newest session", cur)
	}
	if first.refs.Load() != 1 || cur.refs.Load() != 0 {
		t.Fatalf("refs before release = old %d new %d, want 1/0 (failed recovery ref released immediately)", first.refs.Load(), cur.refs.Load())
	}
	if ff.snapshot()[0].closed.Load() {
		t.Fatal("old session closed before release")
	}
	release()
	if first.refs.Load() != 0 || cur.refs.Load() != 0 {
		t.Fatalf("refs after release = old %d new %d, want 0/0", first.refs.Load(), cur.refs.Load())
	}
	if !ff.snapshot()[0].closed.Load() {
		t.Fatal("old session not closed after release drained it")
	}
	if st := p.Status(); len(st) != 1 || st[0].ActiveConns != 0 {
		t.Fatalf("Status after release = %+v, want only new session with 0 conns", st)
	}
	if got := len(ff.snapshot()); got != 2 {
		t.Fatalf("created %d sessions after release, want 2", got)
	}
}

func TestDialNoRotateOnContextCancel(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{
		{v4: "203.0.113.7", colo: "DEL"},
		{v4: "203.0.113.9", colo: "FRA"},
	}}
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2")
	defer func() { _ = p.Close() }()
	first := poolWithCurrent(t, p)

	dial, release, err := p.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	ff.snapshot()[0].failNext.Store(1) // would fail even without cancellation
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conn, err := dial(ctx, "tcp", "example.com:443")
	if err == nil {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatal("DialFunc with cancelled ctx succeeded, want error")
	}
	if conn != nil {
		t.Fatalf("conn = %v, want nil on cancelled dial", conn)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("DialFunc error = %v, want context.Canceled", err)
	}
	if got := len(ff.snapshot()); got != 1 {
		t.Fatalf("created %d sessions after cancelled dial, want 1 (no rotate)", got)
	}
	if got := first.refs.Load(); got != 1 {
		t.Fatalf("bound session refs = %d before release, want 1", got)
	}
	release()
	if got := first.refs.Load(); got != 0 {
		t.Fatalf("bound session refs = %d after release, want 0", got)
	}
	if ff.snapshot()[0].closed.Load() {
		t.Fatal("session closed after release; it is still current, not draining")
	}
	if st := p.Status(); len(st) != 1 || !st[0].Active || st[0].ActiveConns != 0 {
		t.Fatalf("Status after release = %+v, want current session with 0 conns", st)
	}
}

func TestRotateDrainsOldAfterRelease(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{
		{v4: "203.0.113.7", colo: "DEL"},
		{v4: "203.0.113.9", colo: "FRA"},
	}}
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2")
	defer func() { _ = p.Close() }()
	poolWithCurrent(t, p)

	_, release, err := p.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	info, err := p.Rotate(context.Background())
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if !info.Active || info.EgressV4 != "203.0.113.9" {
		t.Fatalf("Rotate info = %+v", info)
	}
	st := p.Status()
	if len(st) != 2 {
		t.Fatalf("Status len = %d, want 2 (draining old + new)", len(st))
	}
	if st[0].Active {
		t.Fatalf("old session still Active: %+v", st[0])
	}
	if ff.snapshot()[0].closed.Load() {
		t.Fatal("old session closed while conn held")
	}
	release()
	if !ff.snapshot()[0].closed.Load() {
		t.Fatal("old session not closed after release")
	}
	if st = p.Status(); len(st) != 1 {
		t.Fatalf("Status len after drain = %d, want 1", len(st))
	}
}

func TestRotateSkipsDuplicateEgress(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{
		{v4: "203.0.113.7", colo: "DEL"},
		{v4: "203.0.113.7", colo: "DEL"}, // duplicate via ep2: discard
		{v4: "203.0.113.9", colo: "FRA"}, // new egress via ep3: accept
	}}
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2", "192.0.2.3")
	defer func() { _ = p.Close() }()
	poolWithCurrent(t, p)

	info, err := p.Rotate(context.Background())
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if info.EgressV4 != "203.0.113.9" || info.Endpoint != "192.0.2.3:443" {
		t.Fatalf("Rotate info = %+v, want v4 203.0.113.9 via ep3", info)
	}
	created := ff.snapshot()
	if len(created) != 3 {
		t.Fatalf("created %d sessions, want 3", len(created))
	}
	if !created[1].closed.Load() {
		t.Fatal("duplicate-egress candidate was not closed")
	}
	if st := p.Status(); len(st) != 1 {
		t.Fatalf("Status len = %d, want 1", len(st))
	}
}

func TestRotateAcceptsUnverifiedAsLastResort(t *testing.T) {
	ff := &fakeFactory{} // all probes return empty egress
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2")
	defer func() { _ = p.Close() }()
	poolWithCurrent(t, p)

	info, err := p.Rotate(context.Background())
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if !info.Active {
		t.Fatalf("Rotate info not Active: %+v", info)
	}
	if st := p.Status(); len(st) != 1 {
		t.Fatalf("Status len = %d, want 1", len(st))
	}
}

func TestCloseIdempotentAndAcquireAfterClose(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{{v4: "203.0.113.7", colo: "DEL"}}}
	p := newTestPool(ff, "192.0.2.1")
	poolWithCurrent(t, p)
	if _, _, err := p.Acquire(context.Background()); err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if !ff.snapshot()[0].closed.Load() {
		t.Fatal("session dialer not closed")
	}
	if _, _, err := p.Acquire(context.Background()); err == nil {
		t.Fatal("Acquire after Close succeeded, want error")
	}
	if _, err := p.Rotate(context.Background()); err == nil {
		t.Fatal("Rotate after Close succeeded, want error")
	}
	if st := p.Status(); len(st) != 0 {
		t.Fatalf("Status after Close len = %d, want 0", len(st))
	}
}

func TestConcurrentAcquireRotateClose(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{
		{v4: "203.0.113.7", colo: "DEL"},
		{v4: "203.0.113.9", colo: "FRA"},
	}}
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2")
	poolWithCurrent(t, p)

	var stop atomic.Bool
	var wg sync.WaitGroup

	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				dial, release, err := p.Acquire(context.Background())
				if err != nil {
					return
				}
				if conn, derr := dial(context.Background(), "tcp", "example.com:443"); derr == nil {
					_ = conn.Close()
				}
				release()
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			if _, err := p.Rotate(context.Background()); err != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			_ = p.Status()
		}
	}()

	time.Sleep(400 * time.Millisecond)
	stop.Store(true)
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	wg.Wait()

	if _, _, err := p.Acquire(context.Background()); err == nil {
		t.Fatal("Acquire after Close succeeded, want error")
	}
	if _, err := p.Rotate(context.Background()); err == nil {
		t.Fatal("Rotate after Close succeeded, want error")
	}
	if st := p.Status(); len(st) != 0 {
		t.Fatalf("Status after Close len = %d, want 0", len(st))
	}
}

func TestParseTrace(t *testing.T) {
	v4, v6, colo := parseTrace("fl=1\nip=203.0.113.7\ncolo=LHR\ntls=TLSv1.3\n")
	if v4 != "203.0.113.7" || v6 != "" || colo != "LHR" {
		t.Fatalf("parseTrace v4 = %q %q %q", v4, v6, colo)
	}
	v4, v6, colo = parseTrace("ip=2606:4700:4700::1001\ncolo=FRA\n")
	if v4 != "" || v6 != "2606:4700:4700::1001" || colo != "FRA" {
		t.Fatalf("parseTrace v6 = %q %q %q", v4, v6, colo)
	}
}

func TestEgressDiffers(t *testing.T) {
	base := SessionInfo{EgressV4: "203.0.113.7", EgressV6: "2606:4700:4700::1", Colo: "DEL"}
	cases := []struct {
		name string
		b    SessionInfo
		want bool
	}{
		{"same", SessionInfo{EgressV4: "203.0.113.7", EgressV6: "2606:4700:4700::99", Colo: "DEL"}, false},
		{"diff v4", SessionInfo{EgressV4: "203.0.113.8", EgressV6: base.EgressV6, Colo: "DEL"}, true},
		{"diff colo", SessionInfo{EgressV4: base.EgressV4, EgressV6: base.EgressV6, Colo: "FRA"}, true},
		{"diff v6 /64", SessionInfo{EgressV4: base.EgressV4, EgressV6: "2606:4700:4701::1", Colo: "DEL"}, true},
		{"empty other", SessionInfo{}, false},
	}
	for _, tc := range cases {
		if got := egressDiffers(base, tc.b); got != tc.want {
			t.Errorf("%s: egressDiffers = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestParseEndpointIP(t *testing.T) {
	cases := map[string]string{
		"162.159.198.1:0":               "162.159.198.1",
		"162.159.198.1:443":             "162.159.198.1",
		"162.159.198.1":                 "162.159.198.1",
		"[2606:4700:4700::1001]:0":      "2606:4700:4700::1001",
		"[2606:4700:4700::1001]:443":    "2606:4700:4700::1001",
		"2606:4700:4700::1001":          "2606:4700:4700::1001",
		"engage.cloudflareclient.com:0": "engage.cloudflareclient.com",
	}
	for in, want := range cases {
		if got := parseEndpointIP(in); got != want {
			t.Errorf("parseEndpointIP(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestProfileSaveLoadRoundtrip(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	cfg := usqueconfig.Config{
		PrivateKey:     base64.StdEncoding.EncodeToString(privDER),
		EndpointV4:     "162.159.198.1",
		EndpointV6:     "2606:4700:4700::1001",
		EndpointPubKey: string(pemBytes),
		ID:             "device-123",
		AccessToken:    "token-abc",
		IPv4:           "172.16.0.2",
		IPv6:           "2606:4700:4700::2",
	}
	path := filepath.Join(t.TempDir(), "sub", "warp.json")
	if err := saveProfile(path, cfg); err != nil {
		t.Fatalf("saveProfile: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("profile mode = %o, want 600", fi.Mode().Perm())
	}
	idn, err := loadOrRegisterIdentity(path)
	if err != nil {
		t.Fatalf("loadOrRegisterIdentity: %v", err)
	}
	if idn.cfg.ID != "device-123" || idn.priv == nil || idn.peer == nil {
		t.Fatalf("identity = %+v priv=%v peer=%v", idn.cfg.ID, idn.priv != nil, idn.peer != nil)
	}
	eps := buildEndpoints(idn.cfg)
	if len(eps) != 2 || eps[0].label != "162.159.198.1:443" {
		t.Fatalf("endpoints = %+v", eps)
	}
}

func TestRotateClosesPinnedConns(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{
		{v4: "203.0.113.7", colo: "DEL"},
		{v4: "203.0.113.9", colo: "FRA"},
	}}
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2")
	defer func() { _ = p.Close() }()
	poolWithCurrent(t, p)

	dial, release, err := p.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer release()
	conn, err := dial(context.Background(), "tcp", "opencode.ai:443")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := p.Rotate(context.Background()); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if _, werr := conn.Write([]byte("ping")); werr == nil {
		t.Fatal("conn.Write succeeded after Rotate; want closed conn")
	}
}

func TestAcquireForStickyAndRotateKeyIsolated(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{
		{v6: "2a09:bac1:1::1", colo: "DEL"},
		{v6: "2a09:bac5:1::1", colo: "DEL"},
		{v6: "2a09:bac5:2::2", colo: "SIN"},
	}}
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2")
	defer func() { _ = p.Close() }()

	// Seed 2 active slots.
	_ = p.lockCreate(context.Background())
	s1, err := p.createSessionLocked(context.Background())
	if err != nil {
		p.unlockCreate()
		t.Fatalf("create s1: %v", err)
	}
	s2, err := p.createSessionLocked(context.Background())
	p.unlockCreate()
	if err != nil {
		t.Fatalf("create s2: %v", err)
	}
	p.mu.Lock()
	p.active = []*sessionState{s1, s2}
	p.mu.Unlock()

	dA, relA, err := p.AcquireFor(context.Background(), "ses-A")
	if err != nil {
		t.Fatalf("AcquireFor ses-A: %v", err)
	}
	defer relA()
	cA, err := dA(context.Background(), "tcp", "opencode.ai:443")
	if err != nil {
		t.Fatalf("dial A: %v", err)
	}
	defer func() { _ = cA.Close() }()

	dB, relB, err := p.AcquireFor(context.Background(), "ses-B")
	if err != nil {
		t.Fatalf("AcquireFor ses-B: %v", err)
	}
	defer relB()
	cB, err := dB(context.Background(), "tcp", "opencode.ai:443")
	if err != nil {
		t.Fatalf("dial B: %v", err)
	}
	defer func() { _ = cB.Close() }()

	// Sticky check: another AcquireFor("ses-A") must stay on the same slot.
	dA2, relA2, err := p.AcquireFor(context.Background(), "ses-A")
	if err != nil {
		t.Fatalf("AcquireFor ses-A 2: %v", err)
	}
	defer relA2()
	if _, err := dA2(context.Background(), "tcp", "opencode.ai:443"); err != nil {
		t.Fatalf("dial A2: %v", err)
	}
	// s1 had 2 dials for ses-A; s2 had 1 dial for ses-B.
	created := ff.snapshot()
	if len(created[0].dialed()) != 2 || len(created[1].dialed()) != 1 {
		t.Fatalf("sticky routing failed: s1 dials=%d s2 dials=%d", len(created[0].dialed()), len(created[1].dialed()))
	}

	// Rotate ONLY ses-A's slot: s1 must be draining with 0 tracked conns,
	// while s2 must stay non-draining with cB still tracked & dialer open!
	info, debounced, err := p.RotateKey(context.Background(), "ses-A")
	if err != nil || debounced {
		t.Fatalf("RotateKey(ses-A) = (%+v, %v, %v), want rotated", info, debounced, err)
	}
	if !s1.draining.Load() {
		t.Fatal("s1.draining = false after RotateKey(ses-A), want true")
	}
	s1.connMu.Lock()
	s1Conns := len(s1.conns)
	s1.connMu.Unlock()
	if s1Conns != 0 {
		t.Fatalf("s1 tracked conns = %d after RotateKey(ses-A), want 0", s1Conns)
	}
	if s2.draining.Load() || created[1].closed.Load() {
		t.Fatalf("innocent s2 affected: draining=%v dialerClosed=%v", s2.draining.Load(), created[1].closed.Load())
	}
	s2.connMu.Lock()
	s2Conns := len(s2.conns)
	s2.connMu.Unlock()
	if s2Conns != 1 {
		t.Fatalf("s2 tracked conns = %d, want 1 (innocent conn preserved)", s2Conns)
	}
}

func TestRotateKeyStandbyAndConcurrentDebounce(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{
		{v6: "2a09:bac1:1::1", colo: "DEL"},
		{v6: "2a09:bac5:2::2", colo: "SIN"},
	}}
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2")
	defer func() { _ = p.Close() }()

	_ = p.lockCreate(context.Background())
	s1, err := p.createSessionLocked(context.Background())
	if err != nil {
		p.unlockCreate()
		t.Fatalf("create s1: %v", err)
	}
	sb, err := p.createSessionLocked(context.Background())
	p.unlockCreate()
	if err != nil {
		t.Fatalf("create sb: %v", err)
	}
	p.mu.Lock()
	p.active = []*sessionState{s1}
	p.standby = []*sessionState{sb}
	p.mu.Unlock()

	_, rel1, err := p.AcquireFor(context.Background(), "ses-1")
	if err != nil {
		t.Fatalf("AcquireFor ses-1: %v", err)
	}
	defer rel1()
	_, rel2, err := p.AcquireFor(context.Background(), "ses-2")
	if err != nil {
		t.Fatalf("AcquireFor ses-2: %v", err)
	}
	defer rel2()

	// Rotate ses-1: should promote standby sb without calling factory again.
	before := len(ff.snapshot())
	info1, deb1, err := p.RotateKey(context.Background(), "ses-1")
	if err != nil || deb1 || info1.ID != sb.info.ID {
		t.Fatalf("RotateKey(ses-1) = (%+v, %v, %v), want standby ID %d", info1, deb1, err, sb.info.ID)
	}
	if after := len(ff.snapshot()); after != before {
		t.Fatalf("standby promotion called factory (%d -> %d)", before, after)
	}

	// Simulate ses-2 still holding a stale reference to s1 and calling RotateKey:
	// should debounce to sb without creating another session.
	p.mu.Lock()
	p.setBindingLocked("ses-2", s1, time.Now())
	p.mu.Unlock()
	info2, deb2, err := p.RotateKey(context.Background(), "ses-2")
	if err != nil || !deb2 || info2.ID != sb.info.ID {
		t.Fatalf("RotateKey(ses-2) = (%+v, %v, %v), want debounced=true ID=%d", info2, deb2, err, sb.info.ID)
	}
}

func TestRotateContinuesAfterCreateErrorAndClearsClosedCand(t *testing.T) {
	var calls atomic.Int32
	var s1, s2 *fakeDialer
	p := newPoolWithFactory(
		[]endpoint{{label: "ep1"}, {label: "ep2"}},
		func(ctx context.Context, ep endpoint) (sessionDialer, error) {
			n := calls.Add(1)
			switch n {
			case 1:
				s1 = &fakeDialer{ep: ep.label}
				return s1, nil
			case 2:
				return nil, errors.New("transient create error")
			case 3:
				s2 = &fakeDialer{ep: ep.label}
				return s2, nil
			default:
				return nil, errors.New("late create error")
			}
		},
		func(ctx context.Context, d sessionDialer) (string, string, string) {
			fd := d.(*fakeDialer)
			if fd == s1 || fd == s2 {
				return "203.0.113.1", "2001:db8:1::1", "DEL"
			}
			return "203.0.113.2", "2001:db8:2::1", "DEL"
		},
	)
	defer func() { _ = p.Close() }()
	poolWithCurrent(t, p)

	// Rotate once: attempt 0 errors, attempt 1 succeeds with identical egress
	// (closed + cand=nil), attempt 2 errors -> must return error, NOT install closed s2.
	if _, err := p.Rotate(context.Background()); err == nil {
		t.Fatal("expected Rotate to fail when all usable candidates were closed or errored")
	}
	if s2 == nil || !s2.closed.Load() {
		t.Fatal("expected closed candidate s2")
	}
	st := p.Status()
	if len(st) != 1 || st[0].ID != 1 {
		t.Fatalf("Status = %+v, want original active session ID 1", st)
	}
}

func TestActiveV6CooldownsSweepsExpired(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	now := time.Now()
	p.mu.Lock()
	if p.cooldowns == nil {
		p.cooldowns = make(map[string]time.Time)
	}
	p.cooldowns["v6:2001:0db8:0000:0001"] = now.Add(-time.Second)
	p.cooldowns["v6:2001:0db8:0000:0002"] = now.Add(time.Minute)
	got := p.activeV6CooldownsLocked(now)
	_, expiredStillPresent := p.cooldowns["v6:2001:0db8:0000:0001"]
	p.mu.Unlock()

	if got != 1 {
		t.Fatalf("activeV6CooldownsLocked = %d, want 1", got)
	}
	if expiredStillPresent {
		t.Fatal("expected expired v6 cooldown to be deleted during scan")
	}
}

func TestRotateKeyKeepsZeroRefKeyedSlot(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2", "192.0.2.3")
	defer func() { _ = p.Close() }()

	s1 := poolWithCurrent(t, p)
	ctx := context.Background()
	if err := p.lockCreate(ctx); err != nil {
		t.Fatal(err)
	}
	s2, err := p.createSessionLocked(ctx)
	p.unlockCreate()
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.active = append(p.active, s2)
	p.setBindingLocked("ses-A", s1, time.Now())
	s2.refs.Store(2) // Innocent active agent B has open tunnels on s2.
	p.mu.Unlock()

	info, debounced, err := p.RotateKey(ctx, "ses-A")
	if err != nil || debounced {
		t.Fatalf("RotateKey = (%+v, %v, %v), want rotated", info, debounced, err)
	}

	p.mu.Lock()
	s2StillActive := p.isActiveLocked(s2)
	s1StillActive := p.isActiveLocked(s1)
	p.mu.Unlock()
	if !s2StillActive {
		t.Fatal("expected innocent slot s2 to remain active")
	}
	if s1StillActive {
		t.Fatal("expected zero-ref keyed slot s1 to be rotated out")
	}
}

func TestRotateKeyBusiestPrecedencePrefersLocal(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2")
	defer func() { _ = p.Close() }()

	ctx := context.Background()
	localSlot := poolWithCurrent(t, p)
	if err := p.lockCreate(ctx); err != nil {
		t.Fatal(err)
	}
	upSlot, err := p.createSessionLocked(ctx)
	p.unlockCreate()
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	upSlot.upstream = "socks5://127.0.0.1:1080"
	upSlot.refs.Store(5)
	localSlot.refs.Store(1)
	// Put upSlot first so naive loop precedence would keep it or overwrite localSlot.
	p.active = []*sessionState{upSlot, localSlot}
	p.mu.Unlock()

	if _, _, err := p.RotateKey(ctx, ""); err != nil {
		t.Fatalf("RotateKey: %v", err)
	}

	p.mu.Lock()
	upStillActive := p.isActiveLocked(upSlot)
	localStillActive := p.isActiveLocked(localSlot)
	p.mu.Unlock()
	if !upStillActive {
		t.Fatal("expected upstream slot to remain active when local slot has refs > 0")
	}
	if localStillActive {
		t.Fatal("expected local slot to be rotated ahead of upstream slot")
	}
}

func TestPickLeastLoadedHonorsUpstreamAndColoCooldowns(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	s1 := &sessionState{info: SessionInfo{ID: 1, Colo: "SIN"}, epColo: "SIN", upstream: "socks5://1.1.1.1:1080"}
	s2 := &sessionState{info: SessionInfo{ID: 2, Colo: "ICN"}, epColo: "ICN", upstream: "socks5://2.2.2.2:1080"}
	s2.refs.Store(3)

	p.mu.Lock()
	p.active = []*sessionState{s1, s2}
	p.coolLocked("up:"+s1.upstream, time.Minute, time.Now())
	got := p.pickLeastLoadedLocked()
	p.mu.Unlock()

	if got != s2 {
		t.Fatalf("pickLeastLoadedLocked = %+v, want non-cooled s2", got)
	}
}

func TestPickLocalEndpointCyclesWhenAllCooled(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2")
	defer func() { _ = p.Close() }()

	now := time.Now()
	p.mu.Lock()
	for _, ep := range p.endpoints {
		p.coolLocked("ep:"+ep.label, time.Minute, now)
	}
	first := p.pickLocalEndpointLocked(now)
	second := p.pickLocalEndpointLocked(now)
	p.mu.Unlock()

	if first.label == second.label {
		t.Fatalf("expected all-cooled fallback to cycle endpoints, got %q twice", first.label)
	}
}

type unhealthyFakeDialer struct {
	fakeDialer
	healthy atomic.Bool
}

func (u *unhealthyFakeDialer) Healthy() bool { return u.healthy.Load() }

func TestMaintainOnceEvictsUnhealthyAndSwapsStaleActive(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	unhealthyD := &unhealthyFakeDialer{fakeDialer: fakeDialer{ep: "u1"}}
	unhealthyD.healthy.Store(false)
	staleD := &fakeDialer{ep: "stale"}
	freshStandbyD := &fakeDialer{ep: "fresh"}

	now := time.Now()
	sUnhealthy := &sessionState{info: SessionInfo{ID: 10, CreatedAt: now}, dialer: unhealthyD}
	sStale := &sessionState{info: SessionInfo{ID: 11, EgressV6: "2001:db8:1::1", CreatedAt: now.Add(-35 * time.Minute)}, dialer: staleD}
	sStale.lastUsed.Store(now.Add(-15 * time.Minute).UnixNano())
	sStandby := &sessionState{info: SessionInfo{ID: 12, EgressV6: "2001:db8:2::1", CreatedAt: now}, dialer: freshStandbyD}

	p.mu.Lock()
	p.minActive = 1
	p.standbyTarget = 0
	p.active = []*sessionState{sUnhealthy, sStale}
	p.standby = []*sessionState{sStandby}
	p.mu.Unlock()

	p.maintainOnce()

	p.mu.Lock()
	active := append([]*sessionState(nil), p.active...)
	standbyLen := len(p.standby)
	p.mu.Unlock()

	if len(active) != 1 || active[0] != sStandby {
		t.Fatalf("active = %+v, want [sStandby(id=12)]", active)
	}
	if standbyLen != 0 {
		t.Fatalf("standby len = %d, want 0", standbyLen)
	}
	if !unhealthyD.closed.Load() || !staleD.closed.Load() {
		t.Fatalf("expected unhealthy and stale dialers closed: unhealthy=%v stale=%v", unhealthyD.closed.Load(), staleD.closed.Load())
	}
}

func TestHandleWakeFlushesIdleAndStandby(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	dIdle := &fakeDialer{ep: "idle"}
	dBusy := &fakeDialer{ep: "busy"}
	dStandby := &fakeDialer{ep: "sb"}

	sIdle := &sessionState{info: SessionInfo{ID: 20}, dialer: dIdle}
	sBusy := &sessionState{info: SessionInfo{ID: 21}, dialer: dBusy}
	sBusy.refs.Store(1)
	sStandby := &sessionState{info: SessionInfo{ID: 22}, dialer: dStandby}

	p.mu.Lock()
	p.active = []*sessionState{sIdle, sBusy}
	p.standby = []*sessionState{sStandby}
	p.mu.Unlock()

	p.handleWake()

	p.mu.Lock()
	active := append([]*sessionState(nil), p.active...)
	standbyLen := len(p.standby)
	p.mu.Unlock()

	if len(active) != 1 || active[0] != sBusy {
		t.Fatalf("active = %+v, want only busy session sBusy", active)
	}
	if standbyLen != 0 {
		t.Fatalf("standby len = %d, want 0", standbyLen)
	}
	if !dIdle.closed.Load() || !dStandby.closed.Load() || dBusy.closed.Load() {
		t.Fatalf("unexpected close states: idle=%v standby=%v busy=%v", dIdle.closed.Load(), dStandby.closed.Load(), dBusy.closed.Load())
	}
}

func TestAcquireSessionForSwapsStandbyWhenAllActiveUnusable(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	dBad := &fakeDialer{ep: "bad"}
	dSB := &fakeDialer{ep: "sb"}
	sBad := &sessionState{info: SessionInfo{ID: 30, EgressV6: "2a09:bac1:1::1"}, dialer: dBad}
	sBad.retire()
	sSB := &sessionState{info: SessionInfo{ID: 31, EgressV6: "2a09:bac1:2::1"}, dialer: dSB}

	p.mu.Lock()
	p.maxActive = 1
	p.active = []*sessionState{sBad}
	p.standby = []*sessionState{sSB}
	p.mu.Unlock()

	got, err := p.acquireSessionFor(context.Background(), "ses_swap")
	if err != nil {
		t.Fatalf("acquireSessionFor returned error %v, want standby swap", err)
	}
	if got != sSB {
		t.Fatalf("got session %d, want standby %d", got.info.ID, sSB.info.ID)
	}
	got.release(p)

	p.mu.Lock()
	activeLen := len(p.active)
	active0 := p.active[0]
	p.mu.Unlock()
	if activeLen != 1 || active0 != sSB {
		t.Fatalf("active = len %d [0]=%v, want len 1 [0]=sSB", activeLen, active0)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !dBad.closed.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !dBad.closed.Load() {
		t.Fatalf("expected evicted unusable active dialer to be closed")
	}
}

func TestReplaceSlotPreservesKeyedBinding(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	s1 := &sessionState{info: SessionInfo{ID: 40, EgressV6: "2a09:bac1:10::1"}, dialer: &fakeDialer{ep: "e1"}}
	s2 := &sessionState{info: SessionInfo{ID: 41, EgressV6: "2a09:bac1:20::1"}, dialer: &fakeDialer{ep: "e2"}}

	p.mu.Lock()
	p.active = []*sessionState{s1}
	p.standby = []*sessionState{s2}
	p.setKeyedBindingLocked("ses_A", s1, time.Now())
	p.setKeyedBindingLocked("ses_B", s1, time.Now())
	p.mu.Unlock()

	if _, _, err := p.RotateKey(context.Background(), "ses_A"); err != nil {
		t.Fatalf("RotateKey failed: %v", err)
	}
	p.mu.Lock()
	bB := p.bindings["ses_B"]
	p.mu.Unlock()
	if !bB.keyed || bB.sess != s2 {
		t.Fatalf("ses_B binding = %+v, want keyed=true sess=s2", bB)
	}
}

func TestCoalescedQuotaRotateRecordsCooldowns(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	s1 := &sessionState{info: SessionInfo{ID: 50, EgressV6: "2a09:bac1:50::1"}, dialer: &fakeDialer{ep: "e1"}}
	s2 := &sessionState{info: SessionInfo{ID: 51, EgressV6: "2a09:bac1:51::1"}, dialer: &fakeDialer{ep: "e2"}}

	gate := make(chan struct{})
	p.mu.Lock()
	p.active = []*sessionState{s1}
	p.standby = []*sessionState{s2}
	f := &rotateFlight{done: make(chan struct{}), cancel: func() {}}
	p.inflightRotates[s1.info.ID] = f
	p.mu.Unlock()

	go func() {
		<-gate
		f.info, f.debounced, f.err = p.replaceSlot(context.Background(), s1, "ses_t", false, f)
		p.mu.Lock()
		delete(p.inflightRotates, s1.info.ID)
		close(f.done)
		p.mu.Unlock()
	}()

	doneCh := make(chan error, 1)
	go func() {
		_, _, err := p.rotateSlot(context.Background(), s1, "ses_q", true)
		doneCh <- err
	}()
	// Let the quota waiter join f before closing gate.
	for i := 0; i < 50; i++ {
		p.mu.Lock()
		w := f.waiters
		p.mu.Unlock()
		if w > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(gate)
	if err := <-doneCh; err != nil {
		t.Fatalf("coalesced quota rotateSlot failed: %v", err)
	}
	if !p.isV6CooledDown(s1.info.EgressV6) {
		t.Fatalf("expected coalesced quota rotate to record v6 cooldown for %s", s1.info.EgressV6)
	}
}

func TestAcquireForReleasesFailedPrimaryImmediatelyOnAltRecovery(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	d1 := &fakeDialer{ep: "e1"}
	d1.failNext.Store(1)
	d2 := &fakeDialer{ep: "e2"}
	s1 := &sessionState{info: SessionInfo{ID: 60, EgressV6: "2a09:bac1:60::1"}, dialer: d1}
	s2 := &sessionState{info: SessionInfo{ID: 61, EgressV6: "2a09:bac1:61::1"}, dialer: d2}

	p.mu.Lock()
	p.active = []*sessionState{s1, s2}
	p.setKeyedBindingLocked("ses_rec", s1, time.Now())
	p.mu.Unlock()

	dial, release, err := p.AcquireFor(context.Background(), "ses_rec")
	if err != nil {
		t.Fatalf("AcquireFor failed: %v", err)
	}
	conn, err := dial(context.Background(), "tcp", "api.example.com:443")
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	_ = conn.Close()
	if s1.refs.Load() != 0 {
		t.Fatalf("s1.refs = %d immediately after alt recovery, want 0", s1.refs.Load())
	}
	if s2.refs.Load() != 1 {
		t.Fatalf("s2.refs = %d before release(), want 1", s2.refs.Load())
	}
	release()
	if s1.refs.Load() != 0 || s2.refs.Load() != 0 {
		t.Fatalf("refs after release: s1=%d s2=%d, want 0/0", s1.refs.Load(), s2.refs.Load())
	}
}

func TestPutBindingLockedBoundsMapAt2048(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	s1 := &sessionState{info: SessionInfo{ID: 70}, dialer: &fakeDialer{ep: "e1"}}
	p.mu.Lock()
	p.active = []*sessionState{s1}
	base := time.Now()
	for i := 0; i < 2100; i++ {
		p.setKeyedBindingLocked(fmt.Sprintf("k-%04d", i), s1, base.Add(time.Duration(i)*time.Millisecond))
	}
	n := len(p.bindings)
	p.mu.Unlock()
	if n >= 2048 {
		t.Fatalf("len(p.bindings) = %d, want < 2048", n)
	}
}

func TestMaintainOnceStaleSwapRemapsBindingsAndReplacedBy(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	old := time.Now().Add(-45 * time.Minute)
	sOld := &sessionState{info: SessionInfo{ID: 80, CreatedAt: old, EgressV6: "2a09:bac1:80::1"}, dialer: &fakeDialer{ep: "old"}}
	sOld.lastUsed.Store(time.Now().Add(-15 * time.Minute).UnixNano())
	sSB := &sessionState{info: SessionInfo{ID: 81, CreatedAt: time.Now(), EgressV6: "2a09:bac1:81::1"}, dialer: &fakeDialer{ep: "sb"}}

	p.mu.Lock()
	p.active = []*sessionState{sOld}
	p.standby = []*sessionState{sSB}
	p.setKeyedBindingLocked("ses_stale", sOld, time.Now())
	p.mu.Unlock()

	p.maintainOnce()

	p.mu.Lock()
	b := p.bindings["ses_stale"]
	repl := p.replacedBy[sOld.info.ID]
	p.mu.Unlock()
	if b.sess != sSB || !b.keyed {
		t.Fatalf("binding = %+v, want sess=sSB keyed=true", b)
	}
	if repl != sSB {
		t.Fatalf("replacedBy[%d] = %v, want sSB", sOld.info.ID, repl)
	}
}

func TestRecoverTransportUnboundKeyBindsCleanly(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	s1 := &sessionState{info: SessionInfo{ID: 90, CreatedAt: time.Now(), EgressV6: "2a09:bac1:90::1"}, dialer: &fakeDialer{ep: "s1"}}
	p.mu.Lock()
	p.active = []*sessionState{s1}
	p.mu.Unlock()

	info, debounced, err := p.RecoverTransport(context.Background(), "ses_unbound")
	if err != nil {
		t.Fatalf("RecoverTransport on unbound key failed: %v", err)
	}
	if debounced || info.ID != 90 {
		t.Fatalf("got (id=%d, debounced=%v), want (90, false)", info.ID, debounced)
	}
}

func TestRecoverTransportRotatesFreshSessionWithActiveKeyConn(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	s1 := &sessionState{info: SessionInfo{ID: 91, CreatedAt: time.Now(), EgressV6: "2a09:bac1:91::1"}, dialer: &fakeDialer{ep: "s1"}}
	s2 := &sessionState{info: SessionInfo{ID: 92, CreatedAt: time.Now(), EgressV6: "2a09:bac1:92::1"}, dialer: &fakeDialer{ep: "s2"}}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	s1.conns = map[*trackedConn]struct{}{
		{Conn: c1, sess: s1, key: "ses_fresh_timeout"}: {},
	}

	p.mu.Lock()
	p.active = []*sessionState{s1}
	p.standby = []*sessionState{s2}
	p.setKeyedBindingLocked("ses_fresh_timeout", s1, time.Now())
	p.mu.Unlock()

	info, debounced, err := p.RecoverTransport(context.Background(), "ses_fresh_timeout")
	if err != nil {
		t.Fatalf("RecoverTransport failed: %v", err)
	}
	if debounced || info.ID != 92 {
		t.Fatalf("expected rotation off fresh s1 with active conn onto s2 (92), got id=%d debounced=%v", info.ID, debounced)
	}
}

func TestPopStandbyPrefersDifferentV6Prefix32(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	prev := &sessionState{info: SessionInfo{ID: 1, EgressV6: "2a09:bac5:412c:a82::1", Colo: "DEL"}, dialer: &fakeDialer{ep: "prev"}}
	same32 := &sessionState{info: SessionInfo{ID: 2, EgressV6: "2a09:bac5:412d:1aaa::2", Colo: "DEL"}, dialer: &fakeDialer{ep: "same32"}}
	diff32 := &sessionState{info: SessionInfo{ID: 3, EgressV6: "2a09:bac1:36e0:76d0::3", Colo: "DEL"}, dialer: &fakeDialer{ep: "diff32"}}

	p.mu.Lock()
	p.standby = []*sessionState{same32, diff32}
	p.recordQuotaCooldownsLocked(prev, time.Now())
	chosen := p.popStandbyLocked(prev)
	p.mu.Unlock()

	if chosen != diff32 {
		t.Fatalf("chosen = %v, want diff32 (id=3)", chosen)
	}
}

func TestQuarantineUpstreamImmediateMaxOnX509(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	p.quarantineUpstreamErr("socks5://1.2.3.4:1080", fmt.Errorf("x509: no valid chains built"))
	p.mu.Lock()
	fails := p.upstreamFails["socks5://1.2.3.4:1080"]
	until := p.cooldowns["dead:socks5://1.2.3.4:1080"]
	p.mu.Unlock()
	if fails < 3 || time.Until(until) < 25*time.Minute {
		t.Fatalf("fails=%d remaining=%v, want fails>=3 and >=25m quarantine", fails, time.Until(until))
	}
}

func TestStaleSibling429DoesNotPoisonAutoReboundReplacement(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{
		{v6: "2a09:bac1:99::1", colo: "DEL"},
	}}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	s1 := &sessionState{info: SessionInfo{ID: 101, EgressV6: "2a09:bac5:10::1", Colo: "DEL"}, dialer: &fakeDialer{ep: "s1"}}
	s2 := &sessionState{info: SessionInfo{ID: 102, EgressV6: "2a09:bac1:20::2", Colo: "DEL"}, dialer: &fakeDialer{ep: "s2"}}
	p.mu.Lock()
	p.active = []*sessionState{s1}
	p.standby = []*sessionState{s2}
	p.setKeyedBindingLocked("ses_A", s1, time.Now())
	p.setKeyedBindingLocked("ses_B", s1, time.Now())
	p.mu.Unlock()

	infoA, debA, err := p.RotateKey(context.Background(), "ses_A")
	if err != nil || debA || infoA.ID != 102 {
		t.Fatalf("ses_A rotate = (id=%d deb=%v err=%v), want (102, false, nil)", infoA.ID, debA, err)
	}

	// Delayed 429 from sibling ses_B whose old conn on s1 already closed must
	// debounce onto s2 without rotating or cooling s2's fresh /64.
	infoB, debB, err := p.RotateKey(context.Background(), "ses_B")
	if err != nil || !debB || infoB.ID != 102 {
		t.Fatalf("stale sibling ses_B rotate = (id=%d deb=%v err=%v), want (102, true, nil)", infoB.ID, debB, err)
	}
	if p.isV6CooledDown(s2.info.EgressV6) {
		t.Fatalf("fresh replacement s2 %s was erroneously cooled by stale sibling 429", s2.info.EgressV6)
	}

	// Once autoRebound has been consumed by that single debounce, an immediate
	// second 429 from ses_B (even on a fast-closing conn with !s2.hasKey) must rotate s2.
	infoB2, debB2, err := p.RotateKey(context.Background(), "ses_B")
	if err != nil || debB2 || infoB2.ID == 102 {
		t.Fatalf("second immediate ses_B rotate = (id=%d deb=%v err=%v), want new slot", infoB2.ID, debB2, err)
	}
}

func TestAcquireForFailsOverAcrossTwoBadSlots(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	d1 := &fakeDialer{ep: "s1"}
	d1.failNext.Store(5)
	d2 := &fakeDialer{ep: "s2"}
	d2.failNext.Store(5)
	s1 := &sessionState{info: SessionInfo{ID: 1, EgressV6: "2a09:bac5:1::1"}, dialer: d1}
	s2 := &sessionState{info: SessionInfo{ID: 2, EgressV6: "2a09:bac5:2::2"}, dialer: d2}
	s3 := &sessionState{info: SessionInfo{ID: 3, EgressV6: "2a09:bac1:3::3"}, dialer: &fakeDialer{ep: "s3"}}
	p.mu.Lock()
	p.active = []*sessionState{s1, s2, s3}
	p.setKeyedBindingLocked("ses_fail2", s1, time.Now())
	p.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dial, rel, err := p.AcquireFor(ctx, "ses_fail2")
	if err != nil {
		t.Fatalf("AcquireFor: %v", err)
	}
	defer rel()
	conn, err := dial(ctx, "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("dial failed even though 3rd healthy active slot s3 was available: %v", err)
	}
	_ = conn.Close()
}

func TestPopStandbyUsesLocalWhenNoUsableChained(t *testing.T) {
	t.Setenv("OPENCODE_WARP_NO_UPSTREAMS", "1")
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	prev := &sessionState{info: SessionInfo{ID: 1, EgressV6: "2a09:bac5:1::1", Colo: "DEL"}, dialer: &fakeDialer{ep: "p"}}
	sb := &sessionState{info: SessionInfo{ID: 2, EgressV6: "2a09:bac1:2::2", Colo: "DEL"}, dialer: &fakeDialer{ep: "sb"}}
	now := time.Now()
	p.mu.Lock()
	for i := range 5 {
		p.coolLocked(fmt.Sprintf("localv6:deadbeef0000000%d", i), 30*time.Minute, now)
	}
	p.standby = []*sessionState{sb}
	got := p.popStandbyLocked(prev)
	p.mu.Unlock()

	if got != sb {
		t.Fatalf("popStandbyLocked = %v, want local standby sb when no usable chained upstream exists", got)
	}
}

func TestColdDialEscapesV6Prefix32(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{
		{v6: "2a09:bac5:412d:1aaa::2", colo: "DEL"}, // same /32 as prev
		{v6: "2a09:bac1:36e0:76d0::3", colo: "DEL"}, // different /32
	}}
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2")
	defer func() { _ = p.Close() }()

	s1 := &sessionState{info: SessionInfo{ID: 1, EgressV6: "2a09:bac5:412c:a82::1", Colo: "DEL"}, dialer: &fakeDialer{ep: "s1"}}
	p.mu.Lock()
	p.active = []*sessionState{s1}
	p.setKeyedBindingLocked("ses_32", s1, time.Now())
	p.mu.Unlock()

	info, deb, err := p.RotateKey(context.Background(), "ses_32")
	if err != nil || deb {
		t.Fatalf("RotateKey = (deb=%v err=%v), want rotated", deb, err)
	}
	if v6Prefix32(info.EgressV6) == v6Prefix32(s1.info.EgressV6) {
		t.Fatalf("cold-dial rotation stayed in same /32: got %s prev %s", info.EgressV6, s1.info.EgressV6)
	}
}

func TestAcquireEvictsUnusableReconnectingSlotInsteadOf502(t *testing.T) {
	t.Setenv("OPENCODE_WARP_POOL_SIZE", "1")
	ff := &fakeFactory{egs: []egressTriple{{v6: "2a09:bac1:77::1", colo: "DEL"}}}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	unhealthy := &unhealthyFakeDialer{}
	sBad := &sessionState{info: SessionInfo{ID: 55, EgressV6: "2a09:bac5:55::1"}, dialer: unhealthy}
	sBad.refs.Store(1) // simulate in-flight stream holding ref
	p.mu.Lock()
	p.active = []*sessionState{sBad}
	p.mu.Unlock()

	_, rel, err := p.AcquireFor(context.Background(), "ses_new")
	if err != nil {
		t.Fatalf("AcquireFor failed while active slot was unhealthy/reconnecting: %v", err)
	}
	rel()
	if !sBad.draining.Load() {
		t.Fatal("expected unhealthy active slot to be retired for draining")
	}
}

func TestRedactProxyLabelOnMalformedURL(t *testing.T) {
	secret := "s3cr3tPass"
	badURL := "http://user:" + secret + "%zz@proxy.example:8080"
	if _, _, err := parseUpstreamTCPDialer(badURL); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("parseUpstreamTCPDialer leaked secret or succeeded: %v", err)
	}
	if _, err := newHTTPUpstreamDialer(badURL); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("newHTTPUpstreamDialer leaked secret or succeeded: %v", err)
	}
}

func TestRecoverTransportBootstrapsWhenActiveEmpty(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{
		{v6: "2a09:bac1:88::1", colo: "DEL"},
	}}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	// Simulate post-sleep/outage state where active and standby are both empty.
	p.mu.Lock()
	p.active = nil
	p.standby = nil
	p.mu.Unlock()

	info, debounced, err := p.RecoverTransport(context.Background(), "ses_post_wake")
	if err != nil {
		t.Fatalf("RecoverTransport on empty pool failed: %v", err)
	}
	if debounced || info.EgressV6 != "2a09:bac1:88::1" {
		t.Fatalf("got (v6=%q deb=%v), want (2a09:bac1:88::1, false)", info.EgressV6, debounced)
	}
	p.mu.Lock()
	b, ok := p.bindings["ses_post_wake"]
	p.mu.Unlock()
	if !ok || b.sess == nil || b.sess.info.ID != info.ID {
		t.Fatalf("expected ses_post_wake bound to fresh session %d, got %+v", info.ID, b)
	}
}

func TestHandleWakeClearsStaleCooldowns(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	now := time.Now()
	p.mu.Lock()
	p.coolLocked("ep:192.0.2.1", 30*time.Minute, now)
	p.coolLocked("dead:socks5://1.2.3.4:1080", 30*time.Minute, now)
	p.upstreamFails = map[string]int{"socks5://1.2.3.4:1080": 3}
	p.maintainFails = 5
	p.mu.Unlock()

	p.handleWake()

	p.mu.Lock()
	cooldowns := len(p.cooldowns)
	upFails := len(p.upstreamFails)
	mFails := p.maintainFails
	p.mu.Unlock()
	if cooldowns != 0 || upFails != 0 || mFails != 0 {
		t.Fatalf("handleWake left stale state: cooldowns=%d upstreamFails=%d maintainFails=%d", cooldowns, upFails, mFails)
	}
}

func TestPoolResetFlushesStaleSlotsAndCooldowns(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{
		{v6: "2a09:bac1:99::9", colo: "DEL"},
	}}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	oldActive := &sessionState{info: SessionInfo{ID: 10, EgressV6: "2a09:bac5:10::1", Colo: "DEL"}, dialer: &fakeDialer{ep: "oldA"}}
	oldStandby := &sessionState{info: SessionInfo{ID: 11, EgressV6: "2a09:bac5:11::1", Colo: "DEL"}, dialer: &fakeDialer{ep: "oldS"}}
	now := time.Now()
	p.mu.Lock()
	p.active = []*sessionState{oldActive}
	p.standby = []*sessionState{oldStandby}
	p.setKeyedBindingLocked("ses_stale", oldActive, now)
	p.coolLocked("ep:192.0.2.1", 30*time.Minute, now)
	p.maintainFails = 4
	p.mu.Unlock()

	info, err := p.Reset(context.Background())
	if err != nil {
		t.Fatalf("Pool.Reset: %v", err)
	}
	if info.ID == 10 || info.ID == 11 || info.EgressV6 != "2a09:bac1:99::9" {
		t.Fatalf("Reset returned %+v, want fresh session with v6=2a09:bac1:99::9", info)
	}
	if !oldActive.draining.Load() || !oldStandby.draining.Load() {
		t.Fatalf("expected old active & standby to be retired after Reset")
	}
	p.mu.Lock()
	if len(p.cooldowns) != 0 || len(p.bindings) != 0 || p.maintainFails != 0 {
		p.mu.Unlock()
		t.Fatalf("Reset did not clear cooldowns/bindings/maintainFails")
	}
	p.mu.Unlock()
}

func TestMaintainOnceKeepsWarmLocalStandbyOnChainedFallback(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{
		{v6: "2a09:bac1:88::1", colo: "SIN"},
	}}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	active1 := &sessionState{info: SessionInfo{ID: 1, EgressV6: "2a09:bac5:1::1", Colo: "DEL"}, dialer: &fakeDialer{ep: "192.0.2.1"}}
	sbLocal := &sessionState{info: SessionInfo{ID: 2, EgressV6: "2a09:bac1:2::2", Colo: "DEL"}, dialer: &fakeDialer{ep: "192.0.2.1"}}
	now := time.Now()
	p.mu.Lock()
	p.maxActive = 2
	p.minActive = 1
	p.standbyTarget = 1
	p.active = []*sessionState{active1}
	p.standby = []*sessionState{sbLocal}
	for i := range 5 {
		p.coolLocked(fmt.Sprintf("localv6:deadbeef0000000%d", i), 30*time.Minute, now)
	}
	// Configure an unusable chained endpoint that will fail dial so creation falls back or errors.
	p.chainedEndpoints = []endpoint{{label: "warp+socks5://bad:1080", transport: "warp-over-proxy", upstream: "socks5://bad:1080", chained: true}}
	p.mu.Unlock()

	// Wrap factory so chained upstream fails while local succeeds.
	origFactory := p.factory
	p.factory = func(ctx context.Context, ep endpoint) (sessionDialer, error) {
		if ep.upstream != "" {
			return nil, fmt.Errorf("upstream failed")
		}
		return origFactory(ctx, ep)
	}

	p.maintainOnce()

	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.standby) != 1 || p.standby[0] != sbLocal || sbLocal.draining.Load() {
		t.Fatalf("maintainOnce destroyed warm local standby on chained fallback: standby=%d sb=%v draining=%v", len(p.standby), p.standby, sbLocal.draining.Load())
	}
}

func TestReplaceSlotSkipsSequentialRetryWhenLocalV6Saturated(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{
		{v6: "2a09:bac5:412c:a83::1", colo: "DEL"},
		{v6: "2a09:bac1:36e0:76d0::2", colo: "DEL"},
	}}
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2")
	defer func() { _ = p.Close() }()

	s1 := &sessionState{info: SessionInfo{ID: 1, EgressV6: "2a09:bac5:412c:a82::99", Colo: "DEL"}, dialer: &fakeDialer{ep: "192.0.2.1"}}
	now := time.Now()
	p.mu.Lock()
	p.active = []*sessionState{s1}
	p.setKeyedBindingLocked("ses_sat", s1, now)
	for i := range 20 {
		p.coolLocked(fmt.Sprintf("v6:2a09:bac5:%04x:0001", i), 30*time.Minute, now)
	}
	// Mark first created IP as already cooled too so normal retry loop would discard it.
	p.coolLocked("v6:"+v6Prefix64("2a09:bac5:412c:a83::1"), 30*time.Minute, now)
	p.mu.Unlock()

	info, deb, err := p.RotateKey(context.Background(), "ses_sat")
	if err != nil || deb {
		t.Fatalf("RotateKey = (deb=%v err=%v), want rotated", deb, err)
	}
	if len(ff.snapshot()) != 1 {
		t.Fatalf("created %d sessions when local /64 pool saturated, want 1 (no sequential cold-dial churn)", len(ff.snapshot()))
	}
	if info.EgressV6 != "2a09:bac5:412c:a83::1" {
		t.Fatalf("info.EgressV6 = %s, want first session accepted immediately", info.EgressV6)
	}
}

func TestPickChainedSpreadCooldownAndExhaustedLocalPreference(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	now := time.Now()
	sPrev := &sessionState{info: SessionInfo{ID: 1, EgressV6: "2a09:bac5:7700:1::1", Colo: "MIA"}, upstream: "socks5://mia:1080"}
	p.mu.Lock()
	p.chainedEndpoints = []endpoint{
		{label: "warp+mia(MIA)", transport: "warp-over-proxy", upstream: "socks5://mia:1080", chained: true, colo: "MIA"},
		{label: "warp+sin(SIN)", transport: "warp-over-proxy", upstream: "socks5://sin:1080", chained: true, colo: "SIN"},
	}
	p.recordQuotaCooldownsLocked(sPrev, now)
	if until := p.cooldowns["up:socks5://mia:1080"]; until.Sub(now) > 15*time.Second {
		p.mu.Unlock()
		t.Fatalf("up: cooldown too long (%v), want brief <=15s spread", until.Sub(now))
	}
	p.coolLocked("up:socks5://sin:1080", 10*time.Second, now.Add(time.Second))
	// When local /64 pool is not yet heavily exhausted, all-cooled chained returns false so local gets a turn.
	if _, ok := p.pickChainedEndpointLocked(now); ok {
		p.mu.Unlock()
		t.Fatal("pickChainedEndpointLocked returned ok before local exhaustion")
	}
	// Once >=6 local /64s are cooled, pickChainedEndpointLocked still prefers non-dead least-cooled chained upstream.
	for i := range 6 {
		p.coolLocked(fmt.Sprintf("localv6:2a09:bac5:4120:%04x", i), 30*time.Minute, now)
	}
	ep, ok := p.pickChainedEndpointLocked(now)
	p.mu.Unlock()
	if !ok || ep.upstream != "socks5://mia:1080" {
		t.Fatalf("pickChainedEndpointLocked = (%+v, %v), want earliest-expiring socks5://mia:1080", ep, ok)
	}
	// If only 1 non-dead upstream remains while local /64 pool is saturated, still prefer it over burned local;
	// yield back to local only when 0 non-dead upstreams remain.
	p.mu.Lock()
	p.coolLocked("dead:socks5://sin:1080", 10*time.Minute, now)
	ep1, ok1 := p.pickChainedEndpointLocked(now)
	p.mu.Unlock()
	if !ok1 || ep1.upstream != "socks5://mia:1080" {
		t.Fatalf("pickChainedEndpointLocked = (%+v, %v) with 1 non-dead upstream, want socks5://mia:1080", ep1, ok1)
	}
	p.mu.Lock()
	p.coolLocked("dead:socks5://mia:1080", 10*time.Minute, now)
	ep0, ok0 := p.pickChainedEndpointLocked(now)
	p.mu.Unlock()
	if ok0 {
		t.Fatalf("pickChainedEndpointLocked = (%+v, true) with 0 non-dead upstreams, want false", ep0)
	}
	// Transient timeout quarantine stays brief (<=90s) vs fatal error (>=2m).
	p.quarantineUpstreamErr("socks5://flaky:1080", context.DeadlineExceeded)
	p.mu.Lock()
	timeoutTTL := p.cooldowns["dead:socks5://flaky:1080"].Sub(time.Now())
	p.mu.Unlock()
	if timeoutTTL > 45*time.Second || timeoutTTL <= 0 {
		t.Fatalf("first timeout quarantine TTL = %v, want ~30s", timeoutTTL)
	}
}

func TestPopStandbyPromotesWarmLocalAndWakesAtMaxActive(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()
	p.bgEnabled = true

	prev := &sessionState{info: SessionInfo{ID: 1, EgressV6: "2a09:bac5:4120:1::1", Colo: "DEL"}, dialer: &fakeDialer{ep: "p"}}
	sbLocal := &sessionState{info: SessionInfo{ID: 2, EgressV6: "2a09:bac1:3680:1::2", Colo: "DEL"}, dialer: &fakeDialer{ep: "sb"}}
	now := time.Now()
	p.mu.Lock()
	p.maxActive = 1
	p.active = []*sessionState{prev}
	p.standby = []*sessionState{sbLocal}
	p.chainedEndpoints = []endpoint{{label: "warp+sin(SIN)", transport: "warp-over-proxy", upstream: "socks5://sin:1080", chained: true, colo: "SIN"}}
	// Simulate 2 local /64 cooldowns; local DEL should still NOT cold-dial when warm standby exists.
	p.coolLocked("localv6:2a09:bac5:4120:000a", 30*time.Minute, now)
	p.coolLocked("localv6:2a09:bac5:4120:000b", 30*time.Minute, now)
	p.setKeyedBindingLocked("ses_fast", prev, now)
	// Drain wakeCh first.
	select {
	case <-p.wakeCh:
	default:
	}
	p.mu.Unlock()

	info, deb, err := p.RotateKey(context.Background(), "ses_fast")
	if err != nil || deb || info.ID != 2 {
		t.Fatalf("RotateKey = (id=%d deb=%v err=%v), want warm standby id=2", info.ID, deb, err)
	}
	if len(ff.snapshot()) != 0 {
		t.Fatalf("expected 0 cold dials when warm local standby existed, got %d", len(ff.snapshot()))
	}
	select {
	case <-p.wakeCh:
	default:
		t.Fatal("expected triggerWake() to fire even at len(active) == maxActive")
	}
}

func TestReplaceSlotMicrosecondActiveRebindWhenStandbyEmpty(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()
	p.bgEnabled = true

	s1 := &sessionState{info: SessionInfo{ID: 10, EgressV6: "2a09:bac5:4120:1::1", Colo: "DEL"}, dialer: &fakeDialer{ep: "s1"}}
	s2 := &sessionState{info: SessionInfo{ID: 11, EgressV6: "2a09:bac1:3680:1::2", Colo: "DEL"}, dialer: &fakeDialer{ep: "s2"}}
	now := time.Now()
	p.mu.Lock()
	p.maxActive = 4
	p.active = []*sessionState{s1, s2}
	p.setKeyedBindingLocked("ses_rebind", s1, now)
	select {
	case <-p.wakeCh:
	default:
	}
	p.mu.Unlock()

	info, deb, err := p.RotateKey(context.Background(), "ses_rebind")
	if err != nil || deb || info.ID != 11 {
		t.Fatalf("RotateKey = (id=%d deb=%v err=%v), want microsecond rebind onto active slot id=11", info.ID, deb, err)
	}
	if len(ff.snapshot()) != 0 {
		t.Fatalf("expected 0 synchronous cold dials during microsecond active-slot rebind, got %d", len(ff.snapshot()))
	}
	if !s1.draining.Load() {
		t.Fatal("expected retired slot s1 to be marked draining")
	}
	select {
	case <-p.wakeCh:
	default:
		t.Fatal("expected triggerWake() after microsecond active-slot rebind")
	}
}

func TestAlwaysFatalChainedErrors(t *testing.T) {
	for _, msg := range []string{
		"x509: no valid chains built",
		"tls: access denied",
		"407 Proxy Authentication Required",
		"403 Forbidden",
	} {
		if !isAlwaysFatalChainedErr(errors.New(msg)) {
			t.Fatalf("isAlwaysFatalChainedErr(%q) = false, want true", msg)
		}
	}
	if isAlwaysFatalChainedErr(errors.New("EOF")) {
		t.Fatal("isAlwaysFatalChainedErr(EOF) = true, want false")
	}
}
