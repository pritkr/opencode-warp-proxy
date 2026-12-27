package warp

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pritkr/opencode-warp-proxy/internal/config"
)

func TestLoadAndPruneUpstreamList(t *testing.T) {
	t.Setenv("OPENCODE_WARP_NO_UPSTREAMS", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "upstreams.txt")
	content := `
# comment line
socks5://127.0.0.1:1080
http://user:pass@127.0.0.2:8080 # inline comment
socks5://127.0.0.1:1080
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	t.Setenv("OPENCODE_WARP_UPSTREAMS", "socks5h://127.0.0.3:1080, http://user:pass@127.0.0.2:8080")
	got := LoadUpstreamList(path)
	if len(got) != 3 {
		t.Fatalf("LoadUpstreamList len = %d (%v), want 3", len(got), got)
	}
	if got[0] != "socks5h://127.0.0.3:1080" || got[1] != "http://user:pass@127.0.0.2:8080" || got[2] != "socks5://127.0.0.1:1080" {
		t.Fatalf("unexpected order/dedup: %v", got)
	}

	verified := []FilteredUpstream{
		{RawURL: "socks5://127.0.0.1:1080", Colo: "SIN", RTT: 42 * time.Millisecond, ProxyEgress: "203.0.113.1"},
	}
	if err := PruneUpstreamsFile(path, verified); err != nil {
		t.Fatalf("PruneUpstreamsFile: %v", err)
	}
	reloaded := LoadUpstreamList("")
	_ = reloaded
	t.Setenv("OPENCODE_WARP_UPSTREAMS", "")
	pruned := LoadUpstreamList(path)
	if len(pruned) != 1 || pruned[0] != "socks5://127.0.0.1:1080" {
		t.Fatalf("reloaded pruned = %v, want [socks5://127.0.0.1:1080]", pruned)
	}
}

func TestParseUpstreamTCPDialerSchemes(t *testing.T) {
	for _, u := range []string{
		"socks5://127.0.0.1:1080",
		"socks5h://user:pass@127.0.0.1:1080",
		"http://127.0.0.1:8080",
		"https://user:pass@127.0.0.1:8443",
	} {
		dial, label, err := parseUpstreamTCPDialer(u)
		if err != nil || dial == nil || label == "" {
			t.Fatalf("parseUpstreamTCPDialer(%q) = (%v, %q, %v)", u, dial != nil, label, err)
		}
	}
	if _, _, err := parseUpstreamTCPDialer("ftp://127.0.0.1:21"); err == nil {
		t.Fatal("expected error for unsupported scheme ftp://")
	}
}

func TestTieredEscalationAndUpstreamQuarantine(t *testing.T) {
	t.Setenv("OPENCODE_WARP_NO_UPSTREAMS", "")
	ff := &fakeFactory{egs: []egressTriple{
		{v6: "2a09:bac1:1::1", colo: "DEL"},
		{v6: "2a09:bac5:1::1", colo: "DEL"},
		{v6: "2a09:bac2:1::1", colo: "SIN"},
	}}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	// Seed 2 exhausted DEL /32 blocks and 2 chained endpoints where the first fails.
	p.mu.Lock()
	now := time.Now()
	p.coolLocked("v6:"+v6Prefix64("2a09:bac1:1::1"), time.Minute, now)
	p.coolLocked("localv6:"+v6Prefix64("2a09:bac1:1::1"), time.Minute, now)
	p.coolLocked("v6:"+v6Prefix64("2a09:bac5:1::1"), time.Minute, now)
	p.coolLocked("localv6:"+v6Prefix64("2a09:bac5:1::1"), time.Minute, now)
	p.chainedEndpoints = []endpoint{
		{label: "bad(FRA)", transport: "warp-over-proxy", upstream: "socks5://bad:1080", chained: true},
		{label: "good(SIN)", transport: "warp-over-proxy", upstream: "socks5://good:1080", chained: true},
	}
	p.mu.Unlock()

	origFactory := p.factory
	p.factory = func(ctx context.Context, ep endpoint) (sessionDialer, error) {
		if ep.upstream == "socks5://bad:1080" {
			return nil, fmt.Errorf("socks5 dead")
		}
		return origFactory(ctx, ep)
	}

	// First createSessionLocked hits bad(FRA), quarantines it, and retries good(SIN).
	_ = p.lockCreate(context.Background())
	s1, err := p.createSessionLocked(context.Background())
	p.unlockCreate()
	if err != nil {
		t.Fatalf("first createSessionLocked failed: %v", err)
	}
	if s1.info.Endpoint != "good(SIN)" {
		t.Fatalf("escalated endpoint = %q, want good(SIN)", s1.info.Endpoint)
	}

	// Verify bad(FRA) is in quarantine.
	p.mu.Lock()
	cooled := p.isCooledLocked("up:socks5://bad:1080", time.Now())
	p.mu.Unlock()
	if !cooled {
		t.Fatal("expected bad(FRA) to be quarantined in cooldowns")
	}

	// If good(SIN) is also quarantined, createSessionLocked falls back to Tier 0.
	p.quarantineUpstream("socks5://good:1080")
	_ = p.lockCreate(context.Background())
	s2, err := p.createSessionLocked(context.Background())
	p.unlockCreate()
	if err != nil {
		t.Fatalf("fallback createSessionLocked failed: %v", err)
	}
	if s2.info.Endpoint != "192.0.2.1:443" {
		t.Fatalf("fallback endpoint = %q, want 192.0.2.1:443", s2.info.Endpoint)
	}

	// Smoke check FilterUpstreams returns empty on unreachable local port without hanging.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		addr := ln.Addr().String()
		_ = ln.Close()
		got := FilterUpstreams(ctx, []string{"socks5://" + addr}, FilterOptions{LocalColo: "DEL"})
		if len(got) != 0 {
			t.Fatalf("expected 0 filtered upstreams for closed port, got %v", got)
		}
	}
}

func TestReCurateOncePreservesOnBlipAndClearsOnEmpty(t *testing.T) {
	t.Setenv("OPENCODE_WARP_NO_UPSTREAMS", "")
	t.Setenv("OPENCODE_WARP_UPSTREAMS", "")
	dir := t.TempDir()
	upPath := filepath.Join(dir, "upstreams.txt")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	_ = ln.Close()

	if err := os.WriteFile(upPath, []byte("socks5://"+deadAddr+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	p := newPoolWithFactory([]endpoint{{label: "192.0.2.1:443"}}, func(ctx context.Context, ep endpoint) (sessionDialer, error) {
		return &fakeDialer{}, nil
	}, func(ctx context.Context, d sessionDialer) (string, string, string) {
		return "1.2.3.4", "", "DEL"
	})
	defer p.Close()

	p.tlsCfg = &tls.Config{}
	p.masqueTCPEP = &net.TCPAddr{IP: net.ParseIP("162.159.198.1"), Port: 443}
	p.upstreamsPath = upPath
	p.chainedEndpoints = []endpoint{{label: "existing", upstream: "socks5://1.1.1.1:1080", chained: true}}

	// Transient blip: raw is non-empty but FilterUpstreams finds 0 -> keep existing.
	p.reCurateOnce()
	p.mu.Lock()
	kept := len(p.chainedEndpoints)
	p.mu.Unlock()
	if kept != 1 {
		t.Fatalf("chainedEndpoints len = %d after transient 0-verified, want 1", kept)
	}

	// Empty file: raw is empty -> clear chainedEndpoints.
	if err := os.WriteFile(upPath, []byte("# empty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.reCurateOnce()
	p.mu.Lock()
	cleared := len(p.chainedEndpoints)
	p.mu.Unlock()
	if cleared != 0 {
		t.Fatalf("chainedEndpoints len = %d after empty file, want 0", cleared)
	}
}

func TestUpstreamsDisabledClearsAndSkipsChained(t *testing.T) {
	t.Setenv("OPENCODE_WARP_NO_UPSTREAMS", "1")
	t.Setenv("OPENCODE_WARP_PREFER_UPSTREAMS", "1")
	t.Setenv("OPENCODE_WARP_UPSTREAMS", "socks5://127.0.0.1:1080")
	dir := t.TempDir()
	upPath := filepath.Join(dir, "upstreams.txt")
	if err := os.WriteFile(upPath, []byte("socks5://127.0.0.2:1080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !UpstreamsDisabled() {
		t.Fatal("UpstreamsDisabled() = false, want true for OPENCODE_WARP_NO_UPSTREAMS=1")
	}
	if got := LoadUpstreamList(upPath); len(got) != 0 {
		t.Fatalf("LoadUpstreamList = %v, want empty when disabled", got)
	}

	p := newPoolWithFactory([]endpoint{{label: "192.0.2.1:443"}}, func(ctx context.Context, ep endpoint) (sessionDialer, error) {
		return &fakeDialer{}, nil
	}, func(ctx context.Context, d sessionDialer) (string, string, string) {
		return "1.2.3.4", "", "DEL"
	})
	defer p.Close()
	p.tlsCfg = &tls.Config{}
	p.masqueTCPEP = &net.TCPAddr{IP: net.ParseIP("162.159.198.1"), Port: 443}
	p.upstreamsPath = upPath
	p.chainedEndpoints = []endpoint{{label: "existing", upstream: "socks5://1.1.1.1:1080", chained: true, colo: "SIN"}}

	p.mu.Lock()
	if p.localV6ExhaustedLocked() {
		t.Fatal("localV6ExhaustedLocked() = true with PREFER_UPSTREAMS=1, want false when upstreams disabled")
	}
	if _, ok := p.pickChainedEndpointLocked(time.Now()); ok {
		t.Fatal("pickChainedEndpointLocked returned an endpoint when upstreams disabled")
	}
	p.mu.Unlock()

	// Re-curation must clear (not re-verify/re-add) chained endpoints.
	p.reCurateOnce()
	p.mu.Lock()
	n := len(p.chainedEndpoints)
	p.mu.Unlock()
	if n != 0 {
		t.Fatalf("chainedEndpoints len = %d after reCurateOnce with NO_UPSTREAMS=1, want 0", n)
	}
}

func TestCooldownPolicy64AndRareColo(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{
		{v6: "2a09:bac1:3680:7a00::1", colo: "DEL"},
		{v6: "2a09:bac1:36a0:128::1", colo: "BOM"},
	}}
	p := newTestPool(ff, "192.0.2.1")
	defer func() { _ = p.Close() }()

	// 1. /64 granularity: DEL (3680:7a00) and BOM (36a0:128) share /40 (2a09:bac1:36)
	//    but must NOT collide at /64.
	p.mu.Lock()
	p.coolLocked("v6:"+v6Prefix64("2a09:bac1:3680:7a00::1"), time.Minute, time.Now())
	delCooled := p.isV6CooledDownLocked("2a09:bac1:3680:7a00::99")
	bomCooled := p.isV6CooledDownLocked("2a09:bac1:36a0:128::1")
	p.mu.Unlock()
	if !delCooled {
		t.Fatal("expected DEL /64 to be cooled")
	}
	if bomCooled {
		t.Fatal("BOM /64 must not be cooled by DEL /64")
	}

	// 2. FailoverKey (dial failure) must not cool v6: or colo:.
	_, rel, err := p.Acquire(context.Background())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	rel()
	p.mu.Lock()
	p.active[0].upstream = "socks5://proxy:1080"
	p.active[0].info.Colo = "SIN"
	p.active[0].info.EgressV6 = "2a09:bac5:3a00:18d2::1"
	p.mu.Unlock()
	p.FailoverKey(context.Background(), "")
	p.mu.Lock()
	upCool := p.isCooledLocked("up:socks5://proxy:1080", time.Now())
	v6Cool := p.isV6CooledDownLocked("2a09:bac5:3a00:18d2::1")
	coloCool := p.isCooledLocked("colo:SIN", time.Now())
	p.mu.Unlock()
	if !upCool || v6Cool || coloCool {
		t.Fatalf("FailoverKey cooldown mismatch: up=%v v6=%v colo=%v (want true,false,false)", upCool, v6Cool, coloCool)
	}

	// 3. Rare colo cooldown: 99 hits must NOT cool; 100th hit within 24h cools.
	now := time.Now()
	p.mu.Lock()
	for i := range coloQuotaThreshold - 1 {
		p.recordColoQuotaHitLocked("SIN", now.Add(time.Duration(i)*time.Millisecond))
	}
	before := p.isCooledLocked("colo:SIN", now.Add(time.Second))
	p.recordColoQuotaHitLocked("SIN", now.Add(time.Second))
	after := p.isCooledLocked("colo:SIN", now.Add(2*time.Second))
	p.mu.Unlock()
	if before {
		t.Fatal("colo:SIN cooled before reaching 100 quota hits")
	}
	if !after {
		t.Fatal("colo:SIN should cool at 100 quota hits within 24h")
	}
}

func TestUpstreamsFilePathUsesConfigAppDir(t *testing.T) {
	appDir, err := config.AppDir()
	if err != nil {
		t.Fatalf("config.AppDir: %v", err)
	}
	got, err := UpstreamsFilePath()
	if err != nil {
		t.Fatalf("UpstreamsFilePath: %v", err)
	}
	want := filepath.Join(appDir, "upstreams.txt")
	if got != want {
		t.Fatalf("UpstreamsFilePath() = %q, want %q", got, want)
	}
}

func TestFilterUpstreamsOffline(t *testing.T) {
	type probeResult struct {
		v4, v6, colo, loc string
		delay             time.Duration
		stage2            bool
	}
	cases := map[string]probeResult{
		"127.0.0.1:1001": {v4: "198.51.100.10", colo: "SIN", loc: "SG", delay: 5 * time.Millisecond, stage2: true},
		"127.0.0.1:1002": {v4: "198.51.100.20", colo: "SIN", loc: "SG", delay: 30 * time.Millisecond, stage2: true}, // same /24 as :1001, slower -> deduped
		"127.0.0.1:1003": {v4: "198.51.101.10", colo: "FRA", loc: "DE", delay: 5 * time.Millisecond, stage2: true},
		"127.0.0.1:1004": {v4: "10.0.0.1", colo: "NRT", loc: "JP", stage2: true},                                   // private IP -> rejected
		"127.0.0.1:1005": {v4: "100.64.1.2", colo: "NRT", loc: "JP", stage2: true},                                 // CGNAT -> rejected
		"127.0.0.1:1006": {v4: "198.51.102.10", colo: "DEL", loc: "IN", stage2: true},                              // same as LocalColo -> rejected
		"127.0.0.1:1007": {v4: "198.51.103.10", colo: "HKG", loc: "HK", stage2: true},                              // restricted colo/loc -> rejected
		"127.0.0.1:1008": {v4: "198.51.104.10", colo: "AMS", loc: "RU", stage2: true},                              // restricted loc -> rejected
		"127.0.0.1:1009": {v4: "198.51.105.10", colo: "LAX", loc: "US", stage2: false},                             // fails stage 2 -> rejected
		"127.0.0.1:1010": {v4: "198.51.106.10", colo: "LHR", loc: "GB", delay: 80 * time.Millisecond, stage2: true}, // > MaxRTT -> rejected
	}
	// Map each fake proxy addr by intercepting the target dial via Stage1/Stage2 hooks.
	// parseUpstreamTCPDialer wraps the host:port inside the SOCKS5 dialer, so we test
	// sequentially with a single-element call per case plus a combined dedup call.
	var gotAll []FilteredUpstream
	for addr, pr := range cases {
		raw := "socks5://" + addr
		res := FilterUpstreams(context.Background(), []string{raw}, FilterOptions{
			LocalColo: "DEL",
			MaxRTT:    50 * time.Millisecond,
			Probe: func(ctx context.Context, _ func(ctx context.Context, network, addr string) (net.Conn, error)) (string, string, string, string) {
				if pr.delay > 0 {
					time.Sleep(pr.delay)
				}
				return pr.v4, pr.v6, pr.colo, pr.loc
			},
			Stage2Probe: func(ctx context.Context, _ func(ctx context.Context, network, addr string) (net.Conn, error), masqueTarget string) bool {
				if masqueTarget != "162.159.198.1:443" {
					t.Errorf("unexpected masqueTarget %q", masqueTarget)
				}
				return pr.stage2
			},
		})
		gotAll = append(gotAll, res...)
	}
	// :1001, :1002, :1003 pass individually (dedup is across a single FilterUpstreams call).
	if len(gotAll) != 3 {
		t.Fatalf("individual filter got %d entries (%+v), want 3", len(gotAll), gotAll)
	}

	// Same-colo allowed when AllowSameColo=true and Stage2 skipped when only Probe is set.
	sameColo := FilterUpstreams(context.Background(), []string{"socks5://127.0.0.1:1006"}, FilterOptions{
		LocalColo:     "DEL",
		AllowSameColo: true,
		Probe: func(ctx context.Context, _ func(ctx context.Context, network, addr string) (net.Conn, error)) (string, string, string, string) {
			return "198.51.102.10", "", "DEL", "IN"
		},
	})
	if len(sameColo) != 1 || sameColo[0].Colo != "DEL" {
		t.Fatalf("AllowSameColo got %+v, want 1 DEL entry", sameColo)
	}

	// Combined call deduplicates identical (colo, /24).
	deduped := FilterUpstreams(context.Background(), []string{"socks5://127.0.0.1:1001", "socks5://127.0.0.1:1002"}, FilterOptions{
		LocalColo: "DEL",
		MaxRTT:    100 * time.Millisecond,
		Probe: func(ctx context.Context, _ func(ctx context.Context, network, addr string) (net.Conn, error)) (string, string, string, string) {
			return "198.51.100.10", "", "SIN", "SG"
		},
		Stage2Probe: func(ctx context.Context, _ func(ctx context.Context, network, addr string) (net.Conn, error), _ string) bool {
			return true
		},
	})
	if len(deduped) != 1 {
		t.Fatalf("deduped got %d entries (%+v), want 1", len(deduped), deduped)
	}
}
