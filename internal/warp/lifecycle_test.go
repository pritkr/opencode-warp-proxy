package warp

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestColdAcquireSameKey(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer p.Close()
	p.maxActive = 1
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 100 {
		wg.Go(func() {
			<-start
			s, err := p.acquireSessionFor(t.Context(), "shared")
			if err != nil {
				t.Error(err)
				return
			}
			defer s.release(p)
			if s.info.ID != 1 {
				t.Errorf("split binding %d", s.info.ID)
			}
		})
	}
	close(start)
	wg.Wait()
	if len(ff.snapshot()) != 1 || len(p.active) != 1 || p.active[0].refs.Load() != 0 {
		t.Fatal("cold publication or lease leak")
	}
}

func TestStandbyCleanupAndWake(t *testing.T) {
	now := time.Now()
	if !wakeDetected(now, now.Round(0).Add(time.Hour)) || wakeDetected(now, now.Add(-time.Hour)) {
		t.Fatal("bad clock gap")
	}
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1")
	defer p.Close()
	poolWithCurrent(t, p)
	p.minActive = 1
	p.standbyTarget = 0
	sb, err := p.createSessionLocked(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	sb.upstream = "dead"
	p.standby = []*sessionState{sb}
	p.coolLocked("dead:dead", time.Hour, now)
	if p.popStandbyLocked(nil) != nil {
		t.Fatal("promoted quarantined slot")
	}
	p.maintainOnce()
	if !sb.done.Load() || len(p.Status()) != 1 {
		t.Fatal("orphaned standby")
	}
}

func TestJoinedRotationSurvivesLeaderCancel(t *testing.T) {
	ff := &fakeFactory{egs: []egressTriple{{v4: "192.0.2.1"}, {v4: "192.0.2.2"}}}
	p := newTestPool(ff, "192.0.2.1")
	defer p.Close()
	s := poolWithCurrent(t, p)
	for _, k := range []string{"a", "b", "sibling"} {
		p.setBindingLocked(k, s, time.Now())
	}
	s.refs.Add(1)
	defer s.release(p)
	conn, err := s.dialTrackedForKey(t.Context(), "test", "sibling")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	started, gate := make(chan struct{}), make(chan struct{})
	p.factory = func(ctx context.Context, e endpoint) (sessionDialer, error) {
		close(started)
		select {
		case <-gate:
			return ff.create(ctx, e)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a, b := make(chan error, 1), make(chan error, 1)
	go func() { _, _, err := p.RotateKey(ctx, "a"); a <- err }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("no leader")
	}
	go func() { _, _, err := p.RotateKey(t.Context(), "b"); b <- err }()
	end := time.Now().Add(time.Second)
	for {
		p.mu.Lock()
		f := p.inflightRotates[s.info.ID]
		joined := f != nil && f.waiters == 2
		p.mu.Unlock()
		if joined {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no join")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	if <-a != context.Canceled {
		t.Fatal("leader not canceled")
	}
	close(gate)
	if err := <-b; err != nil {
		t.Fatal(err)
	}
	if !s.hasKey("sibling") {
		t.Fatal("unrelated stream closed")
	}
	info, debounced, err := p.RotateKey(t.Context(), "sibling")
	if err != nil || !debounced || info.ID != 2 || s.hasKey("sibling") || len(ff.snapshot()) != 2 {
		t.Fatalf("stale event moved healthy generation %+v %v", info, err)
	}
}

func TestWarmDialRecoveryAvoidsColdRotation(t *testing.T) {
	ff := &fakeFactory{}
	p := newTestPool(ff, "192.0.2.1", "192.0.2.2")
	defer p.Close()
	a := poolWithCurrent(t, p)
	b, err := p.createSessionLocked(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	p.active = append(p.active, b)
	p.setBindingLocked("first", a, time.Now())
	p.setBindingLocked("sibling", a, time.Now())
	a.dialer.(*fakeDialer).failNext.Store(1)
	dial, release, err := p.AcquireFor(t.Context(), "first")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	conn, err := dial(ctx, "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if p.bindings["first"].sess != b || p.bindings["sibling"].sess != a || a.draining.Load() || len(ff.snapshot()) != 2 {
		t.Fatal("warm failover disturbed other routes")
	}
}
