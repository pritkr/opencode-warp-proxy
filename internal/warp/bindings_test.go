package warp

import (
	"testing"
)

func newTestSessionState(id uint64) *sessionState {
	return &sessionState{
		info:   SessionInfo{ID: id},
		dialer: &fakeDialer{},
	}
}

func TestResolveReplacementLocked(t *testing.T) {
	p := newPoolWithFactory(nil, nil, nil)
	defer func() { _ = p.Close() }()

	// Direct 1-hop active replacement.
	s1 := newTestSessionState(1)
	s2 := newTestSessionState(2)
	s1.retire()
	p.mu.Lock()
	p.active = []*sessionState{s2}
	p.replacedBy[s1.info.ID] = s2
	if got := p.resolveReplacementLocked(s1); got != s2 {
		p.mu.Unlock()
		t.Fatalf("1-hop got %v, want s2", got)
	}

	// Multi-hop chain within maxReplacementHops.
	prev := s1
	for id := uint64(10); id < 15; id++ {
		mid := newTestSessionState(id)
		mid.retire()
		p.replacedBy[prev.info.ID] = mid
		prev = mid
	}
	target := newTestSessionState(15)
	p.active = []*sessionState{target}
	p.replacedBy[prev.info.ID] = target
	if got := p.resolveReplacementLocked(s1); got != target {
		p.mu.Unlock()
		t.Fatalf("multi-hop got %v, want target", got)
	}

	// Self-loop terminates and returns nil.
	loop := newTestSessionState(20)
	loop.retire()
	p.replacedBy[loop.info.ID] = loop
	if got := p.resolveReplacementLocked(loop); got != nil {
		p.mu.Unlock()
		t.Fatalf("self-loop got %v, want nil", got)
	}

	// Multi-node cycle terminates and returns nil.
	c1 := newTestSessionState(30)
	c2 := newTestSessionState(31)
	c3 := newTestSessionState(32)
	c1.retire()
	c2.retire()
	c3.retire()
	p.replacedBy[c1.info.ID] = c2
	p.replacedBy[c2.info.ID] = c3
	p.replacedBy[c3.info.ID] = c1
	if got := p.resolveReplacementLocked(c1); got != nil {
		p.mu.Unlock()
		t.Fatalf("cycle got %v, want nil", got)
	}

	// Chain exceeding maxReplacementHops returns nil.
	chainStart := newTestSessionState(100)
	chainStart.retire()
	cur := chainStart
	for i := 1; i <= maxReplacementHops+2; i++ {
		nxt := newTestSessionState(uint64(100 + i))
		nxt.retire()
		p.replacedBy[cur.info.ID] = nxt
		cur = nxt
	}
	farActive := newTestSessionState(200)
	p.active = []*sessionState{farActive}
	p.replacedBy[cur.info.ID] = farActive
	if got := p.resolveReplacementLocked(chainStart); got != nil {
		p.mu.Unlock()
		t.Fatalf("over-limit chain got %v, want nil", got)
	}

	// Prune keeps active-resolving entries and drops dead/cyclic ones above 256.
	p.replacedBy = make(map[uint64]*sessionState)
	p.active = []*sessionState{target}
	liveOld := newTestSessionState(300)
	liveOld.retire()
	p.replacedBy[liveOld.info.ID] = target
	p.replacedBy[c1.info.ID] = c2
	p.replacedBy[c2.info.ID] = c1
	for id := uint64(1000); id < 1260; id++ {
		dead := newTestSessionState(id)
		dead.retire()
		p.replacedBy[id] = dead
	}
	p.pruneReplacedByLocked()
	if p.replacedBy[liveOld.info.ID] != target {
		p.mu.Unlock()
		t.Fatalf("prune dropped liveOld mapping")
	}
	if _, ok := p.replacedBy[c1.info.ID]; ok {
		p.mu.Unlock()
		t.Fatalf("prune kept cyclic mapping c1")
	}
	if len(p.replacedBy) != 1 {
		n := len(p.replacedBy)
		p.mu.Unlock()
		t.Fatalf("prune left %d entries, want 1", n)
	}
	p.mu.Unlock()
}
