package warp

import (
	"sort"
	"time"
)

const maxReplacementHops = 16

type bindingEntry struct {
	sess        *sessionState
	lastSeen    time.Time
	keyed       bool
	autoRebound bool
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

// resolveReplacementLocked follows p.replacedBy starting from start (up to
// maxReplacementHops) and returns the first active replacement session, or nil
// if the chain terminates, cycles, or exceeds maxReplacementHops without
// reaching an active session.
func (p *Pool) resolveReplacementLocked(start *sessionState) *sessionState {
	if start == nil || p.replacedBy == nil {
		return nil
	}
	cur := p.replacedBy[start.info.ID]
	var seen map[uint64]struct{}
	for hops := 0; hops < maxReplacementHops && cur != nil; hops++ {
		if p.isActiveLocked(cur) {
			return cur
		}
		if seen == nil {
			seen = make(map[uint64]struct{}, 4)
			seen[start.info.ID] = struct{}{}
		}
		if _, dup := seen[cur.info.ID]; dup {
			return nil
		}
		seen[cur.info.ID] = struct{}{}
		cur = p.replacedBy[cur.info.ID]
	}
	if p.isActiveLocked(cur) {
		return cur
	}
	return nil
}

func (p *Pool) pruneReplacedByLocked() {
	if len(p.replacedBy) <= 256 {
		return
	}
	for id, target := range p.replacedBy {
		if p.isActiveLocked(target) {
			continue
		}
		if p.resolveReplacementLocked(target) == nil {
			delete(p.replacedBy, id)
		}
	}
}
