package warp

import (
	"encoding/hex"
	"net"
	"os"
	"strings"
	"time"
)

const (
	coloQuotaWindow    = 10 * time.Minute
	coloQuotaThreshold = 30
	coloCooldownTTL    = 3 * time.Minute
)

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
		return p.hasUsableChainedLocked(time.Now())
	}
	now := time.Now()
	if len(p.chainedEndpoints) > 0 && !UpstreamsDisabled() {
		return p.activeV632CooldownsLocked(now) >= 2 || p.activeLocalV6CooldownsLocked(now) >= 2
	}
	return p.activeLocalV6CooldownsLocked(now) >= 4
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

func (p *Pool) recordQuotaCooldownsLocked(prev *sessionState, now time.Time) {
	if prev == nil {
		return
	}
	if prev.upstream != "" {
		// Brief spread cooldown so rotations cycle across distinct upstreams
		// without locking out a proxy's remaining clean /64s.
		p.coolLocked("up:"+prev.upstream, 3*time.Second, now)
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
