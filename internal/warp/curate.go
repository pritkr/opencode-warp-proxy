package warp

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"
)

func reCurateIntervalFromEnv() time.Duration {
	const def = 10 * time.Minute
	if v := strings.TrimSpace(os.Getenv("OPENCODE_WARP_RECURATE_INTERVAL")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= 5*time.Second {
			return d
		}
	}
	return def
}

func (p *Pool) reCurateLoop() {
	if p.upstreamsPath != "" || strings.TrimSpace(os.Getenv("OPENCODE_WARP_UPSTREAMS")) != "" {
		p.reCurateOnce()
	}
	watchTicker := time.NewTicker(15 * time.Second)
	defer watchTicker.Stop()
	periodicTicker := time.NewTicker(reCurateIntervalFromEnv())
	defer periodicTicker.Stop()

	for {
		select {
		case <-p.stopCh:
			return
		case <-watchTicker.C:
			if p.upstreamsPath == "" {
				continue
			}
			st, err := os.Stat(p.upstreamsPath)
			changed := false
			p.curateMu.Lock()
			if err != nil {
				if os.IsNotExist(err) && !p.lastUpstreamsMod.IsZero() {
					p.lastUpstreamsMod = time.Time{}
					changed = true
				}
			} else if !st.ModTime().Equal(p.lastUpstreamsMod) {
				p.lastUpstreamsMod = st.ModTime()
				changed = true
			}
			p.curateMu.Unlock()
			if changed {
				p.reCurateOnce()
			}
		case <-periodicTicker.C:
			p.reCurateOnce()
		}
	}
}

func (p *Pool) setRefreshError(msg string) { p.mu.Lock(); p.refreshError = msg; p.mu.Unlock() }

func (p *Pool) reCurateOnce() {
	if p.tlsCfg == nil || p.masqueTCPEP == nil {
		return
	}
	if !p.curateMu.TryLock() {
		return
	}
	defer p.curateMu.Unlock()

	select {
	case <-p.stopCh:
		return
	default:
	}

	if p.upstreamsPath != "" {
		if st, err := os.Stat(p.upstreamsPath); err == nil {
			p.lastUpstreamsMod = st.ModTime()
		} else if os.IsNotExist(err) {
			p.lastUpstreamsMod = time.Time{}
		}
	}

	raw, fileOnly, snapshot, readErr := loadUpstreamSnapshot(p.upstreamsPath)
	if readErr != nil {
		p.setRefreshError(readErr.Error())
		return
	}
	p.setRefreshError("")
	if len(raw) == 0 {
		p.mu.Lock()
		if !p.closed {
			p.chainedEndpoints = nil
			p.chainedIdx = 0
			p.clearCooldownPrefixLocked("up:", nil)
			p.clearCooldownPrefixLocked("dead:", nil)
			p.upstreamFails = nil
		}
		p.mu.Unlock()
		return
	}

	ctx, cancel := context.WithTimeout(p.poolCtx(), 45*time.Second)
	defer cancel()

	p.mu.Lock()
	localColo := p.localColo
	p.mu.Unlock()

	verified := FilterUpstreams(ctx, raw, FilterOptions{
		LocalColo:    localColo,
		MaxRTT:       2500 * time.Millisecond,
		TLSConfig:    p.tlsCfg,
		MasqueTarget: p.masqueTCPEP.String(),
	})
	if p.poolCtx().Err() != nil {
		return
	}
	if len(verified) == 0 {
		p.setRefreshError("no upstream passed validation")
		return
	}

	partial := ctx.Err() != nil
	chained := make([]endpoint, 0, len(verified))
	keep := make(map[string]struct{}, len(verified))
	for _, u := range verified {
		keep[u.RawURL] = struct{}{}
		chained = append(chained, endpoint{
			tcp:       p.masqueTCPEP,
			label:     fmt.Sprintf("warp+%s(%s)", u.Label, u.Colo),
			transport: "warp-over-proxy",
			upstream:  u.RawURL,
			chained:   true,
			colo:      u.Colo,
		})
	}
	p.mu.Lock()
	if !p.closed {
		if partial {
			for _, old := range p.chainedEndpoints {
				if _, ok := keep[old.upstream]; !ok {
					keep[old.upstream] = struct{}{}
					chained = append(chained, old)
				}
			}
		}
		p.chainedEndpoints = chained
		p.chainedIdx = 0
		p.clearCooldownPrefixLocked("up:", keep)
		p.clearCooldownPrefixLocked("dead:", keep)
		for _, u := range verified {
			// Freshly verified proxies proved reachable; clear reachability
			// quarantines (and quarantine-originated up: backoffs) while
			// preserving genuine 429 up: cooldowns on non-quarantined proxies.
			if _, wasDead := p.cooldowns["dead:"+u.RawURL]; wasDead {
				delete(p.cooldowns, "dead:"+u.RawURL)
				delete(p.cooldowns, "up:"+u.RawURL)
			}
			delete(p.upstreamFails, u.RawURL)
		}
		for k := range p.upstreamFails {
			if _, ok := keep[k]; !ok {
				delete(p.upstreamFails, k)
			}
		}
	}
	p.mu.Unlock()
	p.triggerWake()

	if !partial && os.Getenv("OPENCODE_WARP_AUTO_PRUNE") == "1" && p.upstreamsPath != "" {
		if len(fileOnly) > 0 {
			fileSet := make(map[string]struct{}, len(fileOnly))
			for _, u := range fileOnly {
				fileSet[u] = struct{}{}
			}
			var fileVerified []FilteredUpstream
			for _, v := range verified {
				if _, ok := fileSet[v.RawURL]; ok {
					fileVerified = append(fileVerified, v)
				}
			}
			if len(fileVerified) > 0 {
				if err := pruneUnchanged(p.upstreamsPath, snapshot, fileVerified); err != nil {
					p.setRefreshError(err.Error())
					return
				}
				if st, err := os.Stat(p.upstreamsPath); err == nil {
					p.lastUpstreamsMod = st.ModTime()
				}
			}
		}
	}
}
