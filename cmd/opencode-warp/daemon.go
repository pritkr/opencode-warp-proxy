package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/pritkr/opencode-warp-proxy/internal/control"
	"github.com/pritkr/opencode-warp-proxy/internal/proxy"
	"github.com/pritkr/opencode-warp-proxy/internal/warp"
)

// daemonRuntime owns the shared listen -> pool -> proxy -> shutdown lifecycle
// used by both `start` and `run`.
type daemonRuntime struct {
	ln         net.Listener
	pool       *warp.Pool
	px         *proxy.Server
	listenAddr string
	serveErr   chan error
}

func startDaemonRuntime(ctx context.Context, addr, warpPath string) (*daemonRuntime, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}
	pool, err := warp.NewPool(ctx, warpPath)
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("init warp pool: %w", err)
	}
	listenAddr := normalizeProbeAddr(ln.Addr().String())
	// warp.Pool satisfies proxy.Pool, proxy.KeyedPool, and proxy.DialRecoveryOwner directly.
	px := proxy.New(pool, listenAddr)
	serveErr := make(chan error, 1)
	go func() { serveErr <- px.Serve(ln) }()
	return &daemonRuntime{
		ln:         ln,
		pool:       pool,
		px:         px,
		listenAddr: listenAddr,
		serveErr:   serveErr,
	}, nil
}

func (d *daemonRuntime) shutdown(timeout time.Duration) {
	if d == nil {
		return
	}
	shutCtx, shutCancel := context.WithTimeout(context.Background(), timeout)
	defer shutCancel()
	_ = d.px.Shutdown(shutCtx)
	_ = d.pool.Close()
	_ = d.ln.Close()
}

func newPoolControlServer(ctrlAddr, listenAddr string, pool *warp.Pool, out *os.File, onStop func()) (*control.Server, error) {
	return control.NewServer(ctrlAddr, control.Config{
		OnStatus: func() control.Status {
			st := buildStatus(listenAddr, pool.Status())
			metrics := pool.Metrics()
			st.PendingDials = metrics.PendingDials
			st.DialTimeouts = metrics.DialTimeouts
			st.LastSuccessfulDial = metrics.LastSuccess
			st.LastRefreshError = metrics.RefreshError
			st.Connecting = metrics.Connecting
			return st
		},
		OnFailover: func(ctx context.Context, key string) (control.RotateResponse, error) {
			info, debounced, err := pool.RecoverTransport(ctx, key)
			if err != nil {
				return control.RotateResponse{}, err
			}
			return control.RotateResponse{Rotated: !debounced, Debounced: debounced, SessionID: strconv.FormatUint(info.ID, 10)}, nil
		},
		OnRotateKey: func(rctx context.Context, key string) (control.RotateResponse, error) {
			info, debounced, err := pool.RotateKey(rctx, key)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s [rotate key=%s] error: %v\n", time.Now().Format(time.RFC3339), key, err)
				return control.RotateResponse{}, err
			}
			line := formatSessionLine(info)
			if debounced {
				return control.RotateResponse{
					Rotated:   false,
					Debounced: true,
					SessionID: strconv.FormatUint(info.ID, 10),
					Message:   line,
				}, nil
			}
			if out != nil {
				fmt.Fprintf(out, "%s [rotate key=%s] -> %s\n", time.Now().Format(time.RFC3339), key, line)
			}
			return control.RotateResponse{
				Rotated:   true,
				SessionID: strconv.FormatUint(info.ID, 10),
				Message:   line,
			}, nil
		},
		OnReset: func(rctx context.Context) (control.RotateResponse, error) {
			info, err := pool.Reset(rctx)
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s [reset] error: %v\n", time.Now().Format(time.RFC3339), err)
				return control.RotateResponse{}, err
			}
			line := formatSessionLine(info)
			if out != nil {
				fmt.Fprintf(out, "%s [reset] -> %s\n", time.Now().Format(time.RFC3339), line)
			}
			return control.RotateResponse{
				Rotated:   true,
				SessionID: strconv.FormatUint(info.ID, 10),
				Message:   line,
			}, nil
		},
		OnStop: onStop,
		OnFailure: func(err error) {
			fmt.Fprintf(os.Stderr, "control listener failed: %v\n", err)
			if onStop != nil {
				onStop()
			}
		},
	})
}

func buildStatus(listenAddr string, sessions []warp.SessionInfo) control.Status {
	st := control.Status{
		Running:   true,
		ProxyAddr: listenAddr,
		Sessions:  make([]control.SessionSummary, 0, len(sessions)),
	}
	seen := make(map[string]struct{})
	for _, s := range sessions {
		if s.Active {
			st.ReadyActive++
		}
		switch s.State {
		case "standby":
			st.ReadyStandby++
		case "draining":
			st.Draining++
		case "unhealthy":
			st.Unhealthy++
		}
		st.Reconnects += s.Reconnects
		st.OldestDrainAge = max(st.OldestDrainAge, s.DrainAge)
		st.Sessions = append(st.Sessions, control.SessionSummary{
			State:       s.State,
			ID:          s.ID,
			Endpoint:    s.Endpoint,
			Transport:   s.Transport,
			EgressV4:    s.EgressV4,
			EgressV6:    s.EgressV6,
			Colo:        s.Colo,
			ActiveConns: s.ActiveConns,
			Active:      s.Active,
		})
		for _, ip := range []string{s.EgressV4, s.EgressV6} {
			if ip != "" {
				seen[ip] = struct{}{}
			}
		}
		if s.Active {
			st.SessionID = strconv.FormatUint(s.ID, 10)
			if s.EgressV4 != "" {
				st.EgressIP = s.EgressV4
			} else {
				st.EgressIP = s.EgressV6
			}
		}
	}
	st.DistinctEgress = len(seen)
	return st
}
