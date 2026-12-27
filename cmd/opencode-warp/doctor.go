package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/pritkr/opencode-warp-proxy/internal/config"
	"github.com/pritkr/opencode-warp-proxy/internal/control"
	"github.com/pritkr/opencode-warp-proxy/internal/warp"
	"github.com/pritkr/opencode-warp-proxy/plugin"
)

func cleanResumeLocks() int {
	dir := os.TempDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "opencode-warp-resume-") {
			continue
		}
		if !strings.HasSuffix(name, ".lock") && !strings.HasSuffix(name, ".lock.mtx") {
			continue
		}
		if os.Remove(filepath.Join(dir, name)) == nil {
			removed++
		}
	}
	return removed
}

func tryStartInstalledService() (bool, string) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return false, ""
	}
	switch runtime.GOOS {
	case "darwin":
		plist := filepath.Join(home, "Library", "LaunchAgents", "com.opencode.warp.plist")
		if _, err := os.Stat(plist); err != nil {
			return false, ""
		}
		target := fmt.Sprintf("gui/%d/com.opencode.warp", os.Getuid())
		if exec.Command("launchctl", "kickstart", target).Run() == nil {
			return true, "started LaunchAgent com.opencode.warp"
		}
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		if exec.Command("launchctl", "bootstrap", domain, plist).Run() == nil {
			return true, "bootstrapped LaunchAgent com.opencode.warp"
		}
		return false, ""
	case "linux":
		unit := filepath.Join(home, ".config", "systemd", "user", "opencode-warp.service")
		if _, err := os.Stat(unit); err != nil {
			return false, ""
		}
		if exec.Command("systemctl", "--user", "start", "opencode-warp.service").Run() == nil {
			return true, "started systemd user unit opencode-warp.service"
		}
		return false, ""
	case "windows":
		if exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			"if (Get-ScheduledTask -TaskName 'OpenCodeWarp' -ErrorAction SilentlyContinue) { Start-ScheduledTask -TaskName 'OpenCodeWarp' } else { exit 1 }").Run() == nil {
			return true, "started Scheduled Task OpenCodeWarp"
		}
		return false, ""
	default:
		return false, ""
	}
}

func probeProxyTrace(proxyAddr string) (ip, colo string, latency time.Duration, err error) {
	u, err := url.Parse("http://" + normalizeProbeAddr(proxyAddr))
	if err != nil {
		return "", "", 0, err
	}
	client := &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			Proxy:                 http.ProxyURL(u),
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   8 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
		},
	}
	t0 := time.Now()
	resp, err := client.Get("https://www.cloudflare.com/cdn-cgi/trace")
	if err != nil {
		return "", "", time.Since(t0), err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return "", "", time.Since(t0), err
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", time.Since(t0), fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	raw := string(body)
	v4, v6, parsedColo := warp.ParseTrace(raw)
	ip = v4
	if ip == "" {
		ip = v6
	}
	colo = parsedColo
	var warpVal string
	for _, line := range strings.Split(raw, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "warp="); ok {
			warpVal = v
			break
		}
	}
	if warpVal != "on" || ip == "" {
		return ip, colo, time.Since(t0), fmt.Errorf("trace returned warp=%q ip=%q", warpVal, ip)
	}
	return ip, colo, time.Since(t0), nil
}

func pruneDeadUpstreamsForRepair() *doctorCheck {
	if warp.UpstreamsDisabled() {
		return nil
	}
	upPath, err := warp.UpstreamsFilePath()
	if err != nil {
		return nil
	}
	raw, snapshot, err := warp.LoadUpstreamFileSnapshot(upPath)
	if err != nil || len(raw) == 0 {
		return nil
	}
	warpPath, err := defaultWarpPath()
	if err != nil {
		return &doctorCheck{Name: "upstreams", Status: "warn", Detail: fmt.Sprintf("warp config path: %v", err)}
	}
	tlsCfg, masqueTarget, err := warp.NewIdentityTLSConfig(warpPath)
	if err != nil {
		return &doctorCheck{Name: "upstreams", Status: "warn", Detail: fmt.Sprintf("init warp tls: %v", err)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	verified := warp.FilterUpstreams(ctx, raw, warp.FilterOptions{
		TLSConfig:    tlsCfg,
		MasqueTarget: masqueTarget,
	})
	if ctx.Err() != nil {
		return &doctorCheck{Name: "upstreams", Status: "warn", Detail: fmt.Sprintf("upstream probe timed out (%d/%d verified); kept %s unchanged", len(verified), len(raw), upPath)}
	}
	if err := warp.PruneUpstreamsIfUnchanged(upPath, snapshot, verified); err != nil {
		return &doctorCheck{Name: "upstreams", Status: "warn", Detail: fmt.Sprintf("prune %s: %v", upPath, err)}
	}
	pruned := len(raw) - len(verified)
	if pruned > 0 {
		detail := fmt.Sprintf("pruned %d dead entries (%d/%d live in %s)", pruned, len(verified), len(raw), upPath)
		if len(verified) == 0 {
			detail = fmt.Sprintf("pruned %d dead entries in %s (0 live; using local WARP)", pruned, upPath)
		}
		return &doctorCheck{Name: "upstreams", Status: "ok", Fixed: true, Detail: detail}
	}
	return &doctorCheck{Name: "upstreams", Status: "ok", Detail: fmt.Sprintf("verified %d/%d live entries in %s", len(verified), len(raw), upPath)}
}

func runDoctorOrRepair(args []string, repairMode bool) int {
	name := "doctor"
	if repairMode {
		name = "repair"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fix := fs.Bool("fix", repairMode, "repair fixable issues")
	asJSON := fs.Bool("json", false, "output JSON")
	noPrune := fs.Bool("no-prune", false, "skip pruning dead upstreams.txt entries during repair")
	noProbe := fs.Bool("no-probe", false, "skip live WARP proxy probe during repair")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if repairMode {
		*fix = true
	}

	var checks []doctorCheck
	ctrlAddr := config.ControlAddr()
	st, statusErr := control.GetStatus(ctrlAddr)
	daemonUp := statusErr == nil
	serviceStartedMsg := ""

	// In repair mode on the default control path, auto-start an installed OS service if stopped.
	if repairMode && !daemonUp && os.Getenv("OPENCODE_WARP_CONTROL") == "" {
		if started, msg := tryStartInstalledService(); started {
			serviceStartedMsg = msg
			deadline := time.Now().Add(15 * time.Second)
			for time.Now().Before(deadline) {
				time.Sleep(400 * time.Millisecond)
				if s, err := control.GetStatus(ctrlAddr); err == nil {
					st = s
					daemonUp = true
					break
				}
			}
		}
	}

	// Prune dead upstreams BEFORE resetting the pool so Reset reloads the clean list.
	var upstreamsCheck *doctorCheck
	if repairMode && daemonUp && !*noPrune {
		upstreamsCheck = pruneDeadUpstreamsForRepair()
	}

	// 1. Daemon & control socket / control.json check.
	if daemonUp {
		ready := 0
		for _, s := range st.Sessions {
			if s.Active {
				ready++
			}
		}
		shouldReset := repairMode || (*fix && (ready == 0 || st.Unhealthy > 0))
		if shouldReset {
			resp, rerr := control.Reset(ctrlAddr)
			if rerr != nil && (strings.Contains(rerr.Error(), "status 404") || strings.Contains(rerr.Error(), "status 501")) {
				resp, rerr = control.Rotate(ctrlAddr)
			}
			if rerr != nil {
				checks = append(checks, doctorCheck{
					Name:   "daemon",
					Status: "fail",
					Detail: fmt.Sprintf("running on %s, pool reset failed: %v", st.ProxyAddr, rerr),
				})
			} else {
				if fresh, ferr := control.GetStatus(ctrlAddr); ferr == nil {
					st = fresh
					ready = 0
					for _, s := range st.Sessions {
						if s.Active {
							ready++
						}
					}
				}
				detail := fmt.Sprintf("reset pool on %s (%d ready active, %d ready standby, %d unhealthy)", st.ProxyAddr, ready, st.ReadyStandby, st.Unhealthy)
				if resp.Message != "" {
					detail = fmt.Sprintf("reset pool on %s -> %s (%d active, %d standby)", st.ProxyAddr, resp.Message, ready, st.ReadyStandby)
				}
				if serviceStartedMsg != "" {
					detail = serviceStartedMsg + "; " + detail
				}
				checks = append(checks, doctorCheck{Name: "daemon", Status: "ok", Fixed: true, Detail: detail})
			}
		} else {
			state := "ok"
			if ready == 0 || st.Unhealthy > 0 {
				state = "warn"
			}
			checks = append(checks, doctorCheck{Name: "daemon", Status: state, Detail: fmt.Sprintf("running on %s (%d ready active, %d ready standby, %d unhealthy)", st.ProxyAddr, ready, st.ReadyStandby, st.Unhealthy)})
		}
	} else {
		c := doctorCheck{Name: "daemon", Status: "ok", Detail: "not running"}
		if info, err := os.Lstat(ctrlAddr); err == nil {
			if runtime.GOOS != "windows" && info.Mode()&os.ModeSocket != 0 {
				if conn, derr := net.DialTimeout("unix", ctrlAddr, 200*time.Millisecond); derr == nil {
					_ = conn.Close()
				} else {
					c.Status = "warn"
					c.Detail = fmt.Sprintf("stale control socket at %s", ctrlAddr)
					if *fix {
						if rerr := os.Remove(ctrlAddr); rerr == nil {
							c.Status = "ok"
							c.Fixed = true
							c.Detail = fmt.Sprintf("removed stale control socket %s", ctrlAddr)
						} else {
							c.Status = "fail"
							c.Detail = fmt.Sprintf("remove stale socket %s: %v", ctrlAddr, rerr)
						}
					}
				}
			} else if runtime.GOOS == "windows" && info.Mode().IsRegular() {
				c.Status = "warn"
				c.Detail = fmt.Sprintf("stale control file at %s", ctrlAddr)
				if *fix {
					if rerr := os.Remove(ctrlAddr); rerr == nil {
						c.Status = "ok"
						c.Fixed = true
						c.Detail = fmt.Sprintf("removed stale control file %s", ctrlAddr)
					} else {
						c.Status = "fail"
						c.Detail = fmt.Sprintf("remove stale control file %s: %v", ctrlAddr, rerr)
					}
				}
			}
		}
		checks = append(checks, c)
	}

	// 2. OpenCode service.json check.
	if sp, err := config.ServiceJSONPath(); err != nil {
		checks = append(checks, doctorCheck{Name: "service.json", Status: "fail", Detail: err.Error()})
	} else if env, rerr := config.ReadServiceProxy(sp); rerr != nil {
		// Never overwrite malformed service.json on --fix.
		checks = append(checks, doctorCheck{
			Name:   "service.json",
			Status: "fail",
			Detail: fmt.Sprintf("malformed %s: %v", sp, rerr),
		})
	} else {
		hasProxy := config.HasWarpProxy(env)
		expectedURL := "http://" + st.ProxyAddr
		effectiveKey := "OPENCODE_WARP_PROXY"
		effectiveVal := env["OPENCODE_WARP_PROXY"]
		mismatch := daemonUp && hasProxy && st.ProxyAddr != "" && effectiveVal != expectedURL
		if !mismatch && daemonUp && hasProxy && st.ProxyAddr != "" && config.GlobalProxyEnabled() && env["HTTPS_PROXY"] != expectedURL {
			effectiveKey = "HTTPS_PROXY"
			effectiveVal = env["HTTPS_PROXY"]
			mismatch = true
		}
		if !mismatch && daemonUp && !config.GlobalProxyEnabled() {
			for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
				if v := env[k]; v != "" && config.IsLoopbackProxyValue(v) {
					effectiveKey = k
					effectiveVal = v
					mismatch = true
					break
				}
			}
		}
		switch {
		case !daemonUp && hasProxy:
			c := doctorCheck{
				Name:   "service.json",
				Status: "fail",
				Detail: fmt.Sprintf("stranded proxy env in %s while daemon is stopped", sp),
			}
			if *fix {
				if cerr := config.ClearServiceProxy(sp); cerr != nil {
					c.Detail = fmt.Sprintf("clear %s: %v", sp, cerr)
				} else {
					c.Status = "ok"
					c.Fixed = true
					c.Detail = fmt.Sprintf("cleared stranded proxy env in %s", sp)
				}
			}
			checks = append(checks, c)
		case mismatch:
			c := doctorCheck{
				Name:   "service.json",
				Status: "warn",
				Detail: fmt.Sprintf("%s=%q mismatches daemon %s", effectiveKey, effectiveVal, st.ProxyAddr),
			}
			if *fix {
				if serr := config.SetServiceProxy(sp, st.ProxyAddr); serr != nil {
					c.Status = "fail"
					c.Detail = fmt.Sprintf("update %s: %v", sp, serr)
				} else {
					c.Status = "ok"
					c.Fixed = true
					c.Detail = fmt.Sprintf("updated proxy env in %s to %s", sp, st.ProxyAddr)
				}
			}
			checks = append(checks, c)
		case hasProxy:
			checks = append(checks, doctorCheck{Name: "service.json", Status: "ok", Detail: fmt.Sprintf("configured for %s", st.ProxyAddr)})
		case repairMode && daemonUp && st.ProxyAddr != "":
			c := doctorCheck{Name: "service.json", Status: "ok"}
			if serr := config.SetServiceProxy(sp, st.ProxyAddr); serr != nil {
				c.Status = "fail"
				c.Detail = fmt.Sprintf("configure %s: %v", sp, serr)
			} else {
				c.Fixed = true
				c.Detail = fmt.Sprintf("configured %s for %s", sp, st.ProxyAddr)
			}
			checks = append(checks, c)
		default:
			checks = append(checks, doctorCheck{Name: "service.json", Status: "ok", Detail: "clean (no proxy env set)"})
		}
	}

	// 3. Trigger plugin check.
	if tp, err := triggerPluginPath(); err != nil {
		checks = append(checks, doctorCheck{Name: "plugin", Status: "warn", Detail: err.Error()})
	} else if got, rerr := os.ReadFile(tp); rerr != nil {
		if os.IsNotExist(rerr) {
			c := doctorCheck{Name: "plugin", Status: "warn", Detail: fmt.Sprintf("not installed at %s", tp)}
			if *fix {
				if _, ierr := installTriggerPlugin(); ierr != nil {
					c.Status = "fail"
					c.Detail = fmt.Sprintf("install plugin: %v", ierr)
				} else {
					c.Status = "ok"
					c.Fixed = true
					c.Detail = fmt.Sprintf("installed plugin at %s", tp)
				}
			}
			checks = append(checks, c)
		} else {
			checks = append(checks, doctorCheck{Name: "plugin", Status: "warn", Detail: fmt.Sprintf("read %s: %v", tp, rerr)})
		}
	} else if !bytes.Equal(got, plugin.TriggerJS) {
		c := doctorCheck{Name: "plugin", Status: "warn", Detail: fmt.Sprintf("stale plugin at %s", tp)}
		if *fix {
			if _, ierr := installTriggerPlugin(); ierr != nil {
				c.Status = "fail"
				c.Detail = fmt.Sprintf("update plugin: %v", ierr)
			} else {
				c.Status = "ok"
				c.Fixed = true
				c.Detail = fmt.Sprintf("updated plugin at %s", tp)
			}
		}
		checks = append(checks, c)
	} else {
		checks = append(checks, doctorCheck{Name: "plugin", Status: "ok", Detail: fmt.Sprintf("up to date (%s)", tp)})
	}

	// 4. WARP profile check.
	if wp, err := defaultWarpPath(); err != nil {
		checks = append(checks, doctorCheck{Name: "warp.json", Status: "warn", Detail: err.Error()})
	} else if info, serr := os.Stat(wp); serr != nil {
		if os.IsNotExist(serr) {
			checks = append(checks, doctorCheck{Name: "warp.json", Status: "ok", Detail: "not yet registered (auto-registers on start)"})
		} else {
			checks = append(checks, doctorCheck{Name: "warp.json", Status: "fail", Detail: serr.Error()})
		}
	} else if raw, rerr := os.ReadFile(wp); rerr != nil {
		checks = append(checks, doctorCheck{Name: "warp.json", Status: "fail", Detail: rerr.Error()})
	} else if !json.Valid(raw) {
		checks = append(checks, doctorCheck{Name: "warp.json", Status: "fail", Detail: fmt.Sprintf("invalid JSON in %s", wp)})
	} else if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		c := doctorCheck{Name: "warp.json", Status: "warn", Detail: fmt.Sprintf("permissions %04o on %s (want 0600)", info.Mode().Perm(), wp)}
		if *fix {
			if cerr := os.Chmod(wp, 0o600); cerr != nil {
				c.Status = "fail"
				c.Detail = fmt.Sprintf("chmod %s: %v", wp, cerr)
			} else {
				c.Status = "ok"
				c.Fixed = true
				c.Detail = fmt.Sprintf("tightened permissions to 0600 on %s", wp)
			}
		}
		checks = append(checks, c)
	} else {
		checks = append(checks, doctorCheck{Name: "warp.json", Status: "ok", Detail: fmt.Sprintf("valid (%s)", wp)})
	}

	// 5. Upstreams file check.
	if upstreamsCheck != nil {
		checks = append(checks, *upstreamsCheck)
	} else if up, err := warp.UpstreamsFilePath(); err == nil {
		entries := warp.LoadUpstreamFileOnly(up)
		detail := fmt.Sprintf("%d entries in %s", len(entries), up)
		if warp.UpstreamsDisabled() {
			detail = fmt.Sprintf("disabled via OPENCODE_WARP_NO_UPSTREAMS=1 (%d entries in %s ignored)", len(entries), up)
		}
		checks = append(checks, doctorCheck{
			Name:   "upstreams",
			Status: "ok",
			Detail: detail,
		})
	}

	// 6. Resume lockfile cleanup (repair / doctor --fix).
	if *fix {
		if removed := cleanResumeLocks(); removed > 0 {
			checks = append(checks, doctorCheck{
				Name:   "locks",
				Status: "ok",
				Fixed:  true,
				Detail: fmt.Sprintf("removed %d stale resume lock file(s)", removed),
			})
		} else if repairMode {
			checks = append(checks, doctorCheck{
				Name:   "locks",
				Status: "ok",
				Detail: "clean (0 stale resume locks)",
			})
		}
	}

	// 7. Live end-to-end WARP proxy probe during repair.
	if repairMode && daemonUp && !*noProbe && st.ProxyAddr != "" {
		ip, colo, lat, perr := probeProxyTrace(st.ProxyAddr)
		if perr != nil {
			checks = append(checks, doctorCheck{
				Name:   "proxy-probe",
				Status: "fail",
				Detail: fmt.Sprintf("proxy %s failed WARP trace (%dms): %v", st.ProxyAddr, lat.Milliseconds(), perr),
			})
		} else {
			checks = append(checks, doctorCheck{
				Name:   "proxy-probe",
				Status: "ok",
				Detail: fmt.Sprintf("warp=on ip=%s colo=%s (%dms)", ip, emptyDash(colo), lat.Milliseconds()),
			})
		}
	}

	hasFail := false
	for _, c := range checks {
		if c.Status == "fail" {
			hasFail = true
			break
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"ok": !hasFail, "checks": checks})
	} else {
		for _, c := range checks {
			tag := c.Status
			if c.Fixed {
				tag = "fixed"
			}
			fmt.Printf("[%s] %s: %s\n", tag, c.Name, c.Detail)
		}
	}
	if hasFail {
		return 1
	}
	return 0
}
