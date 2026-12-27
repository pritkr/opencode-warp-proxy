package config

import (
	"errors"
	"net"
	"net/url"
	"strings"
)

// NoProxyList is the default bypass list injected into global-proxy configs and child processes.
const NoProxyList = "localhost,127.0.0.1,::1"

// MergeNoProxy combines default bypass entries with any existing NO_PROXY values
// (trimming whitespace and deduplicating case-insensitively). A literal "*" is
// preserved verbatim.
func MergeNoProxy(defaults string, existing ...string) string {
	seen := make(map[string]struct{})
	var merged []string
	add := func(raw string) bool {
		for _, part := range strings.Split(raw, ",") {
			item := strings.TrimSpace(part)
			if item == "" {
				continue
			}
			if item == "*" {
				return true
			}
			key := strings.ToLower(item)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			merged = append(merged, item)
		}
		return false
	}
	if add(defaults) {
		return "*"
	}
	for _, e := range existing {
		if add(e) {
			return "*"
		}
	}
	return strings.Join(merged, ",")
}

// IsLoopbackProxyValue reports whether raw is a proxy URL or host:port
// pointing at a local loopback/unspecified address (127.0.0.0/8, ::1, ::,
// localhost, or *.localhost). Non-loopback corporate proxies return false.
func IsLoopbackProxyValue(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if !strings.Contains(s, "://") {
		if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
			return ip.IsLoopback() || ip.IsUnspecified()
		}
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = "http://" + net.JoinHostPort(strings.Trim(h, "[]"), "80")
		} else {
			s = "http://" + s
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	host := strings.TrimRight(strings.ToLower(strings.Trim(u.Hostname(), "[]")), ".")
	if host == "" {
		return false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	return false
}

// NormalizeProxyURL normalizes a proxy address to an explicit URL, returning ""
// when proxyAddr is blank.
func NormalizeProxyURL(proxyAddr string) string {
	addr := strings.TrimSpace(proxyAddr)
	if addr == "" {
		return ""
	}
	if strings.Contains(addr, "://") {
		return addr
	}
	return "http://" + addr
}

func normalizeProxyURL(proxyAddr string) (string, error) {
	u := NormalizeProxyURL(proxyAddr)
	if u == "" {
		return "", errors.New("config: proxy address must not be empty")
	}
	return u, nil
}
