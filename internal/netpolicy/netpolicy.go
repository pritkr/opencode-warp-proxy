// Package netpolicy holds pure network-classification and host-routing rules
// shared between the proxy listener and the WARP session pool so both enforce
// identical bypass, IP, and local-DNS semantics without circular imports.
package netpolicy

import (
	"errors"
	"net"
	"net/url"
	"strings"
)

// DefaultBypassHosts lists direct/BYOK model provider domains that bypass WARP
// by default when OPENCODE_WARP_HOSTS is not explicitly set.
// Kept in lockstep with contract.json and plugin/trigger.js (verified by tests).
var DefaultBypassHosts = []string{
	// Google / Gemini
	"generativelanguage.googleapis.com",
	"aiplatform.googleapis.com",
	"cloudcode-pa.googleapis.com",
	"daily-cloudcode-pa.googleapis.com",
	"gemini.google.com",
	"aistudio.google.com",
	"accounts.google.com",
	"oauth2.googleapis.com",
	// OpenAI / ChatGPT
	"openai.com",
	"chatgpt.com",
	"openai.azure.com",
	// Anthropic / Claude
	"anthropic.com",
	"claude.ai",
	// Other direct model providers
	"mistral.ai",
	"groq.com",
	"cohere.com",
	"cohere.ai",
	"x.ai",
	"perplexity.ai",
	"openrouter.ai",
	"together.ai",
	"together.xyz",
	"fireworks.ai",
	"cerebras.ai",
	"githubcopilot.com",
	"copilot-proxy.githubusercontent.com",
}

// NormalizeHostPattern strips schemes, ports, brackets, IPv6 zones, leading
// wildcards/dots, and trailing dots from a configured host pattern.
func NormalizeHostPattern(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if strings.Contains(h, "://") {
		if u, err := url.Parse(h); err == nil && u.Hostname() != "" {
			h = u.Hostname()
		}
	} else if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.Trim(strings.ToLower(h), "[]")
	if i := strings.IndexByte(h, '%'); i >= 0 {
		h = h[:i]
	}
	h = strings.TrimRight(h, ".")
	h = strings.TrimPrefix(h, "*.")
	h = strings.TrimLeft(h, ".")
	return h
}

// ParseHostList parses a comma-separated host list, ignoring empty and "*" entries.
func ParseHostList(raw string) []string {
	var hosts []string
	for _, part := range strings.Split(raw, ",") {
		h := NormalizeHostPattern(part)
		if h != "" && h != "*" {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

// ParseWarpHosts parses an explicit OPENCODE_WARP_HOSTS allowlist.
// A "*" wildcard returns nil, meaning all non-bypassed hosts use WARP.
func ParseWarpHosts(raw string) []string {
	var hosts []string
	for _, part := range strings.Split(raw, ",") {
		h := NormalizeHostPattern(part)
		if h == "" {
			continue
		}
		if h == "*" {
			return nil
		}
		hosts = append(hosts, h)
	}
	return hosts
}

// NormalizeTargetHost extracts a normalized lowercase host without port,
// brackets, IPv6 zone ID, or trailing dot from a CONNECT authority.
func NormalizeTargetHost(target string) string {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		host = target
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	return strings.TrimRight(host, ".")
}

// HostMatchesAny reports whether normalized host equals or is a subdomain of
// any pattern in patterns.
func HostMatchesAny(host string, patterns []string) bool {
	if host == "" {
		return false
	}
	for _, p := range patterns {
		if host == p || strings.HasSuffix(host, "."+p) {
			return true
		}
	}
	return false
}

// IsNonPublicIP reports whether ip falls in loopback, RFC1918/ULA private,
// link-local, unspecified, multicast, or CGNAT (100.64.0.0/10) space.
func IsNonPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true // CGNAT 100.64.0.0/10
	}
	return false
}

// IsPublicIP reports whether raw parses as a globally routable unicast IP.
func IsPublicIP(raw string) bool {
	ip := net.ParseIP(raw)
	if ip == nil {
		return false
	}
	return !IsNonPublicIP(ip)
}

// IsBypassAuthority reports whether authority (host or host:port) must be
// dialed direct. Decided from the literal authority string only — never DNS:
// localhost names, and literal loopback/private/link-local/ULA/multicast/CGNAT IPs.
func IsBypassAuthority(authority string) bool {
	host := NormalizeTargetHost(authority)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return IsNonPublicIP(ip)
}

// IsLocalTargetDNSError reports whether err is a not-found DNS error for the
// requested target host itself (as opposed to a tunnel/proxy resolution failure).
func IsLocalTargetDNSError(err error, target string) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		host, _, splitErr := net.SplitHostPort(target)
		if splitErr != nil {
			host = target
		}
		return host == "" || strings.EqualFold(dnsErr.Name, host)
	}
	return false
}
