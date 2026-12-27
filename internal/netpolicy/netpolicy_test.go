package netpolicy

import (
	_ "embed"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"testing"
)

//go:embed contract.json
var contractJSON []byte

func TestDefaultBypassHostsMatchesContract(t *testing.T) {
	var c struct {
		DefaultBypassHosts []string `json:"default_bypass_hosts"`
	}
	if err := json.Unmarshal(contractJSON, &c); err != nil {
		t.Fatalf("parse contract.json: %v", err)
	}
	if !slices.Equal(DefaultBypassHosts, c.DefaultBypassHosts) {
		t.Fatalf("DefaultBypassHosts drifted from contract.json:\ngot:  %v\nwant: %v", DefaultBypassHosts, c.DefaultBypassHosts)
	}
}

func TestIPAndBypassClassification(t *testing.T) {
	for _, tc := range []struct {
		authority string
		want      bool
	}{
		{"localhost:8080", true},
		{"sub.localhost:443", true},
		{"127.0.0.1:443", true},
		{"[::1]:443", true},
		{"10.0.0.1:443", true},
		{"172.16.5.4:443", true},
		{"192.168.1.1:443", true},
		{"100.64.0.1:443", true},
		{"100.127.255.254:443", true},
		{"100.128.0.1:443", false},
		{"1.1.1.1:443", false},
		{"opencode.ai:443", false},
	} {
		if got := IsBypassAuthority(tc.authority); got != tc.want {
			t.Errorf("IsBypassAuthority(%q) = %v, want %v", tc.authority, got, tc.want)
		}
	}
	if IsPublicIP("not-an-ip") {
		t.Error("IsPublicIP(invalid) = true, want false")
	}
	if IsPublicIP("100.64.0.1") {
		t.Error("IsPublicIP(CGNAT) = true, want false")
	}
	if !IsPublicIP("1.1.1.1") {
		t.Error("IsPublicIP(1.1.1.1) = false, want true")
	}
}

func TestIsLocalTargetDNSError(t *testing.T) {
	miss := &net.DNSError{Name: "missing.example", IsNotFound: true}
	if !IsLocalTargetDNSError(miss, "missing.example:443") {
		t.Error("expected match for target host NXDOMAIN")
	}
	if IsLocalTargetDNSError(miss, "other.example:443") {
		t.Error("unexpected match for different host NXDOMAIN")
	}
	if IsLocalTargetDNSError(errors.New("boom"), "missing.example:443") {
		t.Error("unexpected match for non-DNS error")
	}
}
