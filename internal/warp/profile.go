package warp

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/Diniboy1123/usque/api"
	usqueconfig "github.com/Diniboy1123/usque/config"
)

// identity is a loaded WARP registration profile with parsed keys.
type identity struct {
	cfg  usqueconfig.Config
	priv *ecdsa.PrivateKey
	peer *ecdsa.PublicKey
}

// loadOrRegisterIdentity loads the profile at path, or registers a new
// device non-interactively (acceptTos=true, no stdin) and saves it.
func loadOrRegisterIdentity(path string) (*identity, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		var cfg usqueconfig.Config
		if err := json.Unmarshal(data, &cfg); err != nil {
			return nil, fmt.Errorf("parse profile %s: %w", path, err)
		}
		return identityFromCfg(cfg)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read profile %s: %w", path, err)
	}
	cfg, err := registerProfile()
	if err != nil {
		return nil, err
	}
	if err := saveProfile(path, cfg); err != nil {
		return nil, err
	}
	return identityFromCfg(cfg)
}

func registerProfile() (usqueconfig.Config, error) {
	acct, err := api.Register(api.DefaultModel, api.DefaultLocale, "", true)
	if err != nil {
		return usqueconfig.Config{}, fmt.Errorf("register: %w", err)
	}
	privBytes, pubPKIX, err := api.GenerateEcKeyPair()
	if err != nil {
		return usqueconfig.Config{}, fmt.Errorf("generate key pair: %w", err)
	}
	updated, err := api.EnrollKey(acct.ID, acct.Token, pubPKIX, "opencode-warp")
	if err != nil {
		return usqueconfig.Config{}, fmt.Errorf("enroll key: %w", err)
	}
	if len(updated.Config.Peers) == 0 {
		return usqueconfig.Config{}, fmt.Errorf("enroll: no peers in response")
	}
	peer := updated.Config.Peers[0]
	return usqueconfig.Config{
		PrivateKey:     base64.StdEncoding.EncodeToString(privBytes),
		EndpointV4:     parseEndpointIP(peer.Endpoint.V4),
		EndpointV6:     parseEndpointIP(peer.Endpoint.V6),
		EndpointH2V4:   usqueconfig.DefaultEndpointH2V4,
		EndpointH2V6:   usqueconfig.DefaultEndpointH2V6,
		EndpointPubKey: peer.PublicKey,
		ID:             updated.ID,
		AccessToken:    acct.Token,
		IPv4:           updated.Config.Interface.Addresses.V4,
		IPv6:           updated.Config.Interface.Addresses.V6,
	}, nil
}

func identityFromCfg(cfg usqueconfig.Config) (*identity, error) {
	if err := validateCfg(cfg); err != nil {
		return nil, err
	}
	priv, err := parsePrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	peer, err := parsePeerPublicKey(cfg.EndpointPubKey)
	if err != nil {
		return nil, fmt.Errorf("parse endpoint public key: %w", err)
	}
	return &identity{cfg: cfg, priv: priv, peer: peer}, nil
}

func validateCfg(cfg usqueconfig.Config) error {
	if cfg.PrivateKey == "" || cfg.EndpointPubKey == "" || cfg.ID == "" || cfg.AccessToken == "" {
		return fmt.Errorf("incomplete warp profile: missing key/id/token fields")
	}
	if cfg.EndpointV4 == "" && cfg.EndpointV6 == "" {
		return fmt.Errorf("incomplete warp profile: no endpoints")
	}
	return nil
}

func parsePrivateKey(b64 string) (*ecdsa.PrivateKey, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	if priv, err := x509.ParseECPrivateKey(der); err == nil {
		return priv, nil
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	priv, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is not ECDSA")
	}
	return priv, nil
}

func parsePeerPublicKey(s string) (*ecdsa.PublicKey, error) {
	var der []byte
	if block, _ := pem.Decode([]byte(s)); block != nil {
		der = block.Bytes
	} else if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		der = b
	} else {
		return nil, fmt.Errorf("endpoint public key is neither PEM nor base64")
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("endpoint public key is not ECDSA")
	}
	return ecPub, nil
}

func saveProfile(path string, cfg usqueconfig.Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	} else {
		dir = "."
	}
	f, err := os.CreateTemp(dir, ".warp-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// parseEndpointIP extracts the bare IP from API endpoint strings such as
// "162.159.198.1:0" or "[2606:4700:4700::1001]:0" (upstream slices suffixes
// blindly; this handles ip, ip:port, [v6], and [v6]:port forms).
func parseEndpointIP(s string) string {
	s = strings.TrimSpace(s)
	if ip := net.ParseIP(s); ip != nil {
		return s
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(host, "[]")
	}
	v := strings.TrimPrefix(s, "[")
	if i := strings.LastIndex(v, "]"); i >= 0 {
		return v[:i]
	}
	if i := strings.LastIndex(v, ":"); i >= 0 && i < len(v)-1 && allDigits(v[i+1:]) {
		return v[:i]
	}
	return v
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// buildEndpoints derives the session endpoint cycle from the profile:
// peer IPv4, peer IPv6, then the H2 IPv4 anycast IP — all on UDP/443,
// deduplicated by label.
func buildEndpoints(cfg usqueconfig.Config) []endpoint {
	var eps []endpoint
	seen := map[string]bool{}
	for _, ipStr := range []string{cfg.EndpointV4, cfg.EndpointV6, cfg.EndpointH2V4} {
		ip := net.ParseIP(strings.TrimSpace(ipStr))
		if ip == nil {
			continue
		}
		label := net.JoinHostPort(ip.String(), "443")
		if seen[label] {
			continue
		}
		seen[label] = true
		eps = append(eps, endpoint{udp: &net.UDPAddr{IP: ip, Port: 443}, label: label})
	}
	return eps
}
