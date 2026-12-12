// Fork additions: exported bridges to internal helpers so the parent module
// can use them without importing github.com/Diniboy1123/usque/internal
// (Go's internal-package rule restricts it to the usque module itself).
package api

import (
	"crypto/ecdsa"

	"github.com/Diniboy1123/usque/internal"
)

// TunnelDNSResolver mirrors internal.TunnelDNSResolver.
type TunnelDNSResolver = internal.TunnelDNSResolver

// Constants mirrored from usque/internal.
const (
	L4ConnectSNI  = internal.L4ConnectSNI
	DefaultModel  = internal.DefaultModel
	DefaultLocale = internal.DefaultLocale
)

// GenerateEcKeyPair wraps internal.GenerateEcKeyPair.
func GenerateEcKeyPair() ([]byte, []byte, error) { return internal.GenerateEcKeyPair() }

// GenerateCert wraps internal.GenerateCert.
func GenerateCert(priv *ecdsa.PrivateKey, pub *ecdsa.PublicKey) ([][]byte, error) {
	return internal.GenerateCert(priv, pub)
}
