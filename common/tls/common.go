package tls

import (
	"crypto/tls"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	VersionTLS10 = 0x0301
	VersionTLS11 = 0x0302
	VersionTLS12 = 0x0303
	VersionTLS13 = 0x0304

	// Deprecated: SSLv3 is cryptographically broken, and is no longer
	// supported by this package. See golang.org/issue/32716.
	VersionSSL30 = 0x0300
)

// ParseCurvePreferences parses curve_preferences names into tls.CurveID values.
// Supported: P256, P384, P521, X25519, X25519MLKEM768.
func ParseCurvePreferences(names []string) ([]tls.CurveID, error) {
	if len(names) == 0 {
		return nil, nil
	}
	curves := make([]tls.CurveID, 0, len(names))
	for _, name := range names {
		switch strings.ToUpper(strings.TrimSpace(name)) {
		case "P256":
			curves = append(curves, tls.CurveP256)
		case "P384":
			curves = append(curves, tls.CurveP384)
		case "P521":
			curves = append(curves, tls.CurveP521)
		case "X25519":
			curves = append(curves, tls.X25519)
		case "X25519MLKEM768":
			// tls.X25519MLKEM768 is defined in Go 1.24+; keep the literal for older toolchains.
			curves = append(curves, tls.CurveID(4588))
		default:
			return nil, E.New("unknown curve preference: ", name)
		}
	}
	return curves, nil
}
