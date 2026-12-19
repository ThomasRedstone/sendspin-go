// ABOUTME: Pairing tokens — the SP:<version><base32> strings an operator copies
// ABOUTME: or scans from a client into a server to start pairing.
package secure

import (
	"encoding/base32"
	"fmt"
	"strings"
)

// PairingTokenPrefix starts every pairing token.
const PairingTokenPrefix = "SP:"

// EncodePairingPSKToken renders a version-0 pairing token: the client's
// public key followed by its pairing PSK, base32-encoded without padding and
// with every '2' transliterated to '9'.
func EncodePairingPSKToken(clientKey []byte, pairingPSK PSK) (string, error) {
	if len(clientKey) != KeySize {
		return "", fmt.Errorf("client key must be %d bytes, got %d", KeySize, len(clientKey))
	}
	payload := append(append([]byte{}, clientKey...), pairingPSK[:]...)
	body := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(payload)
	return PairingTokenPrefix + "0" + strings.ReplaceAll(body, "2", "9"), nil
}

// DecodePairingPSKToken parses a version-0 pairing token leniently, as the
// spec requires of decoders: surrounding whitespace and case are ignored and
// the SP: prefix is optional. Payload bytes past the 64 defined are ignored.
func DecodePairingPSKToken(token string) (clientKey []byte, pairingPSK PSK, err error) {
	t := strings.ToUpper(strings.TrimSpace(token))
	t = strings.TrimPrefix(t, PairingTokenPrefix)
	if t == "" || t[0] != '0' {
		return nil, PSK{}, fmt.Errorf("not a version-0 pairing token")
	}
	body := strings.ReplaceAll(t[1:], "9", "2")
	if pad := len(body) % 8; pad != 0 {
		body += strings.Repeat("=", 8-pad)
	}
	raw, err := base32.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, PSK{}, fmt.Errorf("malformed pairing token: %w", err)
	}
	if len(raw) < 2*KeySize {
		return nil, PSK{}, fmt.Errorf("pairing token payload is %d bytes, want at least %d", len(raw), 2*KeySize)
	}
	copy(pairingPSK[:], raw[KeySize:2*KeySize])
	return raw[:KeySize], pairingPSK, nil
}
