package secure

import (
	"bytes"
	"testing"
)

// The spec's reference vector: client_key = 0x00..0x1f, pairing_psk = 0xe0..0xff.
const specTokenVector = "SP:0AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYP6BYPC4PSOLZXH5DU6V97M5XXO74HR6LZ7J5PW674PT6X37T6757Y"

func TestPairingPSKToken_SpecVector(t *testing.T) {
	key := make([]byte, 32)
	var psk PSK
	for i := range key {
		key[i] = byte(i)
		psk[i] = byte(0xe0 + i)
	}
	got, err := EncodePairingPSKToken(key, psk)
	if err != nil {
		t.Fatal(err)
	}
	if got != specTokenVector {
		t.Fatalf("token = %s\nwant    %s", got, specTokenVector)
	}
	for _, in := range []string{specTokenVector, "  sp:0" + specTokenVector[4:] + "\n", specTokenVector[3:]} {
		k, p, err := DecodePairingPSKToken(in)
		if err != nil {
			t.Fatalf("decode %q: %v", in, err)
		}
		if !bytes.Equal(k, key) || p != psk {
			t.Fatalf("decode %q mismatched", in)
		}
	}
	if _, _, err := DecodePairingPSKToken("SP:1AAAA"); err == nil {
		t.Error("version 1 token accepted as version 0")
	}
}
