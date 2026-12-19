package secure

import (
	"path/filepath"
	"testing"
)

func TestClientStore_PersistsAndSelects(t *testing.T) {
	path := filepath.Join(t.TempDir(), "creds.json")
	s, err := LoadOrCreateClientStore(path)
	if err != nil {
		t.Fatal(err)
	}
	lt, _ := NewPSK()
	if err := s.PutRecord("server-a", lt); err != nil {
		t.Fatal(err)
	}

	s2, err := LoadOrCreateClientStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if s2.PairingPSK() != s.PairingPSK() {
		t.Fatal("pairing PSK not persisted")
	}
	if p, ok := s2.SelectPSK("server-a", lt.ID(), PSKCodeLongTerm); !ok || p != lt {
		t.Fatal("long-term PSK not selected for its server")
	}
	if _, ok := s2.SelectPSK("server-b", lt.ID(), PSKCodeLongTerm); ok {
		t.Fatal("long-term PSK matched for another server")
	}
	if _, ok := s2.SelectPSK("server-a", lt.ID(), PSKCodePairing); ok {
		t.Fatal("long-term PSK matched under the pairing category")
	}
	if p, ok := s2.SelectPSK("x", s2.PairingPSK().ID(), PSKCodePairing); !ok || p != s2.PairingPSK() {
		t.Fatal("pairing PSK not selected")
	}
	if _, ok := s2.SelectPSK("x", SentinelPSK().ID(), PSKCodeSentinel); !ok {
		t.Fatal("sentinel not selected")
	}
}

func TestClientStore_EvictsAtCapacity(t *testing.T) {
	s, err := LoadOrCreateClientStore(filepath.Join(t.TempDir(), "creds.json"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < s.capacity+3; i++ {
		p, _ := NewPSK()
		if err := s.PutRecord(string(rune('a'+i)), p, "a"); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(s.Records()); n != s.capacity {
		t.Fatalf("records = %d, want %d", n, s.capacity)
	}
	if !s.HasRecord("a") {
		t.Fatal("kept record was evicted")
	}
}
