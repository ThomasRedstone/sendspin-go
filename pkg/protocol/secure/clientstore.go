// ABOUTME: Client-side credential store — the client's pairing PSK and its
// ABOUTME: pairing records (server_id → long-term PSK), persisted as JSON.
package secure

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// MinPairingRecords is the record capacity the spec requires of a client.
const MinPairingRecords = 5

// ClientRecord is one pairing record: a server and the long-term PSK it
// shares with this client.
type ClientRecord struct {
	ServerID    string    `json:"server_id"`
	LongTermPSK string    `json:"long_term_psk"`
	LastUsed    time.Time `json:"last_used"`
}

type clientStoreFile struct {
	PairingPSK string         `json:"pairing_psk"`
	Records    []ClientRecord `json:"records"`
}

// ClientStore holds a client's pairing PSK and pairing records. It is safe
// for concurrent use; every change is written to disk before returning.
type ClientStore struct {
	mu       sync.Mutex
	path     string
	capacity int
	pairing  PSK
	records  []ClientRecord
}

// LoadOrCreateClientStore opens the store at path, creating it with a fresh
// pairing PSK (from crypto/rand) when it does not exist. The file is written
// with mode 0600 because it holds secrets.
func LoadOrCreateClientStore(path string) (*ClientStore, error) {
	s := &ClientStore{path: path, capacity: MinPairingRecords * 2}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		var f clientStoreFile
		if err := json.Unmarshal(data, &f); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		if s.pairing, err = ParsePSK(f.PairingPSK); err != nil {
			return nil, fmt.Errorf("%s: pairing_psk: %w", path, err)
		}
		s.records = f.Records
		return s, nil
	case os.IsNotExist(err):
		if s.pairing, err = NewPSK(); err != nil {
			return nil, err
		}
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
		return s, nil
	default:
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
}

// PairingPSK returns the client's long-lived pairing PSK.
func (s *ClientStore) PairingPSK() PSK {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pairing
}

// Records returns a copy of the pairing records.
func (s *ClientStore) Records() []ClientRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]ClientRecord(nil), s.records...)
}

// SelectPSK resolves a psk_id the server announced in Noise message 1, under
// its declared category: the Sentinel, this client's pairing PSK, or the
// long-term PSK of the record for serverID. A long-term PSK whose record
// belongs to another server is a misbinding and does not match.
func (s *ClientStore) SelectPSK(serverID, pskID string, category PSKCode) (PSK, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch category {
	case PSKCodeSentinel:
		if p := SentinelPSK(); p.ID() == pskID {
			return p, true
		}
	case PSKCodePairing:
		if s.pairing.ID() == pskID {
			return s.pairing, true
		}
	case PSKCodeLongTerm:
		for i, r := range s.records {
			p, err := ParsePSK(r.LongTermPSK)
			if err != nil || p.ID() != pskID {
				continue
			}
			if r.ServerID != serverID {
				return PSK{}, false
			}
			s.records[i].LastUsed = time.Now().UTC()
			_ = s.saveLocked()
			return p, true
		}
	}
	return PSK{}, false
}

// HasRecord reports whether a pairing record exists for serverID.
func (s *ClientStore) HasRecord(serverID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if r.ServerID == serverID {
			return true
		}
	}
	return false
}

// PutRecord persists a pairing record, replacing any record for the same
// server and evicting the least recently used one at capacity. Records for
// the servers in keep (open connections) are never evicted.
func (s *ClientStore) PutRecord(serverID string, psk PSK, keep ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.records[:0]
	for _, r := range s.records {
		if r.ServerID != serverID {
			out = append(out, r)
		}
	}
	s.records = out
	if len(s.records) >= s.capacity {
		sort.Slice(s.records, func(i, j int) bool { return s.records[i].LastUsed.Before(s.records[j].LastUsed) })
		for i, r := range s.records {
			if !contains(keep, r.ServerID) {
				s.records = append(s.records[:i], s.records[i+1:]...)
				break
			}
		}
	}
	s.records = append(s.records, ClientRecord{ServerID: serverID, LongTermPSK: psk.String(), LastUsed: time.Now().UTC()})
	return s.saveLocked()
}

// RemoveRecord drops the record for serverID (server/unpair).
func (s *ClientStore) RemoveRecord(serverID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.records[:0]
	for _, r := range s.records {
		if r.ServerID != serverID {
			out = append(out, r)
		}
	}
	s.records = out
	return s.saveLocked()
}

func (s *ClientStore) saveLocked() error {
	data, err := json.MarshalIndent(clientStoreFile{PairingPSK: s.pairing.String(), Records: s.records}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(s.path), err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	return os.Rename(tmp, s.path)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
