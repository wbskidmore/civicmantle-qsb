package audit

import (
	"bufio"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"state-qsb/internal/pqcrypto"
)

const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry is a single tamper-evident, PQ-signed audit event recorded by Plane 4.
type Entry struct {
	Seq           uint64                    `json:"seq"`
	Timestamp     string                    `json:"timestamp"`
	PrevHash      string                    `json:"prev_hash"`
	Principal     string                    `json:"principal"`
	DevicePosture string                    `json:"device_posture"`
	Method        string                    `json:"method"`
	Path          string                    `json:"path"`
	RecordID      string                    `json:"record_id,omitempty"`
	TLSKeyExch    string                    `json:"tls_key_exchange"`
	Plane         string                    `json:"plane"`
	Decision      string                    `json:"decision"`
	Reason        string                    `json:"reason"`
	EntryHash     string                    `json:"entry_hash"`
	Signature     *pqcrypto.HybridSignature `json:"pq_signature"`
}

// Ledger maintains an append-only hash-chained WORM JSONL audit file signed with hybrid PQ signatures.
type Ledger struct {
	mu       sync.Mutex
	filePath string
	pubPath  string
	signer   pqcrypto.AuditSigner
	seq      uint64
	lastHash string
}

// NewLedger creates or initializes a new tamper-evident ledger and writes its PQ public key alongside it.
func NewLedger(filePath string, signer pqcrypto.AuditSigner) (*Ledger, error) {
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return nil, fmt.Errorf("create audit dir: %w", err)
	}
	pubPath := filePath + ".pub.json"
	pubBytes, err := json.MarshalIndent(signer.PublicKey(), "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal pubkey: %w", err)
	}
	if err := os.WriteFile(pubPath, pubBytes, 0o644); err != nil {
		return nil, fmt.Errorf("write pubkey: %w", err)
	}
	// Truncate or create fresh file for this run
	if err := os.WriteFile(filePath, nil, 0o644); err != nil {
		return nil, fmt.Errorf("init ledger file: %w", err)
	}
	return &Ledger{
		filePath: filePath,
		pubPath:  pubPath,
		signer:   signer,
		seq:      0,
		lastHash: genesisHash,
	}, nil
}

// PublicKeyPath returns the path to the JSON verification key.
func (l *Ledger) PublicKeyPath() string {
	return l.pubPath
}

// Record hashes, signs (Ed25519 + Merkle-WOTS+ PQ), and appends an entry to disk.
func (l *Ledger) Record(e Entry) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.seq++
	e.Seq = l.seq
	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	e.PrevHash = l.lastHash

	canonical := canonicalPayload(e)
	sum := sha3.Sum256(canonical)
	e.EntryHash = hex.EncodeToString(sum[:])

	sig, err := l.signer.Sign([]byte(e.EntryHash))
	if err != nil {
		return Entry{}, fmt.Errorf("pq sign audit entry %d: %w", e.Seq, err)
	}
	e.Signature = sig

	line, err := json.Marshal(e)
	if err != nil {
		return Entry{}, fmt.Errorf("marshal audit entry: %w", err)
	}

	f, err := os.OpenFile(l.filePath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return Entry{}, fmt.Errorf("open ledger for append: %w", err)
	}
	defer f.Close()

	if _, err := f.Write(append(line, '\n')); err != nil {
		return Entry{}, fmt.Errorf("write ledger entry: %w", err)
	}

	l.lastHash = e.EntryHash
	return e, nil
}

func canonicalPayload(e Entry) []byte {
	payload := struct {
		Seq           uint64 `json:"seq"`
		Timestamp     string `json:"timestamp"`
		PrevHash      string `json:"prev_hash"`
		Principal     string `json:"principal"`
		DevicePosture string `json:"device_posture"`
		Method        string `json:"method"`
		Path          string `json:"path"`
		RecordID      string `json:"record_id,omitempty"`
		TLSKeyExch    string `json:"tls_key_exchange"`
		Plane         string `json:"plane"`
		Decision      string `json:"decision"`
		Reason        string `json:"reason"`
	}{
		Seq:           e.Seq,
		Timestamp:     e.Timestamp,
		PrevHash:      e.PrevHash,
		Principal:     e.Principal,
		DevicePosture: e.DevicePosture,
		Method:        e.Method,
		Path:          e.Path,
		RecordID:      e.RecordID,
		TLSKeyExch:    e.TLSKeyExch,
		Plane:         e.Plane,
		Decision:      e.Decision,
		Reason:        e.Reason,
	}
	b, _ := json.Marshal(payload)
	return b
}

// ScopeReport summarizes verified ledger integrity and exact forensic breach scope.
type ScopeReport struct {
	TotalEntries       int                 `json:"total_entries"`
	VerifiedEntries    int                 `json:"verified_entries"`
	SignatureAlgorithm string              `json:"signature_algorithm"`
	Decisions          map[string]int      `json:"decisions"`
	RecordsReadByUser  map[string][]string `json:"records_read_by_principal"`
	QuarantinedUsers   []string            `json:"quarantined_principals"`
	ChainIntact        bool                `json:"chain_intact"`
}

// VerifyLedger cryptographically checks every SHA3-256 chain link and Hybrid PQ signature,
// returning an instant forensic scope report (closing the 2026 government breach scoping gap).
func VerifyLedger(filePath, pubPath string) (*ScopeReport, error) {
	pubBytes, err := os.ReadFile(pubPath)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	var pub pqcrypto.HybridPublicKey
	if err := json.Unmarshal(pubBytes, &pub); err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}

	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("open ledger: %w", err)
	}
	defer f.Close()

	report := &ScopeReport{
		SignatureAlgorithm: pub.Algorithm,
		Decisions:          make(map[string]int),
		RecordsReadByUser:  make(map[string][]string),
		ChainIntact:        true,
	}

	expectedPrev := genesisHash
	var expectedSeq uint64 = 1
	quarantinedSet := make(map[string]bool)

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 1024*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("parse line %d: %w", expectedSeq, err)
		}
		report.TotalEntries++

		if e.Seq != expectedSeq {
			return nil, fmt.Errorf("sequence mismatch at entry %d: got %d", expectedSeq, e.Seq)
		}
		if e.PrevHash != expectedPrev {
			return nil, fmt.Errorf("hash chain broken at seq %d", e.Seq)
		}
		computed := sha3.Sum256(canonicalPayload(e))
		if hex.EncodeToString(computed[:]) != e.EntryHash {
			return nil, fmt.Errorf("entry payload hash mismatch at seq %d", e.Seq)
		}
		if err := pqcrypto.VerifyHybridSignature(pub, []byte(e.EntryHash), e.Signature); err != nil {
			return nil, fmt.Errorf("PQ signature invalid at seq %d: %w", e.Seq, err)
		}

		report.VerifiedEntries++
		report.Decisions[e.Decision]++
		if e.Decision == "ALLOW" && e.RecordID != "" {
			report.RecordsReadByUser[e.Principal] = append(report.RecordsReadByUser[e.Principal], e.RecordID)
		}
		if e.Decision == "TRIP_READ_CIRCUIT_BREAKER" && !quarantinedSet[e.Principal] {
			quarantinedSet[e.Principal] = true
			report.QuarantinedUsers = append(report.QuarantinedUsers, e.Principal)
		}

		expectedPrev = e.EntryHash
		expectedSeq++
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan ledger: %w", err)
	}

	return report, nil
}
