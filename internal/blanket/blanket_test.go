package blanket

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"state-qsb/internal/audit"
	"state-qsb/internal/pqcrypto"
)

func TestCivicMantleQSBEndToEndDefenseSuite(t *testing.T) {
	// 1. Spin up an UNMODIFIED, vulnerable legacy state UI portal (plain HTTP, zero auth, zero MFA)
	var legacyBankMutations atomic.Int32
	var legacyAdminHits atomic.Int32

	legacyMux := http.NewServeMux()
	legacyMux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"legacy_system": "COBOL-UI-1998", "status": "online"})
	})
	legacyMux.HandleFunc("/api/claimants/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/claimants/")
		writeJSON(w, http.StatusOK, map[string]any{
			"claimant_id": id,
			"ssn_last4":   "4821",
			"bank_last4":  "9902",
			"status":      "eligible",
		})
	})
	legacyMux.HandleFunc("/api/bank-account", func(w http.ResponseWriter, r *http.Request) {
		legacyBankMutations.Add(1)
		writeJSON(w, http.StatusOK, map[string]any{"updated": true})
	})
	legacyMux.HandleFunc("/api/claims", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusCreated, map[string]any{"accepted_by_legacy": true})
	})
	legacyMux.HandleFunc("/admin/dump-db", func(w http.ResponseWriter, r *http.Request) {
		legacyAdminHits.Add(1)
		writeJSON(w, http.StatusOK, map[string]any{"secret": "all_state_ssns"})
	})
	legacySrv := httptest.NewServer(legacyMux)
	defer legacySrv.Close()

	// 2. Initialize CivicMantle (QSB) thin layer in front of the legacy server
	tmpDir := t.TempDir()
	ledgerPath := filepath.Join(tmpDir, "qsb_audit.jsonl")
	queueDir := filepath.Join(tmpDir, "pqc_queue")

	signer, err := pqcrypto.NewHybridMerkleSigner(6) // 64 PQ leaves for test suite
	if err != nil {
		t.Fatalf("NewHybridMerkleSigner: %v", err)
	}
	ledger, err := audit.NewLedger(ledgerPath, signer)
	if err != nil {
		t.Fatalf("NewLedger: %v", err)
	}

	policy := DefaultPolicy()
	proxy, err := NewProxy(legacySrv.URL, policy, ledger, queueDir)
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}

	tlsCfg, certPool, err := BuildPQCTLSConfig()
	if err != nil {
		t.Fatalf("BuildPQCTLSConfig: %v", err)
	}

	qsbSrv := httptest.NewUnstartedServer(proxy)
	qsbSrv.TLS = tlsCfg
	qsbSrv.StartTLS()
	defer qsbSrv.Close()

	// Client configured with Go 1.24 native hybrid FIPS 203 X25519MLKEM768
	pqClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:          certPool,
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			},
		},
	}

	// SCENARIO 1: Plane 1 — Verify live TLS 1.3 handshake enforces NIST FIPS 203 X25519MLKEM768
	// and rejects classical-only clients at the handshake layer.
	t.Run("Plane1_Hybrid_MLKEM768_TLS13_And_CBOM", func(t *testing.T) {
		// 1a. Classical-only client (no ML-KEM) MUST fail handshake
		classicalClient := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:          certPool,
					MinVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{tls.X25519},
				},
			},
		}
		if resp, err := classicalClient.Get(qsbSrv.URL + "/qsb/cbom"); err == nil {
			resp.Body.Close()
			t.Fatal("expected classical-only TLS client without ML-KEM to be rejected by Plane 1")
		}

		// 1b. Hybrid FIPS 203 X25519MLKEM768 client MUST succeed
		resp, err := pqClient.Get(qsbSrv.URL + "/qsb/cbom")
		if err != nil {
			t.Fatalf("GET /qsb/cbom failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
			t.Fatalf("expected TLS 1.3 connection, got %+v", resp.TLS)
		}
		var cbom CBOMReport
		if err := json.NewDecoder(resp.Body).Decode(&cbom); err != nil {
			t.Fatalf("decode CBOM: %v", err)
		}
		if cbom.LegacyCodeModified {
			t.Fatal("expected LegacyCodeModified=false")
		}
		t.Logf("Verified live TLS 1.3 KEX: %s (classical-only client rejected at handshake)", cbom.TLSKeyExchange)
	})

	// SCENARIO 2: Plane 3 — Virtual Patching blocks legacy /admin/dump-db & path traversal
	t.Run("Plane3_Virtual_Patching_Cloaks_Legacy_Admin", func(t *testing.T) {
		resp, err := pqClient.Get(qsbSrv.URL + "/admin/dump-db")
		if err != nil {
			t.Fatalf("GET /admin/dump-db: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden, got %d", resp.StatusCode)
		}
		if legacyAdminHits.Load() != 0 {
			t.Fatal("legacy /admin/dump-db was touched despite Plane 3 virtual patch!")
		}
	})

	// SCENARIO 3: Plane 2 — Action-Bound Step-Up + 24h Cooling Hold stops Dec 2026 UI direct-deposit hijack
	t.Run("Plane2_Blocks_AI_Direct_Deposit_Hijack", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, qsbSrv.URL+"/api/bank-account", strings.NewReader(`{"routing":"021000021","acct":"ATTACKER-99"}`))
		req.Header.Set("X-QSB-Principal", "claimant-md-7741")
		resp, err := pqClient.Do(req)
		if err != nil {
			t.Fatalf("POST /api/bank-account: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("expected 202 Step-Up Challenge, got %d", resp.StatusCode)
		}
		if legacyBankMutations.Load() != 0 {
			t.Fatal("unverified payout change reached legacy backend!")
		}
		if len(proxy.OutOfBandAlerts()) == 0 {
			t.Fatal("expected independent out-of-band citizen alert to be emitted")
		}
	})

	// SCENARIO 4: Plane 2 — Managed FIDO2 Device Attestation stops Florida DAVID-style personal-device cred reuse
	t.Run("Plane2_Blocks_Unmanaged_Personal_Device_Credential", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodGet, qsbSrv.URL+"/api/claimants/CLM-0001", nil)
		req.Header.Set("X-QSB-Principal", "police-user-fl-19")
		req.Header.Set("X-QSB-Device-Attestation", "personal-iphone-unmanaged")
		resp, err := pqClient.Do(req)
		if err != nil {
			t.Fatalf("GET claimant unmanaged: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for unmanaged device, got %d", resp.StatusCode)
		}
	})

	// SCENARIO 5: Plane 4 — Sub-Second Read-Volume Circuit Breaker stops bulk scraping & auto-quarantines session
	t.Run("Plane4_Read_Circuit_Breaker_Auto_Quarantines_Scraper", func(t *testing.T) {
		// 4 allowed reads on a managed FIDO2 device (within policy.MaxReadsPerWindow=4)
		for i := 1; i <= 4; i++ {
			req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/claimants/CLM-100%d", qsbSrv.URL, i), nil)
			req.Header.Set("X-QSB-Principal", "compromised-staff-42")
			req.Header.Set("X-QSB-Device-Attestation", "managed-fido2")
			resp, err := pqClient.Do(req)
			if err != nil {
				t.Fatalf("read %d failed: %v", i, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("expected 200 OK on read %d, got %d", i, resp.StatusCode)
			}
		}

		// 5th rapid read MUST trip the Plane 4 circuit breaker
		req5, _ := http.NewRequest(http.MethodGet, qsbSrv.URL+"/api/claimants/CLM-1005", nil)
		req5.Header.Set("X-QSB-Principal", "compromised-staff-42")
		req5.Header.Set("X-QSB-Device-Attestation", "managed-fido2")
		resp5, err := pqClient.Do(req5)
		if err != nil {
			t.Fatalf("read 5 failed: %v", err)
		}
		resp5.Body.Close()
		if resp5.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 Circuit Breaker Tripped on read 5, got %d", resp5.StatusCode)
		}

		// Subsequent request from the same principal MUST be immediately rejected as quarantined
		req6, _ := http.NewRequest(http.MethodGet, qsbSrv.URL+"/api/status", nil)
		req6.Header.Set("X-QSB-Principal", "compromised-staff-42")
		resp6, err := pqClient.Do(req6)
		if err != nil {
			t.Fatalf("post-quarantine req failed: %v", err)
		}
		resp6.Body.Close()
		if resp6.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Quarantined Session, got %d", resp6.StatusCode)
		}
	})

	// SCENARIO 6: Plane 3 — Degraded Intake-Queue Mode seals citizen claims in FIPS 203 ML-KEM-1024 envelopes
	t.Run("Plane3_Degraded_Intake_Queue_Seals_Claims_With_FIPS203_MLKEM1024", func(t *testing.T) {
		toggleResp, err := pqClient.Post(qsbSrv.URL+"/qsb/mode", "application/json", strings.NewReader(`{"degraded_queue":true}`))
		if err != nil {
			t.Fatalf("toggle degraded mode: %v", err)
		}
		toggleResp.Body.Close()

		claimBody := `{"citizen":"Jane Doe","ssn_last4":"7712","claim_week":"2026-W52"}`
		req, _ := http.NewRequest(http.MethodPost, qsbSrv.URL+"/api/claims", strings.NewReader(claimBody))
		req.Header.Set("X-QSB-Principal", "citizen-jane-doe")
		resp, err := pqClient.Do(req)
		if err != nil {
			t.Fatalf("POST /api/claims in degraded mode: %v", err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("expected 202 Accepted queued in PQC vault, got %d: %s", resp.StatusCode, string(bodyBytes))
		}

		files := proxy.QueuedFiles()
		if len(files) != 1 {
			t.Fatalf("expected 1 queued PQC file, got %d", len(files))
		}

		raw, err := os.ReadFile(files[0])
		if err != nil {
			t.Fatalf("read queued PQC envelope: %v", err)
		}
		// Plaintext SSN must NEVER appear on disk
		if bytes.Contains(raw, []byte("7712")) || bytes.Contains(raw, []byte("Jane Doe")) {
			t.Fatal("PII leaked in plaintext inside queued envelope file!")
		}

		var env pqcrypto.PQEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatalf("unmarshal envelope: %v", err)
		}
		aad := []byte("state=MD;principal=citizen-jane-doe;route=/api/claims")
		recovered, err := pqcrypto.OpenEnvelope(proxy.QueueDecapsulationKey(), &env, aad)
		if err != nil {
			t.Fatalf("OpenEnvelope failed: %v", err)
		}
		if string(recovered) != claimBody {
			t.Fatalf("recovered claim mismatch: got %q, want %q", string(recovered), claimBody)
		}
	})

	// SCENARIO 7: Plane 4 — Cryptographic Verification & Instant Forensic Scoping of PQ-Signed Audit Ledger
	t.Run("Plane4_Verify_PQ_Signed_Audit_Ledger_And_Forensic_Scope", func(t *testing.T) {
		report, err := audit.VerifyLedger(ledgerPath, ledger.PublicKeyPath())
		if err != nil {
			t.Fatalf("VerifyLedger failed: %v", err)
		}
		if !report.ChainIntact || report.TotalEntries == 0 || report.VerifiedEntries != report.TotalEntries {
			t.Fatalf("unexpected ledger verification report: %+v", report)
		}
		reads := report.RecordsReadByUser["compromised-staff-42"]
		if len(reads) != 4 {
			t.Fatalf("expected exact forensic scope of 4 records read before quarantine, got %v", reads)
		}
		if len(report.QuarantinedUsers) != 1 || report.QuarantinedUsers[0] != "compromised-staff-42" {
			t.Fatalf("expected compromised-staff-42 in QuarantinedUsers, got %v", report.QuarantinedUsers)
		}
		t.Logf("Forensic Scope Report verified (%d/%d PQ-signed entries intact): compromised-staff-42 read exactly %v before auto-quarantine",
			report.VerifiedEntries, report.TotalEntries, reads)
	})
}
