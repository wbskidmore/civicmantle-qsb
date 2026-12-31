package blanket

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"state-qsb/internal/audit"
	"state-qsb/internal/control"
	"state-qsb/internal/pqcrypto"
)

func TestPlane5MultiStatePhoneHomeAndPQSelfUpdate(t *testing.T) {
	// 1. Start Plane 5 Home Control Plane over hybrid FIPS 203 X25519MLKEM768 TLS 1.3
	homeSigner, err := pqcrypto.NewHybridMerkleSigner(6)
	if err != nil {
		t.Fatalf("home signer: %v", err)
	}
	homeSrvLogic, err := control.NewHomeServer(homeSigner)
	if err != nil {
		t.Fatalf("NewHomeServer: %v", err)
	}
	homeTLS, homePool, err := BuildPQCTLSConfig()
	if err != nil {
		t.Fatalf("home TLS: %v", err)
	}
	homeSrv := httptest.NewUnstartedServer(homeSrvLogic)
	homeSrv.TLS = homeTLS
	homeSrv.StartTLS()
	defer homeSrv.Close()

	// 2. Start an unmodified legacy portal with a newly vulnerable /api/export-discovery endpoint
	legacyMux := http.NewServeMux()
	legacyMux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	legacyMux.HandleFunc("/api/export-discovery", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"leaked_files": 337000})
	})
	legacySrv := httptest.NewServer(legacyMux)
	defer legacySrv.Close()

	// Helper to spin up a state CivicMantle edge node linked to Plane 5 Home
	startStateNode := func(stateCode, nodeID string) (*Proxy, *httptest.Server, *http.Client, string, string) {
		t.Helper()
		dir := t.TempDir()
		ledgerPath := filepath.Join(dir, stateCode+"_audit.jsonl")
		s, err := pqcrypto.NewHybridMerkleSigner(6)
		if err != nil {
			t.Fatalf("node signer: %v", err)
		}
		l, err := audit.NewLedger(ledgerPath, s)
		if err != nil {
			t.Fatalf("node ledger: %v", err)
		}
		pol := DefaultPolicy()
		pol.StateCode = stateCode
		px, err := NewProxy(legacySrv.URL, pol, l, filepath.Join(dir, "queue"))
		if err != nil {
			t.Fatalf("NewProxy: %v", err)
		}
		px.ConfigureHomeLink(HomeLink{
			NodeID:     nodeID,
			HomeURL:    homeSrv.URL,
			HomePubKey: homeSrvLogic.PublicKey(),
			HTTPClient: &http.Client{
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{
						RootCAs:          homePool,
						MinVersion:       tls.VersionTLS13,
						CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
					},
				},
			},
		})
		tlsCfg, pool, err := BuildPQCTLSConfig()
		if err != nil {
			t.Fatalf("node TLS: %v", err)
		}
		srv := httptest.NewUnstartedServer(px)
		srv.TLS = tlsCfg
		srv.StartTLS()

		cli := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:          pool,
					MinVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
				},
			},
		}
		return px, srv, cli, ledgerPath, l.PublicKeyPath()
	}

	_, mdSrv, mdClient, _, _ := startStateNode("MD", "md-beacon-edge-01")
	defer mdSrv.Close()

	ksProxy, ksSrv, ksClient, ksLedgerPath, ksPubPath := startStateNode("KS", "ks-labor-edge-01")
	defer ksSrv.Close()

	// STEP 1: Before CVE patch, /api/export-discovery is reachable on Kansas
	preResp, err := ksClient.Get(ksSrv.URL + "/api/export-discovery")
	if err != nil {
		t.Fatalf("pre-patch KS GET: %v", err)
	}
	preResp.Body.Close()
	if preResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 before CVE patch, got %d", preResp.StatusCode)
	}

	// STEP 2: AI Agent hits Maryland (/api/bank-account) -> MD holds & PHONES HOME -> Home auto-publishes v1.1.0 PQ-signed IOC update
	atkReq, _ := http.NewRequest(http.MethodPost, mdSrv.URL+"/api/bank-account", strings.NewReader(`{"acct":"EVIL"}`))
	atkReq.Header.Set("X-QSB-Principal", "claimant-md-441")
	atkReq.Header.Set("User-Agent", "Autonomous-Claim-Agent/2.6")
	atkResp, err := mdClient.Do(atkReq)
	if err != nil {
		t.Fatalf("MD attack req: %v", err)
	}
	atkResp.Body.Close()
	if atkResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 cooling hold on MD, got %d", atkResp.StatusCode)
	}
	if len(homeSrvLogic.Reports()) == 0 {
		t.Fatal("expected Maryland node to phone home telemetry to Plane 5 Home")
	}

	// STEP 3: Home also publishes an ongoing CVE-2026-9910 virtual-patch update (v1.2.0) blocking /api/export-discovery
	_, err = homeSrvLogic.PublishVulnerabilityPatch(
		control.VulnerabilityAdvisory{
			ID:              "CVE-2026-9910",
			Title:           "Unauthenticated COTS Discovery Bulk Export Bypass",
			Severity:        "CRITICAL",
			AffectedSystems: []string{"State Courts", "UI Document Portals"},
			MitigationRule:  "Hot-block /api/export-discovery at Plane 3 across all state nodes",
			AutoPatched:     true,
		},
		control.Recommendation{
			ID:              "REC-CVE-9910",
			Priority:        "P0-IMMEDIATE",
			Category:        "Zero-Day Virtual Patch",
			Title:           "Decommission legacy /api/export-discovery COTS handler",
			Rationale:       "Active exploitation observed against state attorney/discovery portals.",
			AutoApplied:     true,
			SuggestedAction: "Verify Plane 3 virtual patch active and migrate opposing counsel to FIDO2 ABAC portal.",
		},
		func(r *control.PolicyRules) {
			r.BlockedPaths = append(r.BlockedPaths, "/api/export-discovery")
		},
		"Emergency CVE-2026-9910 virtual patch",
	)
	if err != nil {
		t.Fatalf("PublishVulnerabilityPatch: %v", err)
	}

	// STEP 4: Kansas node self-updates from Home (PQ-verified, zero downtime)
	updated, err := ksProxy.SyncFromHome()
	if err != nil || !updated {
		t.Fatalf("Kansas SyncFromHome failed: updated=%v err=%v", updated, err)
	}

	// STEP 5: Exact same AI agent pivots to Kansas -> BLOCKED ON PACKET #1 by federated IOC!
	pivotReq, _ := http.NewRequest(http.MethodGet, ksSrv.URL+"/api/status", nil)
	pivotReq.Header.Set("User-Agent", "Autonomous-Claim-Agent/2.6")
	pivotResp, err := ksClient.Do(pivotReq)
	if err != nil {
		t.Fatalf("KS pivot req: %v", err)
	}
	pivotResp.Body.Close()
	if pivotResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected Kansas to block federated AI agent with 403, got %d", pivotResp.StatusCode)
	}

	// STEP 6: /api/export-discovery is NOW hot-patched on Kansas with zero legacy changes!
	postResp, err := ksClient.Get(ksSrv.URL + "/api/export-discovery")
	if err != nil {
		t.Fatalf("post-patch KS GET: %v", err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 after PQ-signed CVE self-update, got %d", postResp.StatusCode)
	}

	// STEP 7: Supply-chain defense — injecting a TAMPERED policy bundle MUST be rejected by Kansas
	forged := homeSrvLogic.LatestBundle()
	forged.Version = 99
	forged.Rules.RequireManagedDevice = false // attacker tries to weaken FIDO2 enforcement
	if applied, err := ksProxy.ApplySignedBundle(forged); err == nil || applied {
		t.Fatalf("expected forged/tampered self-update to be rejected, got applied=%v err=%v", applied, err)
	}

	// STEP 8: Verify /qsb/status exposes proactive recommendations & PQ-signed audit ledger verifies cleanly
	statusResp, err := ksClient.Get(ksSrv.URL + "/qsb/status")
	if err != nil {
		t.Fatalf("GET /qsb/status: %v", err)
	}
	defer statusResp.Body.Close()
	var statusBody map[string]any
	if err := json.NewDecoder(statusResp.Body).Decode(&statusBody); err != nil {
		t.Fatalf("decode /qsb/status: %v", err)
	}
	if statusBody["policy_version"] != "v1.2.0" {
		t.Fatalf("expected KS policy_version v1.2.0, got %v", statusBody["policy_version"])
	}

	report, err := audit.VerifyLedger(ksLedgerPath, ksPubPath)
	if err != nil {
		t.Fatalf("VerifyLedger KS failed: %v", err)
	}
	if !report.ChainIntact || report.Decisions["SELF_UPDATE_APPLIED"] != 1 || report.Decisions["REJECT_TAMPERED_UPDATE"] != 1 || report.Decisions["BLOCK_FEDERATED_AI_AGENT"] != 1 {
		t.Fatalf("unexpected KS audit decisions: %+v", report.Decisions)
	}
	t.Logf("Multi-state Plane 5 self-update verified: MD phoned home -> KS auto-updated to v1.2.0 -> blocked AI pivot + CVE-2026-9910 + forged update (%d/%d PQ-signed audit entries intact)",
		report.VerifiedEntries, report.TotalEntries)
}
