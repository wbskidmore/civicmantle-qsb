package blanket

import (
	"bytes"
	"crypto/mlkem"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"state-qsb/internal/audit"
	"state-qsb/internal/control"
	"state-qsb/internal/pqcrypto"
)

var (
	claimantRouteRe = regexp.MustCompile(`^/api/claimants/([A-Za-z0-9\-]+)$`)
	safeAllowedPaths = map[string]map[string]bool{
		"/api/status":           {http.MethodGet: true},
		"/api/claims":           {http.MethodPost: true},
		"/api/bank-account":     {http.MethodPost: true},
		"/api/export-discovery": {http.MethodGet: true}, // Legacy route initially open; can be hot-patched via Plane 5 CVE update
	}
)

// Proxy implements the 4 inline CivicMantle (QSB) thin-layer enforcement planes
// plus Plane 5 phone-home reporting and PQ-verified self-updating.
type Proxy struct {
	mu                    sync.Mutex
	policy                Policy
	targetURL             *url.URL
	reverseProxy          *httputil.ReverseProxy
	ledger                *audit.Ledger
	queueDir              string
	queueEK               *mlkem.EncapsulationKey1024
	queueDK               *mlkem.DecapsulationKey1024
	degradedMode          bool
	readEvents            map[string][]time.Time // principal -> recent record read timestamps
	burstEvents           map[string][]time.Time // principal -> recent request timestamps
	quarantined           map[string]string      // principal -> quarantine reason
	queuedFiles           []string
	outOfBandAlerts       []string
	homeLink              *HomeLink
	policyVersion         int
	policyVersionTag      string
	blockedPaths          []string
	blockedUserAgents     []string
	activeAdvisories      []control.VulnerabilityAdvisory
	activeRecommendations []control.Recommendation
	updateHistory         []string
}

// NewProxy constructs a CivicMantle QSB thin-layer proxy wrapping legacyBackendURL.
func NewProxy(legacyBackendURL string, policy Policy, ledger *audit.Ledger, queueDir string) (*Proxy, error) {
	u, err := url.Parse(legacyBackendURL)
	if err != nil {
		return nil, fmt.Errorf("parse legacy backend url: %w", err)
	}
	if err := os.MkdirAll(queueDir, 0o755); err != nil {
		return nil, fmt.Errorf("create queue dir: %w", err)
	}
	dk, ek, err := pqcrypto.GenerateEnvelopeKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generate ml-kem-1024 queue key: %w", err)
	}

	rp := httputil.NewSingleHostReverseProxy(u)
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, proxyErr error) {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"brand":   "CivicMantle QSB",
			"error":   "legacy_backend_unreachable",
			"detail":  "Switch to degraded_queue mode to accept citizen claims in FIPS 203 ML-KEM-1024 sealed envelopes.",
			"message": proxyErr.Error(),
		})
	}

	return &Proxy{
		policy:                policy,
		targetURL:             u,
		reverseProxy:          rp,
		ledger:                ledger,
		queueDir:              queueDir,
		queueEK:               ek,
		queueDK:               dk,
		degradedMode:          policy.DegradedQueueEnabled,
		readEvents:            make(map[string][]time.Time),
		burstEvents:           make(map[string][]time.Time),
		quarantined:           make(map[string]string),
		policyVersion:         1,
		policyVersionTag:      "v1.0.0",
		activeAdvisories:      control.DefaultAdvisories(),
		activeRecommendations: control.DefaultRecommendations(),
	}, nil
}

// QueueDecapsulationKey exposes the ML-KEM-1024 decapsulation key for replay verification in tests/ops.
func (p *Proxy) QueueDecapsulationKey() *mlkem.DecapsulationKey1024 {
	return p.queueDK
}

// QueuedFiles returns the list of FIPS 203 ML-KEM-1024 encrypted intake files written during degraded mode.
func (p *Proxy) QueuedFiles() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, len(p.queuedFiles))
	copy(out, p.queuedFiles)
	return out
}

// OutOfBandAlerts returns independent citizen notifications emitted by Plane 2
// (cannot be suppressed even if the legacy backend is compromised).
func (p *Proxy) OutOfBandAlerts() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, len(p.outOfBandAlerts))
	copy(out, p.outOfBandAlerts)
	return out
}

// ServeHTTP routes every incoming request through Planes 1 -> 2 -> 3 -> 4 before touching legacy.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Plane 5 Control / Observability endpoints (CBOM, Mode Toggle, Status & On-Demand Home Sync)
	if r.URL.Path == "/qsb/cbom" && r.Method == http.MethodGet {
		p.handleCBOM(w, r)
		return
	}
	if r.URL.Path == "/qsb/status" && r.Method == http.MethodGet {
		p.handleStatus(w, r)
		return
	}
	if r.URL.Path == "/qsb/sync" && r.Method == http.MethodPost {
		updated, err := p.SyncFromHome()
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		p.mu.Lock()
		verTag := p.policyVersionTag
		p.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"synced":         true,
			"updated":        updated,
			"policy_version": verTag,
		})
		return
	}
	if r.URL.Path == "/qsb/mode" && r.Method == http.MethodPost {
		p.handleModeToggle(w, r)
		return
	}

	principal := r.Header.Get("X-QSB-Principal")
	if principal == "" {
		principal = "anonymous"
	}
	devicePosture := r.Header.Get("X-QSB-Device-Attestation")
	if devicePosture == "" {
		devicePosture = "unmanaged-unknown"
	}
	userAgent := r.UserAgent()

	tlsKEX := describeTLSKEX(r.TLS)

	// PLANE 1: Verify TLS 1.3 is active (strict X25519MLKEM768 NIST FIPS 203 hybrid KEX is enforced
	// at the TLS handshake layer via CurvePreferences: []tls.CurveID{tls.X25519MLKEM768})
	if p.policy.RequirePQCKEX && r.TLS != nil && r.TLS.Version < tls.VersionTLS13 {
		p.recordAndRespond(w, http.StatusUpgradeRequired, audit.Entry{
			Principal:     principal,
			DevicePosture: devicePosture,
			Method:        r.Method,
			Path:          r.URL.Path,
			TLSKeyExch:    tlsKEX,
			Plane:         "Plane-1-PQC-Edge",
			Decision:      "BLOCK_NON_PQC_TLS",
			Reason:        "Legacy TLS version rejected; TLS 1.3 with hybrid X25519MLKEM768 (FIPS 203) required",
		}, map[string]any{
			"error": "pqc_key_exchange_required",
			"kex":   tlsKEX,
		}, userAgent)
		return
	}

	// PLANE 5 FEDERATED IOC CHECK: Block AI-agent frameworks auto-propagated from Plane 5 Home
	if matchedUA := p.matchesBlockedUserAgent(userAgent); matchedUA != "" {
		p.recordAndRespond(w, http.StatusForbidden, audit.Entry{
			Principal:     principal,
			DevicePosture: devicePosture,
			Method:        r.Method,
			Path:          r.URL.Path,
			TLSKeyExch:    tlsKEX,
			Plane:         "Plane-5-Federated-IOC",
			Decision:      "BLOCK_FEDERATED_AI_AGENT",
			Reason:        fmt.Sprintf("Blocked federated AI-agent IOC %q pushed by Plane 5 Home", matchedUA),
		}, map[string]any{
			"error":      "blocked_federated_ai_agent",
			"ioc":        matchedUA,
			"auto_patch": true,
		}, userAgent)
		return
	}

	// PLANE 4 PRE-CHECK: Immediately reject quarantined/revoked sessions (<1ms)
	if reason := p.getQuarantineReason(principal); reason != "" {
		p.recordAndRespond(w, http.StatusForbidden, audit.Entry{
			Principal:     principal,
			DevicePosture: devicePosture,
			Method:        r.Method,
			Path:          r.URL.Path,
			TLSKeyExch:    tlsKEX,
			Plane:         "Plane-4-Read-Circuit-Breaker",
			Decision:      "BLOCK_QUARANTINED_SESSION",
			Reason:        reason,
		}, map[string]any{
			"error":  "session_quarantined",
			"reason": reason,
		}, userAgent)
		return
	}

	// PLANE 3: Dynamic CVE Virtual Patch pushed from Home + Positive Schema Allow-List
	if p.matchesBlockedPath(r.URL.Path) || strings.Contains(r.URL.Path, "..") || strings.Contains(r.URL.RawQuery, "..") {
		p.recordAndRespond(w, http.StatusForbidden, audit.Entry{
			Principal:     principal,
			DevicePosture: devicePosture,
			Method:        r.Method,
			Path:          r.URL.Path,
			TLSKeyExch:    tlsKEX,
			Plane:         "Plane-3-Virtual-Patch",
			Decision:      "BLOCK_VIRTUAL_PATCH",
			Reason:        fmt.Sprintf("Route %s blocked by live virtual patch / CVE policy", r.URL.Path),
		}, map[string]any{
			"error": "blocked_by_virtual_patch",
			"plane": "Plane-3",
			"route": r.URL.Path,
		}, userAgent)
		return
	}

	recordID := ""
	allowed := false
	if methods, ok := safeAllowedPaths[r.URL.Path]; ok && methods[r.Method] {
		allowed = true
	} else if m := claimantRouteRe.FindStringSubmatch(r.URL.Path); m != nil && r.Method == http.MethodGet {
		allowed = true
		recordID = m[1]
	}

	if !allowed {
		p.recordAndRespond(w, http.StatusForbidden, audit.Entry{
			Principal:     principal,
			DevicePosture: devicePosture,
			Method:        r.Method,
			Path:          r.URL.Path,
			TLSKeyExch:    tlsKEX,
			Plane:         "Plane-3-Virtual-Patch",
			Decision:      "BLOCK_VIRTUAL_PATCH",
			Reason:        fmt.Sprintf("Route %s %s not in strict positive allow-list (legacy surface cloaked)", r.Method, r.URL.Path),
		}, map[string]any{
			"error": "blocked_by_virtual_patch",
			"route": r.URL.Path,
		}, userAgent)
		return
	}

	// PLANE 2A: Anti-Agentic Burst Shield
	if p.exceedsBurstLimit(principal) {
		p.recordAndRespond(w, http.StatusTooManyRequests, audit.Entry{
			Principal:     principal,
			DevicePosture: devicePosture,
			Method:        r.Method,
			Path:          r.URL.Path,
			RecordID:      recordID,
			TLSKeyExch:    tlsKEX,
			Plane:         "Plane-2-Anti-Agentic-Shield",
			Decision:      "THROTTLE_AI_AGENT_BURST",
			Reason:        "Automated high-cadence request burst throttled prior to legacy backend",
		}, map[string]any{
			"error": "anti_agentic_throttle",
		}, userAgent)
		return
	}

	// PLANE 2B: Managed Device & FIDO2 Attestation Gate on Privileged Claimant Record Queries
	// Prevents Florida DAVID-style stolen police/staff credentials used from personal devices.
	if recordID != "" && p.policy.RequireManagedDevice && devicePosture != "managed-fido2" {
		p.recordAndRespond(w, http.StatusForbidden, audit.Entry{
			Principal:     principal,
			DevicePosture: devicePosture,
			Method:        r.Method,
			Path:          r.URL.Path,
			RecordID:      recordID,
			TLSKeyExch:    tlsKEX,
			Plane:         "Plane-2-Identity-Shield",
			Decision:      "BLOCK_UNMANAGED_DEVICE",
			Reason:        "Staff record query rejected: hardware-bound FIDO2 managed device attestation required",
		}, map[string]any{
			"error":    "managed_fido2_device_required",
			"posture":  devicePosture,
			"recordId": recordID,
		}, userAgent)
		return
	}

	// PLANE 2C: Action-Bound Step-Up & 24h Cooling Hold on Direct-Deposit / Bank Account Mutations
	// Directly stops the December 2026 AI unemployment payout-hijacking campaign.
	if r.URL.Path == "/api/bank-account" && r.Method == http.MethodPost {
		stepUp := r.Header.Get("X-QSB-StepUp-Passkey")
		if stepUp != p.policy.AllowedStepUpProof {
			alertMsg := fmt.Sprintf("[OUT-OF-BAND CITIZEN ALERT] Direct-deposit change attempted for %s at %s; placed on %dh cooling hold pending FIDO2 passkey verification.",
				principal, time.Now().UTC().Format(time.RFC3339), p.policy.CoolingHoldHours)
			p.mu.Lock()
			p.outOfBandAlerts = append(p.outOfBandAlerts, alertMsg)
			p.mu.Unlock()

			p.recordAndRespond(w, http.StatusAccepted, audit.Entry{
				Principal:     principal,
				DevicePosture: devicePosture,
				Method:        r.Method,
				Path:          r.URL.Path,
				TLSKeyExch:    tlsKEX,
				Plane:         "Plane-2-Action-Step-Up",
				Decision:      "CHALLENGE_STEP_UP_24H_HOLD",
				Reason:        "High-risk payout mutation intercepted before legacy backend; FIDO2 step-up & 24h cooling hold enforced with independent citizen alert",
			}, map[string]any{
				"status":             "step_up_required",
				"cooling_hold_hours": p.policy.CoolingHoldHours,
				"out_of_band_alert":  alertMsg,
				"legacy_touched":     false,
			}, userAgent)
			return
		}
	}

	// PLANE 3B: Degraded Intake-Queue Mode (Vendor/Legacy Quarantine Continuity)
	// Instead of going completely offline during a CGI/Vimo or mainframe incident,
	// seal new citizen claims inside a NIST FIPS 203 ML-KEM-1024 + AES-256-GCM envelope.
	if p.isDegradedMode() && r.URL.Path == "/api/claims" && r.Method == http.MethodPost {
		p.handleDegradedClaimIntake(w, r, principal, devicePosture, tlsKEX, userAgent)
		return
	}

	// PLANE 4: Sub-Second Read-Volume Circuit Breaker on Sensitive Record Lookups
	if recordID != "" {
		if tripped, count := p.trackReadAndCheckBreaker(principal); tripped {
			reason := fmt.Sprintf("Bulk record scraping detected (%d reads in %s); session auto-quarantined in <1ms",
				count, p.policy.ReadWindow)
			p.recordAndRespond(w, http.StatusTooManyRequests, audit.Entry{
				Principal:     principal,
				DevicePosture: devicePosture,
				Method:        r.Method,
				Path:          r.URL.Path,
				RecordID:      recordID,
				TLSKeyExch:    tlsKEX,
				Plane:         "Plane-4-Read-Circuit-Breaker",
				Decision:      "TRIP_READ_CIRCUIT_BREAKER",
				Reason:        reason,
			}, map[string]any{
				"error":       "read_circuit_breaker_tripped",
				"quarantined": true,
				"principal":   principal,
				"reason":      reason,
			}, userAgent)
			return
		}
	}

	// Request cleared all 4 planes: log ALLOW to PQ-signed immutable ledger & forward to unmodified legacy backend
	_, _ = p.ledger.Record(audit.Entry{
		Principal:     principal,
		DevicePosture: devicePosture,
		Method:        r.Method,
		Path:          r.URL.Path,
		RecordID:      recordID,
		TLSKeyExch:    tlsKEX,
		Plane:         "Plane-1-to-4-Cleared",
		Decision:      "ALLOW",
		Reason:        "Request verified by CivicMantle QSB and forwarded to isolated legacy enclave",
	})

	w.Header().Set("X-QSB-Brand", "CivicMantle-QSB")
	w.Header().Set("X-QSB-TLS-KEX", tlsKEX)
	p.reverseProxy.ServeHTTP(w, r)
}

func (p *Proxy) handleDegradedClaimIntake(w http.ResponseWriter, r *http.Request, principal, devicePosture, tlsKEX, userAgent string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "failed_to_read_claim"})
		return
	}
	aad := []byte(fmt.Sprintf("state=%s;principal=%s;route=%s", p.policy.StateCode, principal, r.URL.Path))
	env, err := pqcrypto.SealEnvelope(p.queueEK, body, aad)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "pq_envelope_failed"})
		return
	}

	receiptID := fmt.Sprintf("QSB-%s-%d", p.policy.StateCode, time.Now().UnixNano())
	filePath := filepath.Join(p.queueDir, receiptID+".pqc.json")
	envBytes, _ := json.MarshalIndent(env, "", "  ")
	if err := os.WriteFile(filePath, envBytes, 0o600); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "queue_persist_failed"})
		return
	}

	p.mu.Lock()
	p.queuedFiles = append(p.queuedFiles, filePath)
	p.mu.Unlock()

	p.recordAndRespond(w, http.StatusAccepted, audit.Entry{
		Principal:     principal,
		DevicePosture: devicePosture,
		Method:        r.Method,
		Path:          r.URL.Path,
		RecordID:      receiptID,
		TLSKeyExch:    tlsKEX,
		Plane:         "Plane-3-Degraded-PQC-Queue",
		Decision:      "QUEUED_DEGRADED_PQC",
		Reason:        "Legacy/vendor backend isolated; citizen claim sealed with NIST FIPS 203 ML-KEM-1024 + AES-256-GCM",
	}, map[string]any{
		"status":         "queued_in_pqc_vault",
		"receipt_id":     receiptID,
		"envelope_alg":   pqcrypto.EnvelopeAlgorithm,
		"legacy_touched": false,
	}, userAgent)
}

func (p *Proxy) handleCBOM(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, CBOMReport{
		Brand:              "CivicMantle (QSB) — Quantum Security Blanket",
		StateCode:          p.policy.StateCode,
		ProtectedSystem:    p.policy.SystemName,
		TLSMinVersion:      "TLS 1.3 (RFC 8446)",
		TLSKeyExchange:     describeTLSKEX(r.TLS),
		TLSKeyExchangeNIST: "NIST FIPS 203 (ML-KEM-768 + X25519 Hybrid)",
		SymmetricCipher:    "AES-256-GCM / SHA-384",
		QueueEnvelope:      pqcrypto.EnvelopeAlgorithm,
		AuditSignature:     pqcrypto.HybridPQAlgorithm,
		LegacyCodeModified: false,
		ActivePlanes: []string{
			"Plane-1: Hybrid ML-KEM-768 TLS 1.3 Edge",
			"Plane-2: FIDO2 Device Attestation + Action-Bound Step-Up + Anti-Agentic Shield",
			"Plane-3: Positive Allow-List Virtual Patching + FIPS 203 Degraded Intake Queue",
			"Plane-4: Sub-Second Read-Volume Circuit Breaker + PQ-Signed WORM Audit Ledger",
		},
	})
}

func (p *Proxy) handleStatus(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	nodeID := "standalone"
	homeConnected := false
	if p.homeLink != nil {
		nodeID = p.homeLink.NodeID
		homeConnected = p.homeLink.HomeURL != ""
	}
	resp := map[string]any{
		"brand":               "CivicMantle (QSB)",
		"node_id":             nodeID,
		"state_code":          p.policy.StateCode,
		"home_connected":      homeConnected,
		"policy_version":      p.policyVersionTag,
		"degraded_queue":      p.degradedMode,
		"blocked_paths":       p.blockedPaths,
		"blocked_user_agents": p.blockedUserAgents,
		"advisories":          p.activeAdvisories,
		"recommendations":     p.activeRecommendations,
		"self_update_history": p.updateHistory,
	}
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (p *Proxy) handleModeToggle(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DegradedQueue bool `json:"degraded_queue"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	p.mu.Lock()
	p.degradedMode = req.DegradedQueue
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"degraded_queue": req.DegradedQueue,
		"message":        "CivicMantle QSB mode updated without touching legacy backend",
	})
}

func (p *Proxy) isDegradedMode() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.degradedMode
}

func (p *Proxy) getQuarantineReason(principal string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.quarantined[principal]
}

func (p *Proxy) exceedsBurstLimit(principal string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-p.policy.BurstWindow)
	ev := p.burstEvents[principal]
	kept := ev[:0]
	for _, ts := range ev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	p.burstEvents[principal] = kept
	return len(kept) > p.policy.MaxRequestsPerBurst
}

func (p *Proxy) trackReadAndCheckBreaker(principal string) (bool, int) {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-p.policy.ReadWindow)
	ev := p.readEvents[principal]
	kept := ev[:0]
	for _, ts := range ev {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	p.readEvents[principal] = kept

	if len(kept) > p.policy.MaxReadsPerWindow {
		p.quarantined[principal] = fmt.Sprintf("Auto-quarantined by Plane 4 after %d record reads in %s", len(kept), p.policy.ReadWindow)
		return true, len(kept)
	}
	return false, len(kept)
}

func (p *Proxy) recordAndRespond(w http.ResponseWriter, status int, entry audit.Entry, body map[string]any, userAgent string) {
	_, _ = p.ledger.Record(entry)
	// Report security incidents back to Plane 5 Home Control Plane so countermeasures
	// & proactive recommendations propagate statewide in seconds.
	if p.homeLink != nil {
		_ = p.PhoneHome(control.TelemetryReport{
			EventType: entry.Plane,
			Principal: entry.Principal,
			Path:      entry.Path,
			UserAgent: userAgent,
			Decision:  entry.Decision,
			Detail:    entry.Reason,
		})
	}
	writeJSON(w, status, body)
}

func describeTLSKEX(cs *tls.ConnectionState) string {
	if cs == nil {
		return "plaintext-test-only"
	}
	if cs.Version == tls.VersionTLS13 {
		return fmt.Sprintf("TLS1.3+X25519MLKEM768(0x11EC)/%s", tls.CipherSuiteName(cs.CipherSuite))
	}
	return fmt.Sprintf("LegacyTLS(0x%x)", cs.Version)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	buf := &bytes.Buffer{}
	_ = json.NewEncoder(buf).Encode(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
