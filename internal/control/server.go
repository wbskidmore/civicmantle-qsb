package control

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"state-qsb/internal/pqcrypto"
)

// HomeServer implements Plane 5: the Whole-of-State Sovereign Control Plane ("Home").
// Nodes phone home telemetry/attacks; Home synthesizes proactive recommendations and
// publishes PQ-signed policy/vulnerability updates that nodes verify and hot-apply automatically.
type HomeServer struct {
	mu              sync.Mutex
	signer          pqcrypto.AuditSigner
	currentBundle   *SignedPolicyBundle
	reports         []TelemetryReport
	connectedNodes  map[string]time.Time
	advisories      []VulnerabilityAdvisory
	recommendations []Recommendation
	rules           PolicyRules
	version         int
}

// NewHomeServer creates a Plane 5 Control Plane backed by a Hybrid PQ signer.
func NewHomeServer(signer pqcrypto.AuditSigner) (*HomeServer, error) {
	h := &HomeServer{
		signer:          signer,
		connectedNodes:  make(map[string]time.Time),
		advisories:      DefaultAdvisories(),
		recommendations: DefaultRecommendations(),
		rules: PolicyRules{
			BlockedPaths:         []string{"/admin/dump-db", "/debug/pprof"},
			BlockedUserAgents:    []string{"MassExploitBot/1.0"},
			BlockedPrincipals:    []string{},
			MaxReadsPerWindow:    4,
			CoolingHoldHours:     24,
			RequireManagedDevice: true,
			ForceDegradedQueue:   false,
		},
		version: 1,
	}
	if err := h.signCurrentLocked("Initial Whole-of-State baseline policy (FIPS 203 + NSPM-19)"); err != nil {
		return nil, err
	}
	return h, nil
}

// PublicKey returns Home's pinned Hybrid PQ verification key for edge nodes.
func (h *HomeServer) PublicKey() pqcrypto.HybridPublicKey {
	return h.signer.PublicKey()
}

// LatestBundle returns the latest PQ-signed policy & vulnerability update bundle.
func (h *HomeServer) LatestBundle() *SignedPolicyBundle {
	h.mu.Lock()
	defer h.mu.Unlock()
	cp := *h.currentBundle
	return &cp
}

// Reports returns all telemetry reports phoned home by fleet nodes.
func (h *HomeServer) Reports() []TelemetryReport {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]TelemetryReport, len(h.reports))
	copy(out, h.reports)
	return out
}

// PublishVulnerabilityPatch injects a new vulnerability advisory + automated virtual-patch/IOC rule,
// appends a proactive recommendation, bumps the monotonic version, and PQ-signs the new bundle.
func (h *HomeServer) PublishVulnerabilityPatch(adv VulnerabilityAdvisory, rec Recommendation, mutate func(*PolicyRules), summary string) (*SignedPolicyBundle, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.advisories = append([]VulnerabilityAdvisory{adv}, h.advisories...)
	h.recommendations = append([]Recommendation{rec}, h.recommendations...)
	if mutate != nil {
		mutate(&h.rules)
	}
	h.version++
	if err := h.signCurrentLocked(summary); err != nil {
		return nil, err
	}
	cp := *h.currentBundle
	return &cp, nil
}

func (h *HomeServer) signCurrentLocked(summary string) error {
	b := &SignedPolicyBundle{
		Version:         h.version,
		VersionTag:      fmt.Sprintf("v1.%d.0", h.version-1),
		IssuedAt:        time.Now().UTC().Format(time.RFC3339),
		Issuer:          "CivicMantle-Plane5-WholeOfState-Home",
		Summary:         summary,
		Advisories:      append([]VulnerabilityAdvisory(nil), h.advisories...),
		Recommendations: append([]Recommendation(nil), h.recommendations...),
		Rules: PolicyRules{
			BlockedPaths:         append([]string(nil), h.rules.BlockedPaths...),
			BlockedUserAgents:    append([]string(nil), h.rules.BlockedUserAgents...),
			BlockedPrincipals:    append([]string(nil), h.rules.BlockedPrincipals...),
			MaxReadsPerWindow:    h.rules.MaxReadsPerWindow,
			CoolingHoldHours:     h.rules.CoolingHoldHours,
			RequireManagedDevice: h.rules.RequireManagedDevice,
			ForceDegradedQueue:   h.rules.ForceDegradedQueue,
		},
	}
	b.BundleHash = CanonicalBundleHash(b)
	sig, err := h.signer.Sign([]byte(b.BundleHash))
	if err != nil {
		return fmt.Errorf("pq sign policy bundle v%d: %w", b.Version, err)
	}
	b.Signature = sig
	h.currentBundle = b
	return nil
}

// ServeHTTP exposes Plane 5 endpoints over hybrid PQC TLS 1.3.
func (h *HomeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/v1/pubkey" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, h.PublicKey())

	case r.URL.Path == "/v1/updates/latest" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, h.LatestBundle())

	case r.URL.Path == "/v1/recommendations" && r.Method == http.MethodGet:
		b := h.LatestBundle()
		writeJSON(w, http.StatusOK, map[string]any{
			"policy_version":  b.VersionTag,
			"advisories":      b.Advisories,
			"recommendations": b.Recommendations,
		})

	case r.URL.Path == "/v1/telemetry/report" && r.Method == http.MethodPost:
		var rep TelemetryReport
		if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_telemetry_json"})
			return
		}
		if rep.Timestamp.IsZero() {
			rep.Timestamp = time.Now().UTC()
		}
		autoPatched := h.ingestTelemetryAndReact(rep)
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status":               "telemetry_ingested",
			"auto_patch_published": autoPatched,
			"latest_version":       h.LatestBundle().VersionTag,
		})

	case r.URL.Path == "/v1/vulnerabilities/publish" && r.Method == http.MethodPost:
		var req struct {
			Advisory        VulnerabilityAdvisory `json:"advisory"`
			Recommendation  Recommendation        `json:"recommendation"`
			BlockPath       string                `json:"block_path"`
			BlockUserAgent  string                `json:"block_user_agent"`
			MaxReadsWindow  int                   `json:"max_reads_per_window"`
			Summary         string                `json:"summary"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_vulnerability_json"})
			return
		}
		bundle, err := h.PublishVulnerabilityPatch(req.Advisory, req.Recommendation, func(rules *PolicyRules) {
			if req.BlockPath != "" && !slices.Contains(rules.BlockedPaths, req.BlockPath) {
				rules.BlockedPaths = append(rules.BlockedPaths, req.BlockPath)
			}
			if req.BlockUserAgent != "" && !slices.Contains(rules.BlockedUserAgents, req.BlockUserAgent) {
				rules.BlockedUserAgents = append(rules.BlockedUserAgents, req.BlockUserAgent)
			}
			if req.MaxReadsWindow > 0 {
				rules.MaxReadsPerWindow = req.MaxReadsWindow
			}
		}, req.Summary)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, bundle)

	case r.URL.Path == "/v1/fleet/status" && r.Method == http.MethodGet:
		h.mu.Lock()
		nodes := make([]string, 0, len(h.connectedNodes))
		for id := range h.connectedNodes {
			nodes = append(nodes, id)
		}
		totalReports := len(h.reports)
		ver := h.currentBundle.VersionTag
		h.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"home_issuer":     "CivicMantle-Plane5-WholeOfState-Home",
			"latest_policy":   ver,
			"connected_nodes": nodes,
			"reports_ingested": totalReports,
		})

	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown_control_endpoint"})
	}
}

// ingestTelemetryAndReact records incoming node telemetry and autonomously publishes
// a PQ-signed fleet-wide countermeasure whenever a novel AI agent or scraping principal is observed.
func (h *HomeServer) ingestTelemetryAndReact(rep TelemetryReport) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.reports = append(h.reports, rep)
	if rep.NodeID != "" {
		h.connectedNodes[rep.NodeID] = time.Now().UTC()
	}

	changed := false
	summaryParts := []string{}

	// Autonomous Reaction 1: Propagate quarantined bulk-scraping principal fleet-wide across all states
	if rep.Decision == "TRIP_READ_CIRCUIT_BREAKER" && rep.Principal != "" {
		if !slices.Contains(h.rules.BlockedPrincipals, rep.Principal) {
			h.rules.BlockedPrincipals = append(h.rules.BlockedPrincipals, rep.Principal)
			h.recommendations = append([]Recommendation{{
				ID:              fmt.Sprintf("REC-AUTO-%d", h.version+1),
				Priority:        "P0-IMMEDIATE",
				Category:        "Federated Fleet Containment",
				Title:           fmt.Sprintf("Revoke Compromised Credential %q Statewide", rep.Principal),
				Rationale:       fmt.Sprintf("Node %s (%s) tripped Plane 4 Read Circuit Breaker on %s.", rep.NodeID, rep.StateCode, rep.Path),
				AutoApplied:     true,
				SuggestedAction: fmt.Sprintf("Invalidate IdP/AD tokens for %s and run qsb-audit-verify for exact record scope.", rep.Principal),
			}}, h.recommendations...)
			summaryParts = append(summaryParts, "federated quarantine for "+rep.Principal)
			changed = true
		}
	}

	// Autonomous Reaction 2: Fingerprint & block newly observed AI-agent user-agents targeting payout routes
	if rep.Decision == "CHALLENGE_STEP_UP_24H_HOLD" && rep.UserAgent != "" && strings.Contains(strings.ToLower(rep.UserAgent), "agent") {
		if !slices.Contains(h.rules.BlockedUserAgents, rep.UserAgent) {
			h.rules.BlockedUserAgents = append(h.rules.BlockedUserAgents, rep.UserAgent)
			h.advisories = append([]VulnerabilityAdvisory{{
				ID:              fmt.Sprintf("QSB-IOC-2026-%d", h.version+1),
				Title:           fmt.Sprintf("Emerging AI-Agent Exploit Signature Detected (%s)", rep.UserAgent),
				Severity:        "CRITICAL",
				AffectedSystems: []string{"Unemployment Insurance", "State Benefits", "Payroll"},
				PublishedAt:     time.Now().UTC().Format(time.RFC3339),
				MitigationRule:  fmt.Sprintf("Auto-block User-Agent %q across all 50-state CivicMantle edge nodes", rep.UserAgent),
				AutoPatched:     true,
			}}, h.advisories...)
			h.recommendations = append([]Recommendation{{
				ID:              fmt.Sprintf("REC-AI-%d", h.version+1),
				Priority:        "P0-IMMEDIATE",
				Category:        "Anti-Agentic IOC Broadcast",
				Title:           fmt.Sprintf("Block Autonomous AI Framework %q & Audit Recent Payout Edits", rep.UserAgent),
				Rationale:       fmt.Sprintf("Observed attempting unauthorized payout mutation on %s (%s).", rep.NodeID, rep.StateCode),
				AutoApplied:     true,
				SuggestedAction: "Confirm 24h cooling hold alerts reached claimants and inspect peer state portals for matching IOC.",
			}}, h.recommendations...)
			summaryParts = append(summaryParts, "auto-blocked AI agent IOC "+rep.UserAgent)
			changed = true
		}
	}

	if changed {
		h.version++
		_ = h.signCurrentLocked("Autonomous Home response: " + strings.Join(summaryParts, "; "))
	}
	return changed
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
