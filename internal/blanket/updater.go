package blanket

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"state-qsb/internal/audit"
	"state-qsb/internal/control"
	"state-qsb/internal/pqcrypto"
)

// HomeLink configures encrypted phone-home reporting and PQ-verified self-updates from Plane 5 Home.
type HomeLink struct {
	NodeID     string
	HomeURL    string
	HomePubKey pqcrypto.HybridPublicKey
	HTTPClient *http.Client
}

// ConfigureHomeLink attaches a Plane 5 Home Control Plane connection to this CivicMantle node.
func (p *Proxy) ConfigureHomeLink(link HomeLink) {
	if link.HTTPClient == nil {
		link.HTTPClient = &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					InsecureSkipVerify: true, // local dev/demo CA; production pins state root CA
					MinVersion:         tls.VersionTLS13,
					CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
				},
			},
		}
	}
	p.mu.Lock()
	p.homeLink = &link
	p.mu.Unlock()
}

// StartAutoUpdater launches a background loop that sends periodic heartbeats to Home and
// pulls + verifies PQ-signed vulnerability & policy updates automatically with zero downtime.
func (p *Proxy) StartAutoUpdater(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = p.SyncFromHome()
			}
		}
	}()
}

// PhoneHome reports a live security event or heartbeat back to Plane 5 Home over hybrid FIPS 203 TLS 1.3.
func (p *Proxy) PhoneHome(rep control.TelemetryReport) error {
	p.mu.Lock()
	link := p.homeLink
	ver := p.policyVersion
	state := p.policy.StateCode
	p.mu.Unlock()

	if link == nil || link.HomeURL == "" {
		return nil
	}
	if rep.NodeID == "" {
		rep.NodeID = link.NodeID
	}
	if rep.StateCode == "" {
		rep.StateCode = state
	}
	rep.PolicyVersion = ver
	if rep.Timestamp.IsZero() {
		rep.Timestamp = time.Now().UTC()
	}

	raw, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	resp, err := link.HTTPClient.Post(strings.TrimRight(link.HomeURL, "/")+"/v1/telemetry/report", "application/json", bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("phone home failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("home rejected telemetry: HTTP %d", resp.StatusCode)
	}
	return nil
}

// SyncFromHome fetches the latest PQ-signed vulnerability & policy bundle from Home,
// cryptographically verifies it against Home's pinned PQ public key, and hot-applies it.
func (p *Proxy) SyncFromHome() (bool, error) {
	p.mu.Lock()
	link := p.homeLink
	p.mu.Unlock()

	if link == nil || link.HomeURL == "" {
		return false, nil
	}

	resp, err := link.HTTPClient.Get(strings.TrimRight(link.HomeURL, "/") + "/v1/updates/latest")
	if err != nil {
		return false, fmt.Errorf("fetch home updates: %w", err)
	}
	defer resp.Body.Close()

	var bundle control.SignedPolicyBundle
	if err := json.NewDecoder(resp.Body).Decode(&bundle); err != nil {
		return false, fmt.Errorf("decode signed bundle: %w", err)
	}
	return p.ApplySignedBundle(&bundle)
}

// ApplySignedBundle cryptographically validates Home's Hybrid PQ signature and monotonic version,
// then atomically hot-updates this node's live virtual patches, IOCs, and recommendations.
func (p *Proxy) ApplySignedBundle(bundle *control.SignedPolicyBundle) (bool, error) {
	p.mu.Lock()
	link := p.homeLink
	currentVer := p.policyVersion
	p.mu.Unlock()

	if link == nil {
		return false, fmt.Errorf("cannot verify update: no pinned Home public key configured")
	}

	// 1. Cryptographic integrity + Hybrid PQ signature verification (blocks forged/MITM updates)
	if err := control.VerifyBundle(link.HomePubKey, bundle); err != nil {
		_, _ = p.ledger.Record(audit.Entry{
			Principal:     link.NodeID,
			DevicePosture: "qsb-control-plane-link",
			Method:        "SELF_UPDATE",
			Path:          "/v1/updates/latest",
			TLSKeyExch:    "TLS1.3+X25519MLKEM768(0x11EC)",
			Plane:         "Plane-5-Self-Updater",
			Decision:      "REJECT_TAMPERED_UPDATE",
			Reason:        fmt.Sprintf("Rejected untrusted/tampered policy bundle v%d: %v", bundle.Version, err),
		})
		return false, err
	}

	// 2. Anti-rollback monotonic version check
	if bundle.Version < currentVer {
		return false, fmt.Errorf("anti-rollback rejected bundle v%d < current v%d", bundle.Version, currentVer)
	}
	if bundle.Version == currentVer {
		return false, nil // already up to date
	}

	// 3. Atomically hot-apply updated rules, advisories, and proactive recommendations (0ms downtime)
	p.mu.Lock()
	p.policyVersion = bundle.Version
	p.policyVersionTag = bundle.VersionTag
	p.blockedPaths = append([]string(nil), bundle.Rules.BlockedPaths...)
	p.blockedUserAgents = append([]string(nil), bundle.Rules.BlockedUserAgents...)
	for _, bp := range bundle.Rules.BlockedPrincipals {
		p.quarantined[bp] = fmt.Sprintf("Federated statewide quarantine pushed by Home (%s)", bundle.VersionTag)
	}
	if bundle.Rules.MaxReadsPerWindow > 0 {
		p.policy.MaxReadsPerWindow = bundle.Rules.MaxReadsPerWindow
	}
	if bundle.Rules.CoolingHoldHours > 0 {
		p.policy.CoolingHoldHours = bundle.Rules.CoolingHoldHours
	}
	p.policy.RequireManagedDevice = bundle.Rules.RequireManagedDevice
	if bundle.Rules.ForceDegradedQueue {
		p.degradedMode = true
	}
	p.activeAdvisories = append([]control.VulnerabilityAdvisory(nil), bundle.Advisories...)
	p.activeRecommendations = append([]control.Recommendation(nil), bundle.Recommendations...)
	p.updateHistory = append(p.updateHistory, fmt.Sprintf("%s applied at %s: %s", bundle.VersionTag, time.Now().UTC().Format(time.RFC3339), bundle.Summary))
	p.mu.Unlock()

	_, _ = p.ledger.Record(audit.Entry{
		Principal:     link.NodeID,
		DevicePosture: "qsb-control-plane-link",
		Method:        "SELF_UPDATE",
		Path:          "/v1/updates/latest",
		RecordID:      bundle.VersionTag,
		TLSKeyExch:    "TLS1.3+X25519MLKEM768(0x11EC)",
		Plane:         "Plane-5-Self-Updater",
		Decision:      "SELF_UPDATE_APPLIED",
		Reason:        fmt.Sprintf("PQ-verified self-update to %s (%s)", bundle.VersionTag, bundle.Summary),
	})

	return true, nil
}

// matchesBlockedPath checks dynamic CVE virtual-patch paths pushed from Home.
func (p *Proxy) matchesBlockedPath(path string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Contains(p.blockedPaths, path)
}

// matchesBlockedUserAgent checks federated AI-agent IOC signatures pushed from Home.
func (p *Proxy) matchesBlockedUserAgent(ua string) string {
	if ua == "" {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	lowUA := strings.ToLower(ua)
	for _, bad := range p.blockedUserAgents {
		if bad != "" && strings.Contains(lowUA, strings.ToLower(bad)) {
			return bad
		}
	}
	return ""
}
