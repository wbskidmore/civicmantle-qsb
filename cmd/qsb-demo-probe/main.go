package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
)

// qsb-demo-probe exercises live CivicMantle (QSB) multi-state edge nodes (Maryland + Kansas)
// and Plane 5 Home Control Plane over Go 1.24 native hybrid NIST FIPS 203 X25519MLKEM768 TLS 1.3.
func main() {
	mdURL := flag.String("url", "https://127.0.0.1:8443", "Maryland CivicMantle QSB edge URL")
	ksURL := flag.String("ks-url", "https://127.0.0.1:8445", "Kansas peer CivicMantle QSB edge URL")
	homeURL := flag.String("home-url", "https://127.0.0.1:8444", "Plane 5 Home Control Plane URL")
	flag.Parse()

	classicalClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
				CurvePreferences:   []tls.CurveID{tls.X25519},
			},
		},
	}

	pqClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
				CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
			},
		},
	}

	fmt.Println("=== CivicMantle (QSB) Live Multi-State Attack, Phone-Home & Self-Update Probe ===")

	// 1. Classical-only TLS must be rejected
	if resp, err := classicalClient.Get(*mdURL + "/qsb/cbom"); err == nil {
		resp.Body.Close()
		log.Fatalf("[FAIL] classical-only client should have been rejected by Plane 1")
	} else {
		fmt.Printf("[PASS] Plane 1: Classical-only TLS (X25519) rejected at handshake -> %v\n", err)
	}

	// 2. Hybrid FIPS 203 X25519MLKEM768 CBOM check on Maryland
	doReq(pqClient, "GET", *mdURL+"/qsb/cbom", "", "", "", "", "MD Plane 1 Hybrid X25519MLKEM768 CBOM")

	// 3. Plane 3 Virtual Patch blocks /admin/dump-db
	doReq(pqClient, "GET", *mdURL+"/admin/dump-db", "external-scanner", "unmanaged", "", "", "MD Plane 3 Virtual Patch (/admin/dump-db)")

	// 4. Plane 2 Blocks AI direct-deposit hijack on Maryland & PHONES HOME to Plane 5!
	doReq(pqClient, "POST", *mdURL+"/api/bank-account", "claimant-md-7741", "citizen-web", "Autonomous-Claim-Agent/2.6", `{"routing":"021000021","acct":"ATTACKER-99"}`, "MD Plane 2 AI Direct-Deposit Hijack (Phones Home)")

	// 5. Plane 2 Blocks personal-device stolen police credential (Florida DAVID pattern)
	doReq(pqClient, "GET", *mdURL+"/api/claimants/CLM-0001", "police-fl-19", "personal-iphone", "", "", "MD Plane 2 Unmanaged Device Credential Reuse")

	// 6. Plane 4 Bulk scraping trips <1ms Read Circuit Breaker on 5th read & PHONES HOME!
	for i := 1; i <= 5; i++ {
		label := fmt.Sprintf("MD Plane 4 Managed Staff Read #%d", i)
		if i == 5 {
			label = "MD Plane 4 Bulk Scrape Read #5 (Quarantines + Phones Home)"
		}
		doReq(pqClient, "GET", fmt.Sprintf("%s/api/claimants/CLM-200%d", *mdURL, i), "compromised-staff-42", "managed-fido2", "", "", label)
	}

	// 7. Plane 5 Home publishes an ongoing CVE-2026-9910 virtual-patch + proactive recommendation
	if *homeURL != "" {
		cvePayload := `{
			"advisory":{"id":"CVE-2026-9910","title":"COTS Discovery Bulk Export Bypass","severity":"CRITICAL","affected_systems":["State Courts","UI Portals"],"published_at":"2026-12-31T22:00:00Z","mitigation_rule":"Hot-block /api/export-discovery at Plane 3","auto_patched":true},
			"recommendation":{"id":"REC-CVE-9910","priority":"P0-IMMEDIATE","category":"Zero-Day Virtual Patch","title":"Disable legacy /api/export-discovery endpoint & migrate to FIDO2 ABAC","rationale":"Active multi-state exploitation","auto_applied_by_blanket":true,"suggested_operator_action":"Audit opposing-counsel discovery accounts"},
			"block_path":"/api/export-discovery",
			"summary":"Emergency CVE-2026-9910 virtual patch"
		}`
		doReq(pqClient, "POST", *homeURL+"/v1/vulnerabilities/publish", "soc-director", "managed-fido2", "", cvePayload, "Plane 5 Home Publishes PQ-Signed CVE-2026-9910 Update")
		doReq(pqClient, "GET", *homeURL+"/v1/fleet/status", "", "", "", "", "Plane 5 Home Fleet Telemetry Status")
	}

	// 8. Kansas peer node syncs & self-updates with zero downtime, then blocks the pivoting AI agent & CVE-2026-9910!
	if *ksURL != "" {
		doReq(pqClient, "POST", *ksURL+"/qsb/sync", "ks-auto-updater", "managed-fido2", "", "", "KS Peer Node Pulls & PQ-Verifies Self-Update from Home")
		doReq(pqClient, "GET", *ksURL+"/api/status", "attacker-pivot", "citizen-web", "Autonomous-Claim-Agent/2.6", "", "KS Blocks Pivoting AI Agent on Packet #1 (Federated IOC)")
		doReq(pqClient, "GET", *ksURL+"/api/export-discovery", "external-probe", "unmanaged", "", "", "KS Blocks CVE-2026-9910 via Hot-Applied Virtual Patch")
		doReq(pqClient, "GET", *ksURL+"/qsb/status", "", "", "", "", "KS Live Proactive Recommendations & Self-Update Status")
	}

	// 9. Plane 3 Degraded Intake Queue seals citizen claim with NIST FIPS 203 ML-KEM-1024
	doReq(pqClient, "POST", *mdURL+"/qsb/mode", "soc-operator", "managed-fido2", "", `{"degraded_queue":true}`, "MD Plane 5 Toggle Degraded Intake-Queue Mode")
	doReq(pqClient, "POST", *mdURL+"/api/claims", "citizen-jane-doe", "citizen-web", "", `{"citizen":"Jane Doe","ssn_last4":"7712","week":"2026-W52"}`, "MD Plane 3 Claim Sealed in FIPS 203 ML-KEM-1024 Vault")
}

func doReq(client *http.Client, method, url, principal, posture, ua, body, label string) {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		log.Fatalf("new request: %v", err)
	}
	if principal != "" {
		req.Header.Set("X-QSB-Principal", principal)
	}
	if posture != "" {
		req.Header.Set("X-QSB-Device-Attestation", posture)
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		log.Fatalf("[FAIL] %s: %v", label, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	out := strings.TrimSpace(string(b))
	if len(out) > 220 {
		out = out[:220] + "... (truncated)"
	}
	fmt.Printf("[%d] %-58s -> %s\n", resp.StatusCode, label, out)
}
