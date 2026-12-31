package control

import (
	"testing"

	"state-qsb/internal/pqcrypto"
)

func TestHomeSignedBundleVerificationAndTamperRejection(t *testing.T) {
	signer, err := pqcrypto.NewHybridMerkleSigner(5)
	if err != nil {
		t.Fatalf("NewHybridMerkleSigner: %v", err)
	}
	home, err := NewHomeServer(signer)
	if err != nil {
		t.Fatalf("NewHomeServer: %v", err)
	}

	b1 := home.LatestBundle()
	if err := VerifyBundle(home.PublicKey(), b1); err != nil {
		t.Fatalf("VerifyBundle baseline failed: %v", err)
	}

	// Simulate node reporting an AI-agent payout hijack -> Home autonomously publishes v1.1.0 PQ-signed update
	autoPublished := home.ingestTelemetryAndReact(TelemetryReport{
		NodeID:    "md-ui-edge-01",
		StateCode: "MD",
		Decision:  "CHALLENGE_STEP_UP_24H_HOLD",
		Path:      "/api/bank-account",
		UserAgent: "Autonomous-Claim-Agent/2.6",
	})
	if !autoPublished {
		t.Fatal("expected Home to autonomously publish a PQ-signed IOC countermeasure")
	}

	b2 := home.LatestBundle()
	if b2.Version != 2 {
		t.Fatalf("expected version 2, got %d", b2.Version)
	}
	if err := VerifyBundle(home.PublicKey(), b2); err != nil {
		t.Fatalf("VerifyBundle v2 failed: %v", err)
	}

	// Tampered bundle (e.g. MITM trying to disable RequireManagedDevice) MUST be rejected
	tampered := *b2
	tampered.Rules.RequireManagedDevice = false
	if err := VerifyBundle(home.PublicKey(), &tampered); err == nil {
		t.Fatal("expected tampered policy bundle to fail PQ signature & hash verification")
	}
}
