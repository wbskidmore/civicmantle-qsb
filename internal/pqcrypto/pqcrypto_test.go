package pqcrypto

import (
	"bytes"
	"testing"
)

func TestMLKEM1024EnvelopeRoundTripAndTamperDetection(t *testing.T) {
	dk, ek, err := GenerateEnvelopeKeyPair()
	if err != nil {
		t.Fatalf("GenerateEnvelopeKeyPair failed: %v", err)
	}

	plaintext := []byte(`{"claimant_id":"CLM-2026-0042","ssn_last4":"4821","weekly_benefit":475}`)
	aad := []byte("state=MD;route=/api/claims;mode=degraded-intake")

	env, err := SealEnvelope(ek, plaintext, aad)
	if err != nil {
		t.Fatalf("SealEnvelope failed: %v", err)
	}
	if env.Algorithm != EnvelopeAlgorithm {
		t.Fatalf("unexpected algorithm: %s", env.Algorithm)
	}

	recovered, err := OpenEnvelope(dk, env, aad)
	if err != nil {
		t.Fatalf("OpenEnvelope failed: %v", err)
	}
	if !bytes.Equal(recovered, plaintext) {
		t.Fatalf("plaintext mismatch: got %q, want %q", recovered, plaintext)
	}

	// Wrong AAD must fail authentication
	if _, err := OpenEnvelope(dk, env, []byte("tampered-aad")); err == nil {
		t.Fatal("expected OpenEnvelope to fail with tampered AAD")
	}

	// Different ML-KEM-1024 key must fail decapsulation/GCM
	dk2, _, err := GenerateEnvelopeKeyPair()
	if err != nil {
		t.Fatalf("GenerateEnvelopeKeyPair #2 failed: %v", err)
	}
	if _, err := OpenEnvelope(dk2, env, aad); err == nil {
		t.Fatal("expected OpenEnvelope to fail with wrong ML-KEM decapsulation key")
	}
}

func TestHybridMerkleWOTSSignAndVerify(t *testing.T) {
	signer, err := NewHybridMerkleSigner(4) // 16 leaves for fast unit test
	if err != nil {
		t.Fatalf("NewHybridMerkleSigner failed: %v", err)
	}
	pub := signer.PublicKey()

	msg1 := []byte("seq=1|decision=TRIP_READ_CIRCUIT_BREAKER|principal=officer-fl-881")
	sig1, err := signer.Sign(msg1)
	if err != nil {
		t.Fatalf("Sign #1 failed: %v", err)
	}
	if err := VerifyHybridSignature(pub, msg1, sig1); err != nil {
		t.Fatalf("VerifyHybridSignature #1 failed: %v", err)
	}

	msg2 := []byte("seq=2|decision=CHALLENGE_STEP_UP|principal=claimant-md-991")
	sig2, err := signer.Sign(msg2)
	if err != nil {
		t.Fatalf("Sign #2 failed: %v", err)
	}
	if sig2.LeafIndex != 1 {
		t.Fatalf("expected LeafIndex 1, got %d", sig2.LeafIndex)
	}
	if err := VerifyHybridSignature(pub, msg2, sig2); err != nil {
		t.Fatalf("VerifyHybridSignature #2 failed: %v", err)
	}

	// Tampered message must fail both classical and PQ verification
	if err := VerifyHybridSignature(pub, []byte("tampered-audit-entry"), sig1); err == nil {
		t.Fatal("expected tampered message to fail verification")
	}

	// Tampered Merkle root must fail PQ verification even though Ed25519 still matches
	badPub := pub
	badPub.MerkleRoot = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	if err := VerifyHybridSignature(badPub, msg1, sig1); err == nil {
		t.Fatal("expected tampered Merkle root to fail PQ verification")
	}
}
