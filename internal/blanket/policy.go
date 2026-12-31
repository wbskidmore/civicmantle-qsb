package blanket

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"time"
)

// Policy configures the 4 inline CivicMantle (QSB) enforcement planes.
type Policy struct {
	StateCode             string        `json:"state_code"`
	SystemName            string        `json:"system_name"`
	RequirePQCKEX         bool          `json:"require_pqc_kex"`
	ReadWindow            time.Duration `json:"read_window"`
	MaxReadsPerWindow     int           `json:"max_reads_per_window"`
	BurstWindow           time.Duration `json:"burst_window"`
	MaxRequestsPerBurst   int           `json:"max_requests_per_burst"`
	CoolingHoldHours      int           `json:"cooling_hold_hours"`
	AllowedStepUpProof    string        `json:"-"`
	RequireManagedDevice  bool          `json:"require_managed_device_for_staff"`
	DegradedQueueEnabled  bool          `json:"degraded_queue_enabled"`
}

// DefaultPolicy returns a production-inspired demonstration policy tuned for
// legacy state unemployment / benefits / driver-record portals.
func DefaultPolicy() Policy {
	return Policy{
		StateCode:            "MD",
		SystemName:           "Legacy-UI-Claimant-Portal",
		RequirePQCKEX:        true,
		ReadWindow:           10 * time.Second,
		MaxReadsPerWindow:    4, // 5th distinct record read in 10s trips the Plane 4 circuit breaker
		BurstWindow:          2 * time.Second,
		MaxRequestsPerBurst:  15,
		CoolingHoldHours:     24,
		AllowedStepUpProof:   "fido2-passkey-attested-2026",
		RequireManagedDevice: true,
		DegradedQueueEnabled: false,
	}
}

// CBOMReport is a live Cryptographic Bill of Materials (aligned with White House NSPM-19 & NIST PQC).
type CBOMReport struct {
	Brand              string   `json:"brand"`
	StateCode          string   `json:"state_code"`
	ProtectedSystem    string   `json:"protected_system"`
	TLSMinVersion      string   `json:"tls_min_version"`
	TLSKeyExchange     string   `json:"tls_key_exchange"`
	TLSKeyExchangeNIST string   `json:"tls_key_exchange_standard"`
	SymmetricCipher    string   `json:"symmetric_cipher"`
	QueueEnvelope      string   `json:"degraded_queue_envelope"`
	AuditSignature     string   `json:"audit_signature_scheme"`
	LegacyCodeModified bool     `json:"legacy_code_modified"`
	ActivePlanes       []string `json:"active_planes"`
}

// BuildPQCTLSConfig generates a TLS 1.3 server configuration enforcing Go 1.24's
// native hybrid post-quantum key exchange tls.X25519MLKEM768 (NIST FIPS 203).
func BuildPQCTLSConfig() (*tls.Config, *x509.CertPool, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate ecdsa p-384 cert key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, fmt.Errorf("generate serial: %w", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"CivicMantle QSB State Edge"},
			CommonName:   "qsb-edge.state.local",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost", "qsb-edge.state.local"},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("create self-signed cert: %w", err)
	}

	leafCert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse cert: %w", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(leafCert)

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Strictly enforce hybrid Post-Quantum key exchange (X25519 + NIST FIPS 203 ML-KEM-768).
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{derBytes},
				PrivateKey:  priv,
				Leaf:        leafCert,
			},
		},
	}

	return tlsCfg, pool, nil
}
