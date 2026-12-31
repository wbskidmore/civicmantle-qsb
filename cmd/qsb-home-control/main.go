package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"state-qsb/internal/blanket"
	"state-qsb/internal/control"
	"state-qsb/internal/pqcrypto"
)

// qsb-home-control runs Plane 5: the Whole-of-State Sovereign Control Plane ("Home").
// Edge CivicMantle nodes phone home telemetry over hybrid FIPS 203 X25519MLKEM768 TLS 1.3
// and automatically pull + verify PQ-signed vulnerability updates & proactive recommendations.
func main() {
	listenAddr := flag.String("listen", "127.0.0.1:8444", "Plane 5 Home HTTPS listen address")
	pubOut := flag.String("pub-out", "./qsb-data/home_pubkey.json", "path to export Home's pinned PQ public key")
	flag.Parse()

	signer, err := pqcrypto.NewHybridMerkleSigner(8) // 256 signed policy epochs
	if err != nil {
		log.Fatalf("init Home PQ signer: %v", err)
	}
	home, err := control.NewHomeServer(signer)
	if err != nil {
		log.Fatalf("init Home Control Plane: %v", err)
	}

	if *pubOut != "" {
		if err := os.MkdirAll(filepath.Dir(*pubOut), 0o755); err != nil {
			log.Fatalf("mkdir pub-out: %v", err)
		}
		pubBytes, _ := json.MarshalIndent(home.PublicKey(), "", "  ")
		if err := os.WriteFile(*pubOut, pubBytes, 0o644); err != nil {
			log.Fatalf("write Home public key: %v", err)
		}
	}

	tlsCfg, _, err := blanket.BuildPQCTLSConfig()
	if err != nil {
		log.Fatalf("build Home PQC TLS config: %v", err)
	}

	ln, err := tls.Listen("tcp", *listenAddr, tlsCfg)
	if err != nil {
		log.Fatalf("Home listen on %s: %v", *listenAddr, err)
	}

	log.Printf("[CivicMantle Plane 5 Home] Listening on https://%s (TLS 1.3 X25519MLKEM768)", *listenAddr)
	log.Printf("[CivicMantle Plane 5 Home] Exported pinned PQ public key -> %s", *pubOut)
	log.Fatal(http.Serve(ln, home))
}
