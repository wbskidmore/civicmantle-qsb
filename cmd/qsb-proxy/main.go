package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"state-qsb/internal/audit"
	"state-qsb/internal/blanket"
	"state-qsb/internal/pqcrypto"
)

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:8443", "PQC HTTPS edge listen address")
	targetURL := flag.String("target", "http://127.0.0.1:9001", "isolated legacy backend URL")
	stateCode := flag.String("state", "MD", "two-letter state code")
	nodeID := flag.String("node-id", "md-beacon-edge-01", "unique CivicMantle edge node identifier")
	auditPath := flag.String("audit", "./qsb-data/audit_ledger.jsonl", "path to PQ-signed WORM audit ledger")
	queueDir := flag.String("queue-dir", "./qsb-data/pqc_intake_queue", "directory for FIPS 203 degraded intake envelopes")
	homeURL := flag.String("home-url", "", "optional Plane 5 Home Control Plane HTTPS URL for phone-home & self-updates")
	homePubPath := flag.String("home-pub", "", "optional path to pinned Plane 5 Home Hybrid PQ public key JSON")
	syncInterval := flag.Duration("sync-interval", 3*time.Second, "polling interval for Home PQ-signed self-updates")
	flag.Parse()

	signer, err := pqcrypto.NewHybridMerkleSigner(8) // 256 PQ signatures per epoch
	if err != nil {
		log.Fatalf("init hybrid PQ signer: %v", err)
	}
	ledger, err := audit.NewLedger(*auditPath, signer)
	if err != nil {
		log.Fatalf("init audit ledger: %v", err)
	}

	policy := blanket.DefaultPolicy()
	policy.StateCode = *stateCode

	proxy, err := blanket.NewProxy(*targetURL, policy, ledger, *queueDir)
	if err != nil {
		log.Fatalf("init CivicMantle QSB proxy: %v", err)
	}

	if *homeURL != "" && *homePubPath != "" {
		rawPub, err := os.ReadFile(*homePubPath)
		if err != nil {
			log.Fatalf("read pinned Home PQ public key %s: %v", *homePubPath, err)
		}
		var homePub pqcrypto.HybridPublicKey
		if err := json.Unmarshal(rawPub, &homePub); err != nil {
			log.Fatalf("parse Home PQ public key: %v", err)
		}
		proxy.ConfigureHomeLink(blanket.HomeLink{
			NodeID:     *nodeID,
			HomeURL:    *homeURL,
			HomePubKey: homePub,
		})
		_, _ = proxy.SyncFromHome()
		proxy.StartAutoUpdater(context.Background(), *syncInterval)
		log.Printf("[CivicMantle QSB %s] Connected to Plane 5 Home %s (PQ-verified auto-update every %s)", *nodeID, *homeURL, *syncInterval)
	}

	tlsCfg, _, err := blanket.BuildPQCTLSConfig()
	if err != nil {
		log.Fatalf("build PQC TLS config: %v", err)
	}

	srv := &http.Server{
		Addr:      *listenAddr,
		Handler:   proxy,
		TLSConfig: tlsCfg,
	}

	ln, err := tls.Listen("tcp", *listenAddr, tlsCfg)
	if err != nil {
		log.Fatalf("tls listen on %s: %v", *listenAddr, err)
	}

	log.Printf("[CivicMantle QSB %s] Wrapping legacy target %s on https://%s", *nodeID, *targetURL, *listenAddr)
	log.Printf("[CivicMantle QSB %s] Plane 1 KEX: TLS 1.3 X25519MLKEM768 (NIST FIPS 203 Hybrid)", *nodeID)
	log.Printf("[CivicMantle QSB %s] Plane 4 Audit Ledger: %s (Public Key: %s)", *nodeID, *auditPath, ledger.PublicKeyPath())
	log.Fatal(srv.Serve(ln))
}
