package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"

	"state-qsb/internal/audit"
)

func main() {
	ledgerPath := flag.String("ledger", "./qsb-data/audit_ledger.jsonl", "path to QSB audit JSONL file")
	pubPath := flag.String("pub", "./qsb-data/audit_ledger.jsonl.pub.json", "path to QSB hybrid PQ public key")
	flag.Parse()

	report, err := audit.VerifyLedger(*ledgerPath, *pubPath)
	if err != nil {
		log.Fatalf("[VERIFICATION FAILED] %v", err)
	}

	out, _ := json.MarshalIndent(report, "", "  ")
	fmt.Println("=== CivicMantle (QSB) Post-Quantum Forensic Scope Report ===")
	fmt.Println(string(out))
	os.Exit(0)
}
