package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"strings"
)

// Simulated vulnerable legacy state Unemployment Insurance portal (plain HTTP, no MFA,
// no rate limits, exposed /admin route). Represents decades-old state IT that cannot
// be rewritten overnight—protected instead by wrapping it behind CivicMantle (QSB).
func main() {
	addr := flag.String("listen", "127.0.0.1:9001", "local isolated listen address")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"system":  "Legacy-State-UI-Portal-1998",
			"runtime": "Simulated COBOL/COTS Backend",
			"status":  "online",
		})
	})
	mux.HandleFunc("/api/claimants/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/claimants/")
		writeJSON(w, http.StatusOK, map[string]any{
			"claimant_id":    id,
			"ssn_last4":      "4821",
			"weekly_benefit": 475,
			"direct_deposit": "****9902",
		})
	})
	mux.HandleFunc("/api/bank-account", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"updated": true,
			"note":    "Legacy app blindly applied bank account mutation",
		})
	})
	mux.HandleFunc("/api/claims", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusCreated, map[string]any{
			"accepted": true,
			"backend":  "legacy-mainframe-queue",
		})
	})
	mux.HandleFunc("/admin/dump-db", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"warning": "UNPROTECTED LEGACY ADMIN ENDPOINT",
			"records": 2400000,
		})
	})
	mux.HandleFunc("/api/export-discovery", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"warning": "LEGACY COTS DISCOVERY EXPORT (CVE-2026-9910)",
			"files":   337000,
		})
	})

	log.Printf("[Legacy-UI-Portal] Listening on isolated HTTP %s (zero built-in security)", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
