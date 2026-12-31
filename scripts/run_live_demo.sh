#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_DIR="${ROOT_DIR}/qsb-live-demo-data"
rm -rf "${DATA_DIR}"
mkdir -p "${DATA_DIR}"

echo "[1/6] Building static CivicMantle (QSB) binaries (zero external dependencies)..."
cd "${ROOT_DIR}"
CGO_ENABLED=0 go build -o "${DATA_DIR}/legacy-ui-portal" ./cmd/legacy-ui-portal
CGO_ENABLED=0 go build -o "${DATA_DIR}/qsb-home-control" ./cmd/qsb-home-control
CGO_ENABLED=0 go build -o "${DATA_DIR}/qsb-proxy" ./cmd/qsb-proxy
CGO_ENABLED=0 go build -o "${DATA_DIR}/qsb-demo-probe" ./cmd/qsb-demo-probe
CGO_ENABLED=0 go build -o "${DATA_DIR}/qsb-audit-verify" ./cmd/qsb-audit-verify

cleanup() {
  kill "${LEGACY_PID:-}" "${HOME_PID:-}" "${MD_PID:-}" "${KS_PID:-}" 2>/dev/null || true
}
trap cleanup EXIT

echo "[2/6] Starting Plane 5 Whole-of-State Home Control Plane on https://127.0.0.1:8444..."
"${DATA_DIR}/qsb-home-control" \
  -listen 127.0.0.1:8444 \
  -pub-out "${DATA_DIR}/home_pubkey.json" >"${DATA_DIR}/home.log" 2>&1 &
HOME_PID=$!

echo "[3/6] Starting unmodified vulnerable legacy portal on isolated 127.0.0.1:9001..."
"${DATA_DIR}/legacy-ui-portal" -listen 127.0.0.1:9001 >"${DATA_DIR}/legacy.log" 2>&1 &
LEGACY_PID=$!

sleep 1

echo "[4/6] Launching Maryland (8443) + Kansas (8445) CivicMantle QSB nodes linked to Home..."
"${DATA_DIR}/qsb-proxy" \
  -listen 127.0.0.1:8443 \
  -target http://127.0.0.1:9001 \
  -state MD \
  -node-id md-beacon-edge-01 \
  -home-url https://127.0.0.1:8444 \
  -home-pub "${DATA_DIR}/home_pubkey.json" \
  -audit "${DATA_DIR}/md_audit_ledger.jsonl" \
  -queue-dir "${DATA_DIR}/md_pqc_queue" >"${DATA_DIR}/md.log" 2>&1 &
MD_PID=$!

"${DATA_DIR}/qsb-proxy" \
  -listen 127.0.0.1:8445 \
  -target http://127.0.0.1:9001 \
  -state KS \
  -node-id ks-labor-edge-01 \
  -home-url https://127.0.0.1:8444 \
  -home-pub "${DATA_DIR}/home_pubkey.json" \
  -audit "${DATA_DIR}/ks_audit_ledger.jsonl" \
  -queue-dir "${DATA_DIR}/ks_pqc_queue" >"${DATA_DIR}/ks.log" 2>&1 &
KS_PID=$!

sleep 1

echo "[5/6] Replaying multi-state 2026 attacks, Home CVE updates & Kansas PQ self-updates..."
"${DATA_DIR}/qsb-demo-probe" \
  -url https://127.0.0.1:8443 \
  -ks-url https://127.0.0.1:8445 \
  -home-url https://127.0.0.1:8444

echo "[6/6] Verifying Maryland & Kansas PQ-signed WORM audit ledgers..."
echo "--- MARYLAND AUDIT REPORT ---"
"${DATA_DIR}/qsb-audit-verify" \
  -ledger "${DATA_DIR}/md_audit_ledger.jsonl" \
  -pub "${DATA_DIR}/md_audit_ledger.jsonl.pub.json"

echo "--- KANSAS AUDIT REPORT (INCLUDING PQ SELF-UPDATE) ---"
"${DATA_DIR}/qsb-audit-verify" \
  -ledger "${DATA_DIR}/ks_audit_ledger.jsonl" \
  -pub "${DATA_DIR}/ks_audit_ledger.jsonl.pub.json"
