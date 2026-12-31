![CivicMantle (QSB) — Quantum Security Blanket](docs/assets/civicmantle_pitch_banner.jpg)

# CivicMantle (QSB) — Thin-Layer Quantum Security Blanket for Legacy State Infrastructure

> **Wrap the Legacy. Seal the Future.**  
> Zero-touch **NIST FIPS 203/204/205** post-quantum cryptography, anti-agentic defense, virtual patching, sub-second read circuit breakers, and PQ-verified autonomous self-updating—built in **Go 1.24 with zero external dependencies** (air-gap & sovereign state data center ready).

---

## Why CivicMantle (QSB)?

Legacy U.S. state systems (COBOL mainframes, aging unemployment & payroll portals, court discovery platforms, law-enforcement driver databases, and municipal water PLCs) take **5–8 years and \$180M–\$500M+ per state** to rip-and-replace—while AI-accelerated cyberattacks and "Harvest Now, Decrypt Later" (HNDL) quantum espionage are hitting states today.

CivicMantle sits **in front of unmodified legacy systems** as a thin-layer overlay, moving legacy backends onto private, non-routable VLANs with **zero legacy code changes**.

## Architecture — 5 Enforcement Planes

| Plane | Capabilities Implemented in This Repo | Key Files |
| :--- | :--- | :--- |
| **Plane 1: PQC Cryptographic Edge** | Enforces live **TLS 1.3 `X25519MLKEM768` (NIST FIPS 203 Hybrid)** and rejects classical-only TLS handshakes; exposes live NSPM-19 CBOM at `GET /qsb/cbom`. | [`internal/blanket/policy.go`](internal/blanket/policy.go) |
| **Plane 2: Identity & Anti-Agentic Shield** | Enforces hardware-bound FIDO2 managed-device attestation (blocking personal-device credential reuse), intercepts direct-deposit mutations (`POST /api/bank-account`) for FIDO2 step-up + **24-hour cooling hold** + independent citizen alerts, and throttles automated AI bursts. | [`internal/blanket/handler.go`](internal/blanket/handler.go) |
| **Plane 3: Virtual Patching & FIPS 203 Degraded Queue** | Enforces strict positive URI/verb allow-lists, hot-patches newly disclosed CVEs without restarting legacy apps, and seals citizen claims in **NIST FIPS 203 `ML-KEM-1024` + `HKDF-SHA384` + `AES-256-GCM`** envelopes when legacy or vendor backends are quarantined. | [`internal/pqcrypto/envelope.go`](internal/pqcrypto/envelope.go) |
| **Plane 4: Read Circuit Breaker & PQ-Signed WORM Audit** | Auto-quarantines bulk-scraping sessions in `<1ms` and records every event to a SHA3-256 hash-chained WORM JSONL ledger signed with **Hybrid Ed25519 + SHA3-256 Merkle-WOTS+ PQ signatures** (with a pluggable `AuditSigner` interface for FIPS 140-3 HSM ML-DSA/SLH-DSA). | [`internal/audit/ledger.go`](internal/audit/ledger.go), [`internal/pqcrypto/pqsign.go`](internal/pqcrypto/pqsign.go) |
| **Plane 5: Home Control Plane & PQ Self-Updater** | Multi-state nodes **phone home** security telemetry over `X25519MLKEM768`; **Home (`qsb-home-control`)** generates proactive recommendations and publishes PQ-signed vulnerability/IOC updates that peer state nodes cryptographically verify (rejecting forged/rollback updates) and hot-apply with **0ms downtime**. | [`internal/control/server.go`](internal/control/server.go), [`internal/blanket/updater.go`](internal/blanket/updater.go) |

---

## Quick Start & Verification

### 1. Run the Full Unit & Multi-State Integration Test Suite
```bash
go test -v ./...
```

### 2. Run the Live Multi-State End-to-End Attack, Phone-Home & Self-Update Demo
Spins up **Plane 5 Home (`8444`)**, an isolated vulnerable legacy portal (`9001`), and both **Maryland (`8443`)** and **Kansas (`8445`)** CivicMantle edge nodes, replays 2026 attacks over live `X25519MLKEM768` TLS 1.3, triggers Maryland phone-home + `CVE-2026-9910` self-update to Kansas, and cryptographically verifies both PQ-signed audit ledgers:

```bash
./scripts/run_live_demo.sh
```

### 3. Containerized Zero-Exposure Stack (`docker-compose.yml`)
Isolates legacy portals on `internal: true` Docker networks with **zero published host ports** behind Plane 5 Home + Maryland & Kansas CivicMantle nodes:

```bash
docker compose up --build
```

---

## Architecture, NSPM-19, Brand & Procurement Documentation (`docs/`)

- **Threat Review & Thin-Layer Blueprint:** [`docs/state_quantum_security_blanket.md`](docs/state_quantum_security_blanket.md)
- **Domain Topologies & White House NSPM-19 Compensating Controls:** [`docs/domain_topologies_nspm19.md`](docs/domain_topologies_nspm19.md)
- **Model State RFP, Live Acceptance Tests & Maryland/Multi-State BOM:** [`docs/state_rfp_bom_pack.md`](docs/state_rfp_bom_pack.md)
- **Executive Funding & Procurement Brief:** [`docs/executive_procurement_brief.md`](docs/executive_procurement_brief.md)
- **Brand Kit & Visual Assets:** [`docs/civicmantle_brand_kit.md`](docs/civicmantle_brand_kit.md)
- **Interactive Architecture, Self-Update & ROI Dashboard:** [`docs/civicmantle_command_dashboard.html`](docs/civicmantle_command_dashboard.html)
