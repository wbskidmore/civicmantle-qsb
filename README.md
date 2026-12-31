# CivicMantle (QSB) — Thin-Layer Quantum Security Blanket Reference Prototype

**Brand:** **CivicMantle (QSB)** — *Wrap the Legacy. Seal the Future.*  
**Language / Toolchain:** Go 1.24+ (**zero external dependencies** — air-gap & sovereign state data center ready).

This reference prototype demonstrates a **zero-code-change thin-layer overlay** sitting in front of an unmodified, vulnerable legacy state Unemployment Insurance (UI) portal.

## Implemented Planes & Real Cryptography

1. **Plane 1 — Post-Quantum Cryptographic Edge (`internal/blanket/policy.go`)**
   - Enforces live **TLS 1.3** with Go 1.24's native hybrid post-quantum key exchange **`tls.X25519MLKEM768`** (**NIST FIPS 203 ML-KEM-768 + X25519**).
   - Exposes a live NSPM-19 Cryptographic Bill of Materials endpoint at `GET /qsb/cbom`.
2. **Plane 2 — Identity, Action-Bound Step-Up & Anti-Agentic Shield (`internal/blanket/handler.go`)**
   - Blocks staff record queries from unmanaged/personal devices (defeating Florida DAVID-style stolen-credential reuse).
   - Intercepts `POST /api/bank-account` mutations *before* they reach the legacy backend, enforcing FIDO2 step-up verification, a **24-hour cooling hold**, and an independent out-of-band citizen alert (defeating the December 2026 AI unemployment payout hijacks).
   - Throttles high-cadence automated agentic bursts.
3. **Plane 3 — Virtual Patching, Cloaking & FIPS 203 Degraded Intake Queue (`internal/blanket/handler.go`, `internal/pqcrypto/envelope.go`)**
   - Enforces a strict positive URI/verb allow-list, blocking `/admin/dump-db` and path traversal before touching the legacy socket.
   - Supports **Degraded Intake-Queue Mode** (`POST /qsb/mode`), sealing new citizen claims on disk with **NIST FIPS 203 ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM** so states stay open during vendor/mainframe isolation (CGI/Vimo continuity).
4. **Plane 4 — Sub-Second Read-Volume Circuit Breaker & PQ-Signed Immutable Audit (`internal/audit/ledger.go`, `internal/pqcrypto/pqsign.go`)**
   - Auto-quarantines valid credentials in `<1ms` the moment bulk record scraping exceeds policy thresholds.
   - Writes every decision to a SHA3-256 hash-chained WORM JSONL ledger signed with **Hybrid Ed25519 + SHA3-256 Merkle-WOTS+ Post-Quantum Signatures** (NIST SP 800-208 / XMSS principles, with a pluggable `AuditSigner` interface for FIPS 140-3 HSM **FIPS 204 ML-DSA-65 / FIPS 205 SLH-DSA**).

## Quick Verification

Run the full unit + 7-scenario live TLS 1.3 `X25519MLKEM768` attack defense suite:

```bash
go test -v ./...
```

Build all four static binaries (`legacy-ui-portal`, `qsb-proxy`, `qsb-audit-verify`, `qsb-demo-probe`):

```bash
CGO_ENABLED=0 go build ./...
```

## Live End-to-End Attack & Forensic Demo

Spin up both live servers, replay the 2026 cyberattack suite over `X25519MLKEM768` TLS 1.3, and verify the PQ-signed WORM audit ledger automatically:

```bash
./scripts/run_live_demo.sh
```

## Containerized Zero-Exposure Stack (`docker-compose.yml`)

`docker-compose.yml` isolates `legacy-ui-portal` on an `internal: true` bridge network with **zero published host ports**—enforcing NSPM-19 zero-internet-exposure so all traffic must traverse `qsb-proxy`:

```bash
docker compose up --build
```
