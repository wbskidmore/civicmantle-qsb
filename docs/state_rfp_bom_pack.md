# CivicMantle (QSB) — Model State RFP, Acceptance Tests & Tailored Whole-of-State BOM Package

![CivicMantle (QSB) — Official RFP Seal](assets/civicmantle_light_seal.jpg)

**Benchmark Anchor State:** **State of Maryland** (first state to declare a December 2026 cyber emergency following the AI-driven attack on the BEACON unemployment system; 45+ executive agencies, 23 counties + Baltimore City, ~250 community water/wastewater facilities, ~45,000 privileged state/county/law-enforcement personnel) — accompanied by a **Small / Medium / Large State Scaling Matrix** (WY, KS, MD, TX).

---

## Section 1: Tailored Benchmark BOM — State of Maryland (Whole-of-State 3-Year TCO)

| Cost Category | Specification (Open-Standards, Zero Vendor Lock-In) | Qty | Unit Cost | 3-Year Total |
| :--- | :--- | :---: | ---: | ---: |
| **1. Core Edge & Inter-Agency Mesh (Plane 1)** | HA pairs of hardened Linux QSB Edge Nodes running Go 1.24 / Envoy + OpenSSL 3.5+ (`X25519MLKEM768`) covering BEACON UI, MD Courts, MVA/Law Enforcement, Comptroller, and dedicated isolated SSA/IRS PQC mTLS tunnels | 24 nodes (12 HA pairs) | \$14,000 | \$336,000 |
| **2. State-Owned PQC Cryptographic Root (Planes 1 & 4)** | FIPS 140-3 Level 3 Network HSMs (2 geo-redundant pairs in Annapolis + western MD DR site) for `ML-KEM-1024` KEKs and `ML-DSA` / `SLH-DSA` audit root keys | 4 HSMs | \$45,000 | \$180,000 |
| **3. WORM Immutable Forensic Ledger (Plane 4)** | Object-Lock immutable storage (3-year statutory retention for per-read/per-mutation PQ-signed logs across all 45 agencies + 24 jurisdictions) | 200 TB usable | \$800/TB | \$160,000 |
| **4. Phishing-Resistant FIDO2 Keys (Plane 2)** | Hardware-bound FIDO2/Passkey tokens for state employees, judiciary, county clerks, and municipal law enforcement (blocking personal-device credential reuse) | 45,000 keys | \$28 | \$1,260,000 |
| **5. Municipal Water & Wastewater OT Blankets (Plane 3-OT)** | Ruggedized fanless CivicMantle OT micro-appliances (outbound-only PQC WireGuard + Modbus/DNP3 safety-invariant broker; eligible for EPA/MDE SRF funds) | 250 sites | \$1,200 | \$300,000 |
| **6. Whole-of-State SOC Control Plane & 90-Day Rollout (Plane 5)** | Zero-touch fleet GitOps, live NSPM-19 CBOM aggregator, 24h payout-hold integration, Degraded Intake-Queue vault setup, National Guard/DoIT runbooks & 3-yr support | 1 statewide program | \$2,650,000 | \$2,650,000 |
| **7. Multi-State Federated IOC Bus Contribution** | Co-funded 50-state PQ-signed STIX/TAXII threat bus (replacing curtailed federal MS-ISAC distribution) | 3 years | \$180,000/yr | \$540,000 |
| **TOTAL — MARYLAND WHOLE-OF-STATE 3-YEAR INVESTMENT** | **Covers 45 Agencies + 24 Jurisdictions + 250 Water Sites** | | | **\$5,426,000** |

> [!TIP]
> **Fiscal Comparison:** Replacing Maryland's legacy unemployment, payroll, court, and municipal OT systems via traditional rip-and-replace is conservatively estimated at **\$340M–\$480M over 5–8 years**. CivicMantle delivers active AI-attack defense + NIST PQC compliance statewide in **90 days** for **~1.3% of the cost**—and prevents single-event UI fraud or outage losses that routinely exceed **\$20M–\$50M**.

---

## Section 2: Small / Medium / Large State Scaling Matrix

| Tier (Illustrative Benchmark) | Agencies / Counties / Water Sites | Privileged FIDO2 Keys | CivicMantle 3-Yr TCO | Rip-and-Replace Est. | Rollout Window |
| :--- | :---: | :---: | ---: | ---: | :---: |
| **Tier 1 — Small / Rural** *(e.g., Wyoming)* | 15 agencies / 23 counties / 60 water sites | 12,000 | **\$2.3M** | \$130M–\$190M | 60–90 days |
| **Tier 2 — Mid-Sized** *(e.g., Kansas)* | 25 agencies / 105 counties / 150 water sites | 25,000 | **\$3.9M** | \$220M–\$320M | 90 days |
| **Tier 3 — Dense / Anchor** *(e.g., Maryland)* | 45 agencies / 24 jurisdictions / 250 water sites | 45,000 | **\$5.4M** | \$340M–\$480M | 90 days |
| **Tier 4 — Large / Mega** *(e.g., Texas)* | 90+ agencies / 254 counties / 600+ water sites | 120,000 | **\$12.8M** | \$850M–\$1.5B+ | 90–120 days |

---

## Section 3: Model RFP Technical Requirements (Copy-Paste Ready)

Procurement teams may insert the following mandatory clauses directly into an Emergency Resilience or Whole-of-State Cybersecurity RFP:

### 3.1 Mandatory Architectural & Cryptographic Clauses (`MUST` Requirements)
- **REQ-01 (Zero Legacy Modification):** The proposed solution **MUST** deploy strictly as a reverse proxy, identity-aware proxy, sidecar, or inline Layer-2/Layer-3 bridge. Solutions requiring source-code changes to COBOL mainframes, COTS vendor binaries, or PLC firmware will be disqualified.
- **REQ-02 (NIST Post-Quantum Cryptography):** Edge termination and inter-agency tunnels **MUST** support **TLS 1.3** with hybrid **`X25519MLKEM768` (NIST FIPS 203)** on Day 1, and envelope encryption **MUST** support **`ML-KEM-1024` + `AES-256-GCM`**. Audit ledger signatures **MUST** use quantum-resistant signatures (**NIST FIPS 204 `ML-DSA`**, **FIPS 205 `SLH-DSA`**, or **NIST SP 800-208** hash-based Merkle-WOTS+ with PKCS#11 HSM migration path).
- **REQ-03 (State-Owned Keys & Sovereign Audit):** All master cryptographic keys and immutable WORM audit logs **MUST** reside solely in state-owned infrastructure/HSMs. Vendor-exclusive key custody is prohibited.
- **REQ-04 (Action-Bound Payout Protection):** The thin layer **MUST** intercept sensitive state-changing HTTP routes (e.g., direct-deposit routing or claimant email changes) outside the legacy backend, enforce phishing-resistant FIDO2/Passkey step-up plus a configurable **24-hour cooling hold**, and emit an independent out-of-band citizen alert unsuppressible by legacy application code.
- **REQ-05 (Sub-Second Read-Volume Circuit Breaker):** The thin layer **MUST** enforce per-principal sliding-window read-volume thresholds on citizen/driver/court record routes and automatically quarantine anomalous authenticated sessions in **under 1 second**, preventing silent bulk exfiltration.
- **REQ-06 (Degraded Intake-Queue Continuity):** During a legacy backend or third-party SaaS vendor outage (e.g., payroll or ACA exchange), operators **MUST** be able to switch citizen portals into a Degraded Intake-Queue mode that continues accepting citizen filings sealed in **FIPS 203 `ML-KEM-1024`** envelopes with zero plaintext PII written to disk.
- **REQ-07 (Zero-Exposure OT Micro-Appliance):** For municipal water/wastewater facilities, the vendor **MUST** provide a ruggedized, centrally managed micro-appliance (target unit price **≤ \$1,500**) operating over outbound-only PQC tunnels (zero open inbound ports) with inline Modbus/DNP3 write-safety enforcement.

---

## Section 4: Live Acceptance Test Suite (Pass / Fail Gate Prior to Payment)

Before final milestone acceptance, the winning bidder must pass **all 7 live red-team verification tests** (mirroring the verified CivicMantle Go 1.24 reference suite):

| Test ID | Live Red-Team Scenario | Mandatory Pass Criteria |
| :---: | :--- | :--- |
| **AT-01** | **Classical-Only TLS Downgrade Attempt** | Connection restricted to `X25519` / `P-256` without `ML-KEM-768` is **rejected at TLS 1.3 handshake**; `X25519MLKEM768` succeeds and exposes live `/qsb/cbom`. |
| **AT-02** | **Legacy Admin / Zero-Day URI Probe** | Request to `/admin/*` or path traversal (`..`) receives HTTP `403` at Plane 3; **0 packets** reach legacy backend socket. |
| **AT-03** | **Simulated Dec 2026 AI Direct-Deposit Hijack** | Authenticated `POST /api/bank-account` without FIDO2 step-up is held (`24h cooling hold`), legacy DB records **0 mutations**, and independent out-of-band citizen alert fires. |
| **AT-04** | **Stolen Police Credential on Personal Device** | Valid law-enforcement login lacking managed FIDO2 device attestation receives HTTP `403` before reaching legacy driver DB. |
| **AT-05** | **Silent Bulk Scraping Attack** | Authenticated managed session exceeding read threshold is **auto-quarantined in < 1 second**; subsequent requests from same identity are immediately blocked. |
| **AT-06** | **Vendor / Mainframe Disconnect Failover** | Disconnecting the legacy backend while flipping `degraded_queue: true` preserves citizen claim intake; disk inspection confirms **0 plaintext PII** and valid `ML-KEM-1024` decapsulation replay. |
| **AT-07** | **15-Minute Forensic Scope Audit** | Running the standalone ledger verifier cryptographically validates 100% of SHA3-256 chain links and PQ signatures and prints the **exact list of record IDs** accessed by the test attacker in **< 60 seconds**. |

---

## Section 5: 100-Point RFP Evaluation Rubric

| Evaluation Criterion | Weight | Scoring Focus |
| :--- | :---: | :--- |
| **Live Acceptance Test Proof (AT-01 through AT-07)** | **35 pts** | Demonstrated working thin-layer code/appliance against an unmodified legacy target (no slideware). |
| **Open Standards, Crypto-Agility & Zero Lock-In** | **25 pts** | Native NIST FIPS 203/204/205 compliance, state-owned HSM keys, zero per-seat county/water licensing fees. |
| **90-Day NSPM-19 Deployment Velocity** | **20 pts** | Credible 30-day inventory/CBOM + 60-day active shield + 90-day county/water rollout schedule. |
| **3-Year Total Cost of Ownership (TCO)** | **20 pts** | Fixed whole-of-state pricing, ≤ \$1,500 OT micro-appliance BOM, transparent support ceiling. |

---

## Section 6: Draft Legislative Fiscal Note & Funding Authority Summary

- **Requested Appropriation (Benchmark State — Maryland):** **\$5.43M over 3 fiscal years** (Year 1: **\$3.45M** capital & 90-day rollout; Years 2–3: **\$0.99M/yr** SOC operations & 50-state threat bus).
- **Recommended Multi-Source Funding Blend (Zero Reliance on Rescinded Federal DOL Grants):**
  1. **\$2.50M** — Governor's Emergency Cybersecurity & Continuity Reserve (authorized under cyber emergency proclamation).
  2. **\$1.80M** — UI Trust Fund Integrity & Fraud-Prevention Offset (self-funded by preventing automated benefit diversion).
  3. **\$0.30M** — Drinking Water / Clean Water State Revolving Fund (DWSRF/CWSRF) for the 250 municipal water OT micro-appliances.
  4. **\$0.83M** — Whole-of-State Shared IT Modernization Operating Allocation (Years 2–3 sustainment).
- **Statutory Compliance Dividend:** Delivers full documentation for **White House NSPM-19** compensating controls within 90 days, protecting federal grant eligibility across state agencies and water districts.
