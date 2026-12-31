# CivicMantle (QSB) — Brand Identity, Executive Funding & Procurement Package

![CivicMantle (QSB) — Quantum Security Blanket Official Emblem](assets/civicmantle_dark_emblem.jpg)

---

## Part 1: Brand Identity System

- **Brand Name:** **CivicMantle**
- **Program Callsign / Technical Short Name:** **QSB** (*Quantum Security Blanket*)
- **Primary Tagline:** *"Wrap the Legacy. Seal the Future."*
- **Executive Descriptor:** *"Zero-Touch Post-Quantum & Anti-Agentic Thin-Layer Defense for Public Infrastructure."*
- **Brand Story & Symbolism:** A *mantle* is a protective cloak draped cleanly over vital, enduring foundations—echoing our core architectural promise: states do **not** need to demolish 30-year-old civic systems to protect citizens from 2026's AI-driven cyberattacks and tomorrow's quantum decryption threats. The emblem depicts a luminous **quantum-lattice mantle** sheltering three **neoclassical statehouse columns**, crowned by a **civic-gold lattice diamond** inside a sovereign institutional shield.
- **Visual Identity Palette:**
  - **Sovereign Navy (`#0A1628`):** Institutional authority, stability, public trust.
  - **Quantum Cyan (`#00D4FF`):** Post-quantum cryptographic layer (`FIPS 203/204/205`) and live telemetry.
  - **Civic Gold (`#D4AF37`):** Constitutional permanence, executive assurance, sovereign control.
  - **Marble White (`#F8FAFC`):** Legacy public institutions preserved intact underneath.

---

## Part 2: Executive ROI — CivicMantle (QSB) vs. Traditional Rip-and-Replace

Following the December 2026 cyber emergencies in **Maryland, Missouri, Kansas, and Wyoming**—and the rescission of over **\$1B in federal UI IT modernization grants**—state legislatures face an immediate fiscal reality: **legacy replacement takes 5–8 years and \$150M–\$500M+ per state, while AI-driven attacks are hitting systems this week.**

### Whole-of-State 3-Year Cost Comparison (Mid-Sized State: 25 Agencies, 40 Counties, 150 Water Utilities)

| Dimension | Traditional Legacy Rip-and-Replace | **CivicMantle (QSB) Thin-Layer Blanket** | Net Advantage |
| :--- | :--- | :--- | :--- |
| **Time to Operational Protection** | 36–96 months | **30–90 days** (NSPM-19 compliant) | **95% faster risk reduction** |
| **3-Year Capital & Deployment Cost** | **\$180M – \$450M+** | **\$4.2M – \$8.8M** (Whole-of-State) | **~97% lower upfront cost** |
| **Legacy Code Rewrites Required** | Full COBOL / COTS / PLC overhaul | **Zero (0 lines of legacy code changed)** | Eliminates multi-year project failure risk |
| **Stops Dec 2026 AI Fraud & Scraping** | Only after multi-year rebuild finishes | **Day 30** (Plane 2 + Plane 4 inline) | Immediate fraud & outage savings |
| **Post-Quantum (FIPS 203/204/205) Ready** | Fragmented per-vendor timelines | **Day 60** (Centralized crypto-agility) | Stops Harvest Now, Decrypt Later today |
| **Single-Breach Cost Avoided** | N/A during multi-year build | **\$15M – \$60M+** per major UI/court/payroll event | **Payback in < 1 averted emergency** |

---

## Part 3: Transparent Whole-of-State Bill of Materials (BOM)

Engineered around **open-standards, commodity hardware, and zero-dependency software** so states never trade one vendor monoculture (CGI/Vimo) for another:

### 3.1 Central State Data Center & Cloud Edge (Planes 1–5)

| Line Item | Spec / Open-Standards Stack | Qty (Typical State) | Unit Cost | Extended Cost |
| :--- | :--- | :---: | ---: | ---: |
| **QSB Edge & Mesh Nodes (HA Pairs)** | Dual-socket Linux servers or cloud VMs running Envoy/Go-QSB + OpenSSL 3.5+ (`X25519MLKEM768`) + OPA | 16 nodes (8 HA pairs) | \$14,000 | \$224,000 |
| **FIPS 140-3 HSM Cluster (PQC-Ready)** | Network HSMs for `ML-KEM-1024` KEKs & `ML-DSA / SLH-DSA` audit root keys | 4 HSMs (2 geo-pairs) | \$45,000 | \$180,000 |
| **WORM Immutable Audit & SIEM Storage** | Object-lock immutable storage (3-year retention for PQ-signed read/write logs) | 120 TB usable | \$800/TB | \$96,000 |
| **FIDO2 Hardware Security Keys** | Phishing-resistant passkey tokens for state staff, judges, clerks & police (DAVID-class) | 25,000 keys | \$28 | \$700,000 |
| **Whole-of-State Control Plane & Engineering** | Open-source QSB fleet orchestration, CBOM telemetry, 90-day integration & runbooks | 1 deployment | \$1,650,000 | \$1,650,000 |
| **Subtotal — State Core & Agencies** | | | | **\$2,850,000** |

### 3.2 Municipal Water / Wastewater OT Micro-Appliance BOM (Per Utility Site)

| Component | Specification | Unit Cost |
| :--- | :--- | ---: |
| **Ruggedized Fanless Industrial IPC** | Dual-NIC Intel/ARM fanless DIN-rail chassis, extended temp (-20°C to 60°C), TPM 2.0 | \$780 |
| **Hardware Bypass / Watchdog NIC** | Fail-safe or fail-closed selectable relay (configured per water safety engineering policy) | \$140 |
| **Cellular / Out-of-Band Telemetry Modem** | Isolated LTE/5G failover uplink for PQ-signed SOC alerts | \$180 |
| **Hardened QSB-OT Firmware Image** | Read-only Linux + `nftables` + PQC WireGuard (`ML-KEM-768`) + Modbus/DNP3 safety broker | \$0 (Open Standards) |
| **Pre-Staging, Provisioning & Shipping** | Central state SOC zero-touch imaging & drop-ship | \$100 |
| **Total Per Municipal Water/OT Site** | **150 sites statewide = \$180,000 total** | **\$1,200 / site** |

---

## Part 4: Anti-Lock-In Procurement Guardrails & Legislative Funding Strategy

### 4.1 Mandatory RFP / Procurement Guardrails
To prevent repeating the shared-vendor monoculture failures of 2026, state procurement officers should mandate five non-negotiable clauses in any thin-layer blanket acquisition:
1. **Open-Standards Cryptographic Agility:** Must support **NIST FIPS 203 (`X25519MLKEM768`, `ML-KEM-1024`)**, **FIPS 204 (`ML-DSA`)**, and **FIPS 205 (`SLH-DSA`)** via standard TLS 1.3 / PKCS#11 interfaces—no proprietary "quantum-inspired" black-box ciphers.
2. **State-Owned Keys & Audit Ledger:** All root KEKs, signing keys, and WORM audit logs reside in **state-owned HSMs/storage**, never solely inside a SaaS vendor's tenant.
3. **Zero Legacy Modification Guarantee:** Vendor/integrator must prove deployment via reverse proxy, sidecar, or inline bridge without altering COBOL, COTS, or PLC firmware.
4. **Mandatory Degraded-Mode Continuity:** Must pass a live failover acceptance test proving citizen intake continues into a FIPS 203 encrypted queue while the backend or third-party vendor (payroll/ACA) is disconnected.
5. **No Per-Seat Ransom Pricing:** Licensing (if commercial support is procured) must be fixed whole-of-state / per-enclave so counties, courts, and rural water utilities join at **\$0 marginal license cost**.

### 4.2 Grant-Resilient Financing Pathways (Post-2025 Federal Cut Reality)
With federal DOL unemployment grants and MS-ISAC operational funding curtailed, states can fund CivicMantle (QSB) in 90 days through four durable mechanisms:
1. **Emergency Cyber Reserve & National Guard Joint Authorization:** Governors' cyber emergency proclamations (modeled on MD, MO, KS, WY in Dec 2026) unlock rapid-procurement emergency IT resilience funds for the 90-day pilot.
2. **State Fraud-Recovery Offset (Self-Funding UI Blanket):** Stopping even a single multi-week wave of AI-driven fraudulent unemployment disbursements typically preserves **\$10M–\$50M+** in state UI trust funds—paying for the entire whole-of-state blanket 3x–10x over in Year 1.
3. **Clean Water / Drinking Water State Revolving Fund (CWSRF / DWSRF):** Municipal water utilities can finance the **\$1,200/site** CivicMantle OT micro-appliances directly under existing EPA/state water infrastructure resilience revolving funds.
4. **Multi-State Compact Shared-Services Pool:** Participating states co-fund the open-source **Plane 5 Federated Threat Bus** (replacing lost federal MS-ISAC distribution) at roughly **\$150K–\$250K per state/year**—creating a sovereign, sustainable 50-state cyber defense cooperative.
