# CivicMantle (QSB) — Domain Deployment Topologies & NSPM-19 Compensating Controls Package

**Brand:** **CivicMantle (QSB)** — *Wrap the Legacy. Seal the Future.*  
**Regulatory Alignment:** White House **NSPM-19** (Dec 11, 2026), **NIST FIPS 203 / 204 / 205**, **NIST SP 800-82 Rev. 3** (OT), **NIST SP 800-63B** (AAL3), **IEC 62443**.

---

## Purpose of This Package

Under **NSPM-19**, federal agencies—and by rapidly cascading grant conditions, state and local partners—must:
1. Build a **continuously maintained inventory** of every internet-facing IT and OT system (**30-day window**).
2. **Remove non-essential internet exposure**, remediate vulnerabilities where feasible, and **document formal compensating controls** where legacy remediation is infeasible (**90-day window**).

This document provides drop-in **CivicMantle (QSB)** thin-layer topologies and NSPM-19 compensating-controls mappings for the **three highest-risk U.S. state system classes** struck in 2026.

---

## Domain 1: COBOL / Legacy Unemployment Insurance (UI) & Federal SSA Links

### 1.1 Threat Context (December 2026 Wave)
- **Attack Pattern:** AI-driven/agentic frameworks struck **17+ to 30+ state UI systems** (Maryland BEACON, Kansas, Missouri, Texas, New Jersey, Pennsylvania, Wisconsin, Wyoming), mass-filing fraudulent claims, hijacking direct-deposit accounts, silencing alerts, and forcing the **Social Security Administration (SSA)** on Dec 13, 2026 to cut off automated connections nationwide.
- **Legacy Constraint:** Core benefits engines run on decades-old COBOL/CICS mainframes or rigid COTS web portals that cannot natively enforce FIDO2 step-up, anti-agentic behavioral analysis, or FIPS 203 PQC TLS.

### 1.2 CivicMantle Thin-Layer Topology

```mermaid
flowchart LR
    CIT["Citizens & Claimants"] --> EDGE["CivicMantle Edge Node\nHybrid X25519MLKEM768 TLS 1.3\nAnti-Agentic + FIDO2 Step-Up"]
    EDGE -->|"Normal Path"| VLAN["Isolated Private VLAN\nNo Public IP"]
    VLAN --> UI["Legacy COBOL / COTS\nUI Portal (Unmodified)"]
    EDGE -->|"Vendor/Legacy Quarantined"| QUEUE["FIPS 203 ML-KEM-1024\nEncrypted Intake Queue"]
    EDGE -->|"Direct-Deposit Mutation"| OOB["Out-of-Band Citizen Alert\n+ 24h Cooling Hold"]
    UI <-->|"Private Loopback"| MESH["CivicMantle Inter-Agency Mesh\nPer-State PQC mTLS Tunnel"]
    MESH <-->|"Isolated Tenant Cert"| SSA["Federal SSA / DOL\nVerification Gateway"]
    EDGE -.-> AUDIT["Plane 4 WORM Ledger\nPQ-Signed Read & Write Logs"]
```

### 1.3 Specific Compensating Controls (Zero Legacy Code Changes)
- **Stops SSA Nationwide Cutoffs:** Every state connects to SSA over a dedicated **per-state PQC mTLS / WireGuard+ML-KEM tunnel** with strict egress rate-limiting and anomaly circuit breakers. If State A experiences an intrusion, only State A's tunnel certificate is paused—the remaining 49 states continue processing claims uninterrupted.
- **Stops Direct-Deposit Hijacking:** Plane 2 inspects POST payloads on bank-routing/email routes, strips legacy auto-commit behavior, injects a **FIDO2 Passkey / Login.gov step-up + 24-hour cooling hold**, and fires an **independent SMS/email/postal alert** from the CivicMantle plane (impossible for compromised legacy code to suppress).
- **Eliminates Total Blackouts:** If the COBOL mainframe or shared COTS vendor must be isolated for forensics, operators flip a single Plane 3 policy switch (`degraded_queue: true`). Citizens keep filing claims; CivicMantle seals every payload in a **NIST FIPS 203 ML-KEM-1024 + AES-256-GCM** envelope for clean replay once the backend returns.

---

## Domain 2: State Courts, E-Filing & Third-Party Discovery Portals

### 2.1 Threat Context (2026 Incidents)
- **Attack Pattern:** **Rhode Island Judiciary** (Dec 27, 2026) knocked offline (website, email, public portal, e-filing), forcing courts back onto **paper**. **Los Angeles City Attorney's Office** (Apr 2026) lost **7.7 TB / 337,000 files** (LAPD personnel, witness identities, medical records) through an unprotected third-party discovery-transfer portal.
- **Legacy Constraint:** Court case-management systems (CMS) and third-party discovery portals rely solely on front-end perimeter authentication; once bypassed or misconfigured, entire document repositories can be scraped silently.

### 2.2 CivicMantle Thin-Layer Topology

```mermaid
flowchart TB
    ATTY["Attorneys, Judges & Clerks"] --> IAP["CivicMantle Identity-Aware Proxy\nHybrid ML-KEM TLS 1.3 + Mandatory FIDO2/Passkey"]
    PUB["Public Docket Viewers"] --> IAP
    IAP --> ABAC["Inline Document ABAC & Watermark Filter\nPer-File Classification (Public / Sealed / Juvenile)"]
    ABAC --> CB["Plane 4 Read-Volume Circuit Breaker\nAuto-Freeze on Bulk Scraping (<1s)"]
    CB -->|"Allowed Read"| CMS["Isolated Legacy Court CMS\n& Discovery Storage (Private VLAN)"]
    ABAC -->|"Sealed / Discovery Docs"| VAULT["FIPS 203 ML-KEM-1024 Envelope\n+ Dynamic Recipient Watermark"]
    CB -.-> LEDGER["PQ-Signed Chain-of-Custody\n& Forensic Scope Ledger"]
```

### 2.3 Specific Compensating Controls
- **Ends "All-or-Nothing" Discovery Dumps:** CivicMantle sits in front of third-party discovery/file-transfer portals and evaluates **Attribute-Based Access Control (ABAC)** on every file read (case ID, bar-number claim, sealed-record tag). Unauthenticated or cross-case downloads are dropped before touching storage.
- **Stops Silent Multi-Terabyte Exfiltration:** Plane 4 tracks sliding-window download volume per attorney/clerk identity. An account that normally pulls 15 PDFs/hour but suddenly enumerates 500 files is **frozen in under 1 second**, with an exact PQ-signed manifest of the few files accessed prior to cutoff.
- **Continuity Without Paper Fallbacks:** If court email or public CMS goes into incident response, CivicMantle keeps **emergency e-filing intake online** via the FIPS 203 encrypted staging vault with cryptographic timestamp receipts (PQ-signed filing timestamps admissible as chain-of-custody proof).

---

## Domain 3: Municipal Water / Wastewater OT & PLCs

### 3.1 Threat Context (Summer 2026 Wave)
- **Attack Pattern:** Suspected Iran-backed actors targeted **water and wastewater OT systems across 12+ states** (Michigan, Minnesota, South Dakota, California, etc.; FBI alert July 30, 2026), exploiting **internet-facing PLCs and HMIs** with default credentials and unencrypted industrial protocols (Modbus TCP, DNP3).
- **Legacy Constraint:** Water pumps, valves, and chemical-dosing PLCs have 15–25 year operational lifecycles, tiny CPUs, zero TLS/PQC support, and are operated by rural utilities with tiny IT budgets.

### 3.2 CivicMantle Ruggedized OT Micro-Appliance Topology

```mermaid
flowchart LR
    ENG["Remote Plant Operator / Vendor"] -->|"FIDO2 + PQC WireGuard\n(ML-KEM-768 Tunnel)"| SOC["Whole-of-State SOC\nCivicMantle Jump Broker"]
    SOC -->|"Outbound-Only PQC Tunnel\n(Zero Inbound Ports Open)"| MICRO["CivicMantle OT Micro-Appliance\n(\$1,200 Ruggedized Fanless Box)\nModbus/DNP3 Safety Invariants"]
    MICRO -->|"Air-Gapped Local Ethernet\nDefault-Deny nftables"| PLC["Legacy Water PLC / HMI\n(Zero Internet Exposure)"]
    MICRO -.->|"One-Way Signed Telemetry"| SOC
```

### 3.3 Specific Compensating Controls
- **Zero Internet Exposure (NSPM-19 Direct Compliance):** The PLC/HMI public IP and router port-forwards are deleted immediately. The **\$1,200 CivicMantle OT Micro-Appliance** establishes an **outbound-only PQC WireGuard (ML-KEM-768)** tunnel to the state SOC jump broker—meaning external Shodan/AI scanners see **zero open ports**.
- **Physical Safety Invariant Enforcement:** The inline micro-appliance parses **Modbus TCP / DNP3** frames at wire speed and enforces operator-defined physical guardrails (e.g., *deny all coil/register writes to chlorine dosing or pressure limits outside a FIDO2-approved maintenance window*; *block firmware uploads unless physical local key-switch is engaged*).
- **Zero Maintenance Burden on Rural Towns:** Managed centrally by the **Whole-of-State SOC Control Plane** (Plane 5)—automatically receiving virtual patches and PQC cipher updates without requiring a local cybersecurity engineer at every rural water district.

---

## Appendix: NSPM-19 Compensating Controls Attestation Template

State CIOs/CISOs can attach this completed table directly to **NSPM-19 30-day inventory** and **90-day remediation-or-compensating-controls** submissions:

| System ID & Agency | Legacy Platform & Why Native Patching Is Infeasible | Internet Exposure Removed? | CivicMantle (QSB) Compensating Controls Deployed | PQC Readiness (FIPS 203/204/205) | Forensic Scoping SLA |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **UI-001** (Dept. of Labor) | COBOL/CICS + Legacy Web Portal (5-yr rewrite timeline) | Yes — moved to Private VLAN behind QSB Edge | Plane 1 PQC Edge; Plane 2 FIDO2 Step-Up + 24h Cooling Hold + Anti-Agentic Shield; Plane 3 Positive URI Allow-List + Degraded Queue; Plane 4 Read Breaker | **Live:** Hybrid `X25519MLKEM768` TLS 1.3 + `ML-KEM-1024` Queue + PQ Audit Signatures | **< 15 minutes** (PQ-signed per-record ledger) |
| **CRT-004** (State Judiciary) | Legacy E-Filing & 3rd-Party Discovery Portal | Yes — origin restricted to QSB IAP | Plane 2 Mandatory FIDO2; Plane 3 ABAC File Proxy + Degraded Filing Vault; Plane 4 Bulk-Download Circuit Breaker | **Live:** Hybrid `X25519MLKEM768` + `ML-KEM-1024` Sealed Filings + PQ Audit | **< 15 minutes** (Exact file-read manifest) |
| **DMV-002** (Highway Safety) | Legacy Law Enforcement Driver DB (DAVID-class) | Yes — IAP-only ingress | Plane 2 Hardware FIDO2 + Managed-Device Attestation (blocks personal devices); Plane 4 Per-Officer Query Velocity Breaker | **Live:** Hybrid `X25519MLKEM768` mTLS + PQ-Signed Query Ledger | **< 15 minutes** (Exact driver-record list) |
| **WTR-019** (Municipal Water) | 2011 Modbus TCP PLC / HMI (EOL firmware, 20-yr lifecycle) | Yes — 100% public IPs & port forwards deleted | Ruggedized CivicMantle OT Micro-Appliance; Outbound-only PQC WireGuard; Modbus/DNP3 Safety-Invariant Write Lock | **Live:** PQC WireGuard (ML-KEM-768) + PQ-Signed Telemetry | **Real-time** (Inline ICS command log) |
