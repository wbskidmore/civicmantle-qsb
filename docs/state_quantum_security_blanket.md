# U.S. State System Cyberattack Review & Thin-Layer "Quantum Security Blanket" Architecture

**Prepared:** December 31, 2026  
**Scope:** Threat review of actively targeted U.S. state and local government systems (2025–2026) and a non-invasive, zero-code-change overlay architecture ("Quantum Security Blanket") engineered to wrap aging state IT/OT infrastructure against both **active AI-accelerated intrusions** and **future quantum ("Harvest Now, Decrypt Later") threats**.

---

## Executive Summary

In late 2026, U.S. state government infrastructure entered an acute crisis. An unprecedented wave of **AI-assisted cyberattacks in December 2026** struck systems across **30+ states**, knocking state unemployment portals, payroll/ERP platforms, Affordable Care Act (ACA) health insurance marketplaces, and judicial e-filing systems offline. Four states (**Maryland, Missouri, Kansas, and Wyoming**) declared cybersecurity states of emergency in December alone, **Virginia** mobilized National Guard cyber teams after eight state systems were breached, and the **Social Security Administration (SSA)** severed automated data links with state unemployment agencies nationwide to contain lateral spread.

These incidents sit atop a broader 2026 baseline that included **187 government ransomware attacks in H1 2026** (up from 165 in H2 2025), summer 2026 attacks against **water/wastewater OT systems across 12+ states**, credential-hijacking breaches of state law-enforcement driver databases, and multi-terabyte exfiltrations from third-party document portals—all occurring while states absorbed federal grant rescissions (over \$1B in unemployment IT modernization grants terminated in 2025), reduced CISA staffing, and the defunding of federal MS-ISAC operations.

> [!IMPORTANT]
> **Why "Rip-and-Replace" Fails:** State core systems (COBOL mainframes, decades-old Java/.NET portals, COTS vendor suites, and exposed PLCs) take 5–10 years and hundreds of millions of dollars to modernize—time and funding states do not have. Under **White House NSPM-19 (Dec 11, 2026)**, agencies face urgent timelines to inventory internet-facing systems, remove unnecessary exposure, and deploy **compensating controls** where legacy remediation is infeasible.

The solution is a **Thin-Layer "Quantum Security Blanket"**: a lightweight, cryptographically agile, zero-trust overlay deployed *around and in front of* legacy state systems with **zero modifications to legacy application code**. It combines:
1. **Immediate defense against 2026's real attack vectors** (AI-driven automated fraud, direct-deposit hijacking, stolen credentials, vendor monoculture contagion, bulk data scraping, and exposed OT/PLCs).
2. **Post-Quantum Cryptography (PQC) built on NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA)** to immediately shut down **Harvest Now, Decrypt Later (HNDL)** espionage against state data (SSNs, health, tax, court, and biometric records) that must remain confidential for 30–70+ years.

---

## Part 1: Review of State Systems Actively Being Hacked (2026 Landscape)

### 1.1 Taxonomy of Targeted State Systems

| State System Class | Notable 2026 Incidents & Affected States | Primary Attack Vector & Adversary Pattern | Impact & Legacy Failure Mode |
| :--- | :--- | :--- | :--- |
| **Unemployment Insurance (UI) & Benefits Portals** | **17+ to 30+ states** (Dec 2026), incl. **MD** (BEACON), **KS, MO, WY, TX, NJ, PA, WI**; cyber emergencies in **MD, MO, KS, WY**; **SSA** cut state data links Dec 13. | **AI-driven / agentic automation** mass-filing fraudulent claims (including deceased identities), altering direct-deposit bank accounts & emails, and suppressing system alerts. | **Kansas** exposed SSNs & bank details back to July 2018. Legacy portals lack phishing-resistant MFA, cryptographic step-up on payout changes, and anti-agentic velocity gates. |
| **State Payroll, Accounting & Financial ERP** | **AZ, CO (CORE), IL, IA, MI, WY** via shared vendor **CGI**; **AK** state payment/HR/procurement outage (Dec 2026). | **Third-party / shared COTS vendor compromise** forcing simultaneous multi-state shutdowns to contain blast radius. | Delayed vendor payments and paychecks (**AZ** forced to re-run prior-cycle payroll). Monocultural vendor dependencies lack isolated per-state enforcement proxies and graceful degraded modes. |
| **State ACA Health Insurance Marketplaces** | **9 states** (Dec 10–14, 2026): **GA, IL, MN, NV, NJ, NM, OR, PA, VA** via vendor **Vimo (formerly GetInsured)**. | Suspected cyberattack against shared SaaS/exchange platform timed directly ahead of the Dec 15 open-enrollment deadline. | Multi-day outages during peak enrollment, forcing deadline extensions. Shared multi-tenant front-ends expose citizen health/income PII without state-controlled cryptographic boundaries. |
| **State Courts & Judicial Systems** | **Rhode Island Judiciary** (Dec 27, 2026)—website, email, public portal, and e-filing offline; **LA City Attorney** (Apr 2026—7.7 TB / 337k files). | Intrusion into public-facing e-filing/email infrastructure; unprotected third-party discovery-transfer portals with no data-level access controls. | Courts forced back onto **paper operations**; exposure of sealed witness, personnel, and medical files. Front-end perimeter failure exposes entire document repositories. |
| **DMV & Law Enforcement Driver Databases** | **Florida DHSMV (DAVID)** (disclosed Sep 2026; ShinyHunters claimed >200k records); **Virginia** (8 state systems breached, Dec 2026). | **Valid/borrowed credentials** (e.g., municipal police user login stored on a personal device) used to query and bulk-extract citizen records. | Silent bulk exfiltration without ransomware encryption. Legacy databases trust any authenticated session and lack per-query behavioral rate-limiting or device attestation. |
| **Water, Wastewater & Municipal OT/SCADA** | **12+ states** (July–Aug 2026), incl. **MI, MN, SD, CA** (FBI alert July 30, 2026; suspected Iran-backed actors). | Direct exploitation of **internet-facing PLCs and HMIs** using default credentials, unencrypted industrial protocols (Modbus/DNP3), and unpatched firmware. | Physical operational disruptions to municipal drinking water and wastewater treatment. OT hardware often has 15–25 year lifecycles and cannot run modern TLS or endpoint agents. |
| **County/Municipal IT & Shared File Portals** | **187 government ransomware attacks in H1 2026**; e.g., **City of Suffolk, VA** (157,725 notified), **Kootenai County, ID** (SSNs, driver's licenses, medical, fingerprints). | Ransomware + silent data exfiltration via VPN appliance flaws, legacy SMB/SharePoint shares, and unmonitored file reads. | **The Scoping Gap:** Legacy systems lack immutable per-read audit trails, forcing agencies to notify every potentially reachable resident and spend months reconstructing breaches. |

### 1.2 Seven Systemic Root Causes Across All Breached State Systems

1. **Unpatchable Legacy Foundations:** Core systems rely on COBOL/mainframe backends, EOL Windows/Linux servers, older OpenSSL stacks (< 3.5), or OT controllers that cannot natively support modern MFA, TLS 1.3, or NIST PQC algorithms.
2. **AI-Speed Exploitation vs. Human-Speed Defense:** CISA confirmed in December 2026 that agentic AI frameworks allow even mid-tier criminal actors to probe, chain exploits, and execute thousands of account takeovers simultaneously—outpacing manual SOC triage.
3. **Authentication = Blanket Trust:** Once an attacker steals a valid credential (Florida DAVID) or hijacks a claimant session (December UI wave), legacy backends allow unrestricted bulk reads or silent bank-account swaps with no secondary verification.
4. **Shared Vendor Monocultures:** A single vulnerability at CGI or Vimo simultaneously takes down 6–9 states because states lack an independent sovereign security boundary between users, federal agencies, and third-party vendor stacks.
5. **Silent Exfiltration & The Forensic Scoping Blind Spot:** 2026's most damaging breaches involved **reading and copying data without encryption**. Backups do not stop data theft, and missing per-record read logs make breach scoping impossible.
6. **Harvest Now, Decrypt Later (HNDL) Quantum Exposure:** State systems hold the highest-longevity PII in existence—SSNs, birth/death records, Medicaid histories, tax filings, juvenile court records, and biometric fingerprints. Nation-state adversaries (e.g., Salt Typhoon telecom infiltrations) are capturing classical RSA/ECDH-encrypted traffic today to decrypt once cryptanalytically relevant quantum computers (CRQCs) mature.
7. **Resource & Grant Collapse:** With federal UI modernization grants cut, CISA capacity reduced, and MS-ISAC federal funding canceled, any viable defense must be **open-standards, lightweight, low-cost, and centrally operable** under a "whole-of-state" model.

---

## Part 2: The Thin-Layer "Quantum Security Blanket" Architecture

### 2.1 Core Design Philosophy

> [!TIP]
> **The Golden Rule of the Blanket:** *Never ask a 30-year-old mainframe, a budget-constrained county PLC, or a rigid COTS portal to become quantum-safe or zero-trust on its own. Instead, seal it inside a private, non-routable enclave and wrap every ingress, egress, identity, and data path in a thin, cryptographically agile security blanket.*

The **Quantum Security Blanket (QSB)** is a **software-defined, zero-touch overlay** deployed as a lightweight reverse proxy, sidecar, or inline bump-in-the-wire appliance in front of legacy state systems.

- **Zero Legacy Code Changes:** Legacy apps remain untouched on isolated, non-internet-routable VLANs or loopback interfaces.
- **Dual-Horizon Defense:** Neutralizes **2026 threats** (AI bots, credential stuffing, payout tampering, bulk exfiltration, exposed PLCs) *on Day 1*, while delivering **NIST FIPS 203/204/205 post-quantum resilience** simultaneously.
- **Crypto-Agile by Design:** All cryptographic primitives live in the thin layer (not inside legacy apps), allowing statewide algorithm swaps (e.g., ML-KEM-768 → ML-KEM-1024 or future NIST Round-4 standards) via a single policy push.

### 2.2 High-Level Reference Architecture

```mermaid
flowchart TB
    subgraph External["Untrusted Zone (Citizens, Staff, Vendors, Federal Links)"]
        CIT["Citizens & Claimants"]
        EMP["State Employees & Police"]
        FED["Federal Agencies (SSA, IRS, CMS)"]
        VEND["Third-Party Vendors (CGI, Vimo, SaaS)"]
    end

    subgraph Blanket["THIN-LAYER QUANTUM SECURITY BLANKET (Zero-Touch Overlay)"]
        direction TB
        P1["Plane 1: PQC Cryptographic Edge & Mesh\nHybrid X25519MLKEM768 (FIPS 203) | PQC mTLS/WireGuard | Middlebox Absorber"]
        P2["Plane 2: Identity & Anti-Agentic Shield\nFIDO2/Passkey MFA | Action-Bound Step-Up | Behavioral Bot/AI Throttling"]
        P3["Plane 3: Virtual Patching & Protocol Cloaking\nZero Internet Exposure | Strict API/URI Allow-List | OT/PLC Protocol Broker"]
        P4["Plane 4: Inline Data Guard & PQC Audit\nRead-Volume Circuit Breaker | PII Tokenization | ML-DSA (FIPS 204) Signed Logs"]
        P5["Plane 5: Whole-of-State Control Plane\nCrypto-Agility Policy Push | Per-Agency Kill Switches | Federated Threat Intel"]
    end

    subgraph Legacy["Isolated Legacy Enclave (Zero Direct Internet Access | Private VLANs)"]
        UI["COBOL / Legacy UI Portal"]
        ERP["State Payroll / ERP"]
        CRT["Courts & E-Filing / Docs"]
        DMV["DMV / Law Enforcement DB"]
        OT["Water / SCADA PLCs"]
    end

    CIT --> P1
    EMP --> P1
    FED <--> P1
    VEND <--> P1

    P1 --> P2 --> P3 --> P4
    P5 -. "Policy, Keys & Telemetry" .-> P1
    P5 -. "Policy, Keys & Telemetry" .-> P2
    P5 -. "Policy, Keys & Telemetry" .-> P3
    P5 -. "Policy, Keys & Telemetry" .-> P4

    P4 --> UI
    P4 --> ERP
    P4 --> CRT
    P4 --> DMV
    P4 --> OT
```

---

### 2.3 Detailed Breakdown of the Five Thin-Layer Planes

#### Plane 1: Post-Quantum Cryptographic Edge & Inter-Agency Mesh
*Stops "Harvest Now, Decrypt Later" (HNDL) and protects inter-agency links (such as State UI ↔ SSA) without upgrading legacy TLS stacks.*

- **Hybrid Post-Quantum TLS 1.3 Termination:** The edge blanket terminates all public HTTPS traffic using **hybrid key encapsulation `X25519MLKEM768`** (NIST **FIPS 203** ML-KEM-768 combined with classical X25519, TLS codepoint `0x11EC`) plus symmetric **AES-256-GCM** and **SHA-384** (both Grover-resistant at 128-bit+ quantum security). Hybrid mode guarantees security never drops below classical TLS 1.3 even if a flaw were ever found in either primitive.
- **Legacy Middlebox Buffer (Critical Operational Fix):** Adding ML-KEM-768's 1,184-byte public key pushes a TLS 1.3 `ClientHello` past 1,400 bytes—splitting it across two TCP segments and causing legacy state DPI firewalls and load balancers to drop packets. Placing the QSB **in front of legacy firewalls/origins** absorbs the PQC handshake cleanly at the edge and speaks short-hop, physically/VLAN-isolated local connections to the legacy origin.
- **PQC-Wrapped Inter-Agency Tunnels (State ↔ Federal & State ↔ Vendor):** Instead of forcing the SSA to pull the plug on all 50 states during a breach, every state-to-federal and state-to-vendor link traverses a **PQC mTLS / WireGuard+ML-KEM tunnel** with per-state cryptographic identity certificates (transitioning to **FIPS 204 ML-DSA** as PKI chains stabilize). If one state's enclave shows anomalous behavior, only that tenant's tunnel token is quarantined—keeping the other 49 states online.
- **Quantum-Resistant Data-at-Rest Envelope:** For sensitive exports, backups, and document transfers, the blanket wraps ephemeral AES-256-GCM data encryption keys (DEKs) using **ML-KEM-1024** key encryption keys (KEKs) backed by FIPS 140-3 HSMs.

#### Plane 2: Identity, Action-Bound Step-Up & Anti-Agentic Shield
*Directly defeats the December 2026 AI-driven UI attacks and Florida DAVID-style credential theft.*

- **Externalized Phishing-Resistant Auth (Zero Legacy Changes):** The blanket intercepts login flows and enforces **FIDO2/WebAuthn (Passkeys / PIV / CAC)** for employees, contractors, and law-enforcement users—binding sessions to managed device posture so credentials copied onto a personal device (the Florida DAVID vector) are rejected before a single packet reaches the legacy database.
- **Transaction-Level Step-Up ("Action-Bound Signing"):** Legacy UI portals let any logged-in session alter a claimant's bank routing number or email address. The blanket inspects HTTP POST/PUT payloads on sensitive routes (e.g., `/change-direct-deposit`, `/update-email`, `/batch-export`) and injects a **mandatory out-of-band step-up challenge + time-delayed cooling window** (e.g., 24-hour payout-change hold with dual-channel alert via SMS/mail/passkey) *outside* the legacy app—meaning even if an attacker silences legacy system notifications, the blanket still alerts the citizen.
- **Anti-Agentic Behavioral Gate:** Detects and throttles autonomous AI exploitation frameworks using protocol-level behavioral telemetry: request-cadence entropy, DOM/form interaction timing, cross-claimant correlation (e.g., sudden bursts of deceased-SSN lookups or identical browser/API fingerprints cycling through accounts), and cryptographic proof-of-work/attestation challenges before touching fragile legacy databases.

#### Plane 3: Virtual Patching, Protocol Cloaking & Zero-Exposure Wrapping
*Enforces NSPM-19 ("remove internet exposure / apply compensating controls") for unpatchable apps, document portals, and OT/PLCs.*

- **Darkening the Legacy Surface:** Every legacy server, database, file share, and water PLC is stripped of public IP addresses and moved to a default-deny private VLAN. The *only* reachable ingress is the QSB edge node.
- **Strict Positive-Security Allow-Listing (Virtual Patching):** Instead of relying solely on blocklist signatures that AI exploit frameworks evade, the blanket enforces a **positive schema** per legacy application—permitting only known URI paths, HTTP verbs, parameter types, and payload lengths. Zero-day exploits against legacy COTS endpoints (e.g., SharePoint, file-transfer tools, old Java Struts/Servlet portals) are dropped before they reach the vulnerable parser.
- **OT / Water PLC Zero-Trust Broker:** For municipal water/wastewater PLCs (hit in 12+ states in summer 2026), an ultra-thin industrial QSB appliance sits physically inline as a **unidirectional/allow-listed protocol broker**:
  - Terminates remote maintenance access over a **PQC Zero-Trust tunnel (ML-KEM + FIDO2)**—completely eliminating internet-facing PLCs/HMIs.
  - Inspects Modbus/DNP3/OPC-UA frames and enforces **physical safety invariants** (e.g., blocking unauthorized chemical-dosing setpoint changes or firmware writes outside approved maintenance windows).

#### Plane 4: Inline Data-Layer Telemetry, Read-Volume Circuit Breakers & PQC-Signed Immutable Audit
*Stops silent bulk exfiltration in sub-second time and eliminates the multi-month forensic "scoping gap."*

- **Sub-Second Read-Volume Circuit Breaker:** Because 2026 breaches mostly stole data *without* encrypting it, the blanket profiles normal read/query rates per user role and endpoint (e.g., a local police officer normally queries 5–20 driver records/hour, not 15,000 at 3:00 AM). When an authenticated session exceeds its dynamic behavioral threshold, the blanket **automatically freezes the session token and terminates the connection in <1 second**—stopping mass scraping mid-flight.
- **Inline PII Tokenization & Labeling:** Sensitive fields (SSNs, bank accounts, medical IDs) crossing third-party discovery or file-sharing portals are inspected and policy-gated at the blanket layer (Attribute-Based Access Control / ABAC), preventing a single misconfigured front end (like the LA City Attorney discovery portal) from dumping 7.7 TB of raw citizen files.
- **Tamper-Evident Post-Quantum Immutable Audit Ledger:** Every single read, query, download, and payout-mutation passing through the blanket is written to an append-only, WORM (Write-Once-Read-Many) log hash-chained and signed with **NIST FIPS 204 (ML-DSA)** and anchored periodically with **FIPS 205 (SLH-DSA)** stateless hash-based signatures for 30+ year legal/evidentiary verifiability.
  - *Outcome:* If a breach occurs, investigators execute a single query to know **exactly which records were accessed, by whom, and when**—turning a 4-month blind notification into a 15-minute forensic report.

#### Plane 5: Whole-of-State Sovereign Control Plane & Vendor Blast-Radius Containment
*Solves the funding shortage, MS-ISAC gap, and multi-state vendor monoculture risk.*

- **Vendor-Independent Circuit Breakers:** States place a lightweight QSB egress/ingress proxy *between* state data stores and third-party vendor platforms (CGI, Vimo, etc.). If a vendor suffers a breach, the state can switch to **degraded read-only / intake-queue mode** (accepting citizen claims into a clean, PQC-encrypted staging queue without letting the vendor touch core ledgers) rather than going completely dark or reverting courts to paper.
- **Whole-of-State Multi-Tenant Fleet:** Following the "whole-of-state" model championed by leading state CIOs, a single central state cyber team operates the QSB control plane—pushing virtual patches, updated PQC cipher policies, and blocked AI-agent IOCs across state agencies, courts, counties, and rural water utilities simultaneously.
- **Federated State-to-State Threat Bus:** Compensates for reduced federal MS-ISAC funding via an automated, PQC-signed STIX/TAXII feed where an AI-agent attack signature detected in Maryland or Kansas propagates as a blocking rule to all participating states' QSB nodes in **under 60 seconds**.

---

### 2.4 Request Flow Through the Blanket (Example: Preventing a Dec 2026 Unemployment Payout Hijack)

```mermaid
sequenceDiagram
    participant Attacker as AI Agent / Compromised Session
    participant P1 as Plane 1: PQC Edge (ML-KEM)
    participant P2 as Plane 2: Identity & Anti-Agentic Shield
    participant P4 as Plane 4: Circuit Breaker & ML-DSA Audit
    participant Legacy as Legacy COBOL / UI Backend (Private VLAN)

    Attacker->>P1: POST /update-bank-account (Automated burst)
    P1->>P2: Decrypt Hybrid X25519MLKEM768 TLS 1.3
    P2->>P2: Detect velocity anomaly + high-risk payout mutation
    P2->>Attacker: Enforce FIDO2 Step-Up + Out-of-Band Citizen Alert (24h hold)
    P2-->>P4: Log blocked mutation (Signed with FIPS 204 ML-DSA)
    Note over Legacy: Legacy backend never sees the malicious write
    P4-->>P2: Trigger federated IOC broadcast to peer state QSB nodes
```

---

## Part 3: System-by-System Overlay Matrix

Each class of vulnerable state system requires a tailored thin-layer profile using the **same underlying QSB building blocks**:

| Target Legacy System | Deployment Footprint | Priority Thin-Layer Controls Activated | Legacy Changes Required |
| :--- | :--- | :--- | :--- |
| **Unemployment & Benefits (COBOL / Legacy Web)** | Edge Reverse Proxy + Staging Queue | Hybrid ML-KEM TLS 1.3; anti-agentic rate/cadence shield; action-bound step-up & 24h hold on bank/email edits; PQC mTLS tunnel to SSA with per-state isolation. | **None** (origin moved to private VLAN). |
| **Payroll & Financial ERP (CGI / Shared Vendor)** | Dual-Boundary API Proxy (Citizen/Staff + Vendor Egress) | Strict schema allow-list; dual-custody cryptographic approval (ML-DSA) on batch ACH/disbursement files; isolated staging queue for vendor outage continuity. | **None** (vendor connects via QSB tunnel). |
| **ACA Health Exchanges (Vimo / SaaS)** | State-Owned Edge Gateway in Front of Vendor SaaS | Hybrid ML-KEM TLS 1.3; state-controlled WAF/anti-bot shield; PII tokenization & ML-DSA audit of all PHI/income queries; fallback static/queue intake during vendor downtime. | **DNS + origin IP restriction** to QSB only. |
| **Courts & E-Filing / Discovery Portals** | Reverse Proxy + Inline Document ABAC Proxy | Mandatory FIDO2/Passkey for attorneys/staff; per-document ABAC + watermarking; sub-second bulk-download circuit breaker; PQC envelope encryption on stored filings. | **None** (front-end sits behind QSB). |
| **DMV & Law Enforcement DBs (e.g., DAVID)** | Identity-Aware Proxy (IAP) + Query Firewall | Hardware-bound FIDO2 + managed-device attestation (blocks personal-device creds); per-officer query velocity caps; ML-DSA signed per-record read ledger. | **None** (DB/app trusts only QSB mTLS). |
| **Water / Wastewater OT & PLCs** | Ruggedized Inline Micro-Appliance (Bump-in-the-Wire) | Remove public IP completely; PQC WireGuard/ML-KEM maintenance jump tunnel; Modbus/DNP3 read/write allow-list & setpoint safety bounds; offline alerting. | **None** (no PLC firmware changes). |

---

## Part 4: Concrete Open-Standards Reference Stack (Budget-Conscious)

Because states have lost major federal grants and cannot afford proprietary multi-million-dollar per-agency replacements, the thin layer is designed around **open, FIPS-aligned, commodity components** runnable on existing Linux VMs, Kubernetes clusters, or \$500–\$1,500 ruggedized edge appliances (for rural water utilities):

| Blanket Layer | Open-Standards / Production-Ready Implementation Options | Key Standards |
| :--- | :--- | :--- |
| **PQC Edge Proxy & Mesh** | **Envoy Proxy** or **NGINX** compiled against **OpenSSL 3.5+** / **BoringSSL** / **AWS-LC** with `X25519MLKEM768` enabled; **WireGuard + Rosenpass / PQ-WireGuard** or **strongSwan (IKEv2 + ML-KEM)** for inter-agency & OT tunnels. | NIST FIPS 203 (ML-KEM), TLS 1.3 (RFC 8446), IETF hybrid KEM drafts |
| **Identity & Action-Bound Step-Up** | **Keycloak** / **Login.gov** / **OIDC** front-ended at the proxy via **OAuth2-Proxy / Envoy ext_authz**, enforcing **WebAuthn/FIDO2** and custom step-up policies for mutating routes. | W3C WebAuthn / FIDO2, OIDC, NIST SP 800-63B (AAL3) |
| **Policy & Virtual Patching** | **Open Policy Agent (OPA)** + **Coraza / ModSecurity** WAF (strict positive OpenAPI/URI schemas) + **eBPF/XDP** rate-limiting at line speed. | OWASP CRS + Positive Schema Validation |
| **Read-Volume Circuit Breaker & PQC Audit** | Lightweight streaming anomaly sidecar (e.g., Go/Rust Envoy filter tracking sliding-window read entropy per principal) writing to immutable WORM storage signed via **liboqs / OpenSSL 3.5 ML-DSA-65 & SLH-DSA**. | NIST FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST SP 800-208 |
| **OT/PLC Broker** | Hardened Linux micro-appliance with **nftables** (default-deny), **Zeek / Suricata** ICS parsers, and a minimal Modbus/DNP3 allow-list proxy behind a PQC WireGuard tunnel. | IEC 62443, NIST SP 800-82 Rev. 3 |

---

## Part 5: 90-Day NSPM-19-Aligned Rollout Playbook

Designed to match **White House NSPM-19's 30-day inventory and 90-day compensating-controls window** while delivering immediate breach reduction:

### Phase 1: Days 1–30 — "Shrink & See" (Inventory & Darkening)
1. **Dynamic Asset & Crypto Inventory (CBOM):** Enumerate every internet-facing state web portal, vendor endpoint, file-transfer tool, and municipal PLC; generate a **Cryptographic Bill of Materials (CBOM)** prioritizing high-longevity PII systems (UI, Medicaid, Tax, Courts, DMV).
2. **Eliminate Unnecessary Exposure:** Immediately pull all non-public admin panels, discovery file shares, and water PLCs off the public internet behind QSB jump tunnels.
3. **Deploy Blanket Pilot in Shadow/Audit Mode:** Place QSB proxies in front of the top 3 high-risk portals (typically UI, Payroll/ERP, and Courts) to baseline normal read volumes and map valid URI schemas without disrupting citizens.

### Phase 2: Days 31–60 — "Shield & Seal" (Active Defense + PQC Edge)
1. **Flip PQC Edge Live:** Enable hybrid `X25519MLKEM768` TLS 1.3 at the QSB edge across all citizen portals (absorbing the >1,400-byte `ClientHello` cleanly ahead of legacy DPI boxes) and establish PQC mTLS tunnels for federal links (SSA/IRS/CMS) with per-agency isolation.
2. **Enforce Anti-Agentic & Step-Up Controls:** Turn on FIDO2/Passkey enforcement for all staff/contractor/police logins, activate mandatory out-of-band step-up + payout-change cooling windows on benefits portals, and enable sub-second read-volume circuit breakers.
3. **Turn On PQC-Signed Immutable Read Logs:** Stream all access events to WORM storage signed with **ML-DSA (FIPS 204)** to close the forensic scoping gap permanently.

### Phase 3: Days 61–90 — "Federate & Sustain" (Whole-of-State Scale)
1. **Extend to Counties, Courts & Water Utilities:** Ship pre-configured, centrally managed QSB virtual appliances / ruggedized OT micro-appliances to resource-strapped counties and water districts under a statewide SOC model.
2. **Vendor Blast-Radius Isolation:** Deploy staging queues and dual-custody ML-DSA approval gates between state ledgers and shared COTS vendors (payroll, ACA exchanges).
3. **Join/Launch Multi-State PQC Threat Bus:** Automate 60-second IOC sharing across participating states so an AI-driven attack pattern observed in one state is automatically blocked at the thin layer in every other state.

---

## Key Architectural Trade-Offs & Guardrails

> [!CAUTION]
> **Avoid "Quantum Theater":** Post-quantum encryption alone does **not** stop an AI bot from hijacking a claimant's password or an attacker from exploiting an unpatched file-transfer portal. That is why the Quantum Security Blanket deliberately couples **NIST PQC (FIPS 203/204/205)** with **inline identity, anti-agentic, virtual-patching, and read-circuit-breaker controls** in the exact same thin layer.

- **Certificate Chains (ML-DSA) vs. Key Exchange (ML-KEM):** Deploy **hybrid ML-KEM (`X25519MLKEM768`) immediately** for TLS 1.3 and VPN tunnels to defeat HNDL today; keep classical ECDSA/RSA public browser certificates until public CA/browser PKI chains finalize pure ML-DSA trust roots, while using **ML-DSA / SLH-DSA immediately** for *internal* mTLS, batch-payout approvals, and immutable audit logs where the state controls both verifier and signer.
- **Availability Over Blind Shutdowns:** Design every blanket rule with a **graceful degraded mode** (e.g., blocking only direct-deposit mutations or queueing new claims while letting existing verified claimants check status) so states stop being forced into catastrophic full-system shutdowns or paper courtrooms.
