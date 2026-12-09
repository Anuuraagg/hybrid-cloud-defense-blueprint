# Layered Defense Blueprint for Hybrid Cloud Networks

A comprehensive, code-verified **Defense-in-Depth Security Architecture** protecting a simulated hybrid enterprise spanning **On-Premises Perimeter/DMZ**, **Segmented Internal Subnets**, **IPsec/Direct Connect Hybrid Transit**, a **Cloud Security Inspection VPC**, and a **Multi-Tier Cloud Production VPC**.

The blueprint integrates **Stateful & Application-Layer (L7) Firewalls**, a **Hybrid NIPS/NIDS + HIDS/eBPF Deployment**, and a **Closed-Loop Malware Countermeasure Pipeline** (Email Filtering + Zero-Day Sandboxing + Endpoint NGAV/EDR), backed by runnable Python validation, draw.io diagram generation, attack simulation, and `pytest` verification.

---

## Project Structure

```text
hybrid_cloud_defense_blueprint/
├── configs/
│   ├── topology.yaml             # Trust zones, CIDRs, gateways, and security boundaries
│   ├── firewall_rules.yaml       # Stateful L3/L4 + L7 App-ID rules across all 8 boundaries
│   ├── ids_sensors.yaml          # NIPS, passive TAP NIDS, HIDS/eBPF placement & signatures
│   └── risk_register.yaml        # 7-threat hybrid cloud Risk Assessment Table
├── diagrams/
│   ├── hybrid_cloud_topology.drawio  # Native draw.io XML topology diagram
│   └── hybrid_cloud_topology.png     # High-resolution schematic diagram
├── reports/
│   ├── blueprint_audit.md        # Generated full blueprint & simulation audit report
│   └── simulation_results.json   # Machine-readable audit & simulation telemetry
├── src/
│   ├── config.py                 # Pydantic v2 schemas & cross-config CIDR/reference checks
│   ├── diagram_generator.py      # Deterministic .drawio XML & PNG schematic generator
│   ├── firewall.py               # Stateful + L7 Firewall engine & rule-shadowing auditor
│   ├── ids_ips.py                # Hybrid NIPS/NIDS/HIDS correlation & coverage engine
│   ├── malware_defense.py        # SEG (DMARC/CDR) + Zero-Day Sandbox + EDR IOC loop
│   └── blueprint_runner.py       # End-to-end validation, simulation & reporting entry point
├── tests/
│   └── test_blueprint.py         # Unit & integration tests for every blueprint requirement
└── requirements.txt
```

---

## 1. Network Topology & Segmentation (`configs/topology.yaml`)

Visual topology diagrams are generated directly from the declarative YAML model so documentation and policy never drift:
- **Draw.io Diagram**: [`diagrams/hybrid_cloud_topology.drawio`](diagrams/hybrid_cloud_topology.drawio)
- **Rendered Schematic**: [`diagrams/hybrid_cloud_topology.png`](diagrams/hybrid_cloud_topology.png)

| Environment | Zone ID | CIDR / Subnet | Trust Level | Key Assets & Controls |
|---|---|---|---|---|
| **External** | `external` | `0.0.0.0/0` | `untrusted` | Public users, external SMTP relays, threat actors |
| **On-Prem DMZ** | `onprem_dmz` | `10.10.10.0/24` (VLAN 10) | `semi_trusted` | Reverse Proxy/WAF (`10.10.10.10`), API Relay, SEG (`10.10.10.30`), DNS Sinkhole (`10.10.10.40`) |
| **On-Prem Users** | `onprem_users` | `10.20.10.0/24` (VLAN 20) | `internal_restricted` | Corporate endpoints with NGAV/EDR + HIDS, peer SMB/RDP blocked |
| **On-Prem App/DB** | `onprem_app_db` | `10.20.20.0/24` (VLAN 30) | `internal_sensitive` | Core ERP/App (`10.20.20.20`), Internal Mail Relay (`10.20.20.40`), Primary DB (`10.20.20.100`) |
| **On-Prem SOC** | `onprem_soc_mgmt` | `10.20.30.0/24` (VLAN 40) | `high_privilege` | SIEM/SOAR (`10.20.30.10`), Zero-Day Sandbox (`10.20.30.20`), PAM Bastion (`10.20.30.30`) |
| **Hybrid Link** | `hybrid_interconnect` | `172.16.254.0/30` | `encrypted_transit` | Redundant IPsec IKEv2 (AES-256-GCM) + BGP Direct Connect |
| **Cloud Inspection** | `cloud_inspection_vpc` | `10.100.0.0/24` | `security_inspection` | Transit Gateway + GWLB + Virtual NGFW + Suricata NIPS (`10.100.0.10`) |
| **Cloud Public** | `cloud_public` | `10.200.1.0/24` | `semi_trusted` | Cloud ALB + OWASP WAF (`10.200.1.10`), NAT Gateway (`10.200.1.20`) |
| **Cloud Private App** | `cloud_private_app` | `10.200.2.0/24` | `internal_sensitive` | Microservice cluster (`10.200.2.20`), IMDSv2 enforced, eBPF/Falco HIDS |
| **Cloud Isolated Data** | `cloud_isolated_data` | `10.200.3.0/24` | `crown_jewels` | Managed RDS (`10.200.3.10`), S3/KMS PrivateLink (`10.200.3.50`), **zero Internet Gateway route** |

---

## 2. Boundary Firewall Strategy (`configs/firewall_rules.yaml`, `src/firewall.py`)

Every boundary enforces **Zero-Trust Default Deny**, **Stateful Connection Tracking** (dropping `INVALID` TCP states and permitting verified `ESTABLISHED`/`RELATED` return flows), and **Application-Layer (L7) Filtering**:

1. **External ↔ On-Prem DMZ (`fw-onprem-edge`)**:
   - `FW-EXT-01`: `TCP/443` only to WAF (`10.10.10.10`) with TLS 1.3 inspection, OWASP SQLi/XSS/Log4j URI blocking, HTTP method allowlist (`GET`, `POST`, `HEAD`), and rate limiting (`1200 rpm`).
   - `FW-EXT-02`: `TCP/25,587` only to SEG (`10.10.10.30`) enforcing `STARTTLS`, DMARC/SPF/DKIM, and attachment sandboxing.
   - `FW-EXT-03`: Outbound DNS (`UDP/53`) exclusively from DMZ DNS (`10.10.10.40`) with DNSSEC + dynamic C2 sinkholing.
   - `FW-EXT-99`: Catch-all `DENY` with high-severity logging.
2. **On-Prem DMZ ↔ Internal Subnets (`fw-onprem-core`)**:
   - `FW-DMZ-01`: Only the WAF proxy may call Internal App (`10.20.20.20:8443`) using verified **mTLS**.
   - `FW-DMZ-02`/`03`: SEG forwards mail to Internal Relay (`587`) **only after** Sandbox clean/CDR verdict; suspicious files route to SOC Sandbox (`10.20.30.20:443`).
   - `FW-DMZ-04`: `CRITICAL` deny preventing any DMZ host from initiating sessions into `10.20.0.0/16` databases or workstations.
3. **Internal Micro-Segmentation & SOC Out-of-Band Plane (`fw-onprem-core`)**:
   - `FW-INT-01`: Workstations access Internal App via `HTTPS/443,8443` with OIDC identity verification.
   - `FW-INT-02`: Blocks peer-to-peer workstation SMB (`445`), RPC (`135/139`), RDP (`3389`), and WinRM (`5985-5986`) to halt ransomware worms.
   - `FW-INT-03`: Blocks workstations from direct DB (`5432`) or SSH/RDP connections.
   - `FW-INT-04`/`05`: Restricts SSH/RDP administration exclusively to the MFA-enforced PAM Bastion (`10.20.30.30`), while allowing encrypted syslog/EDR telemetry (`6514/443`) to SIEM.
4. **Hybrid Interconnect (`fw-onprem-edge` + `cloud_inspection_vpc`)**:
   - `FW-HYB-01`: Permits authenticated `mTLS gRPC` (`8443`) from On-Prem App (`10.20.20.0/24`) to Cloud Private App (`10.200.2.0/24`).
   - `FW-HYB-02`/`03`: Blocks corporate endpoints from Cloud Isolated Data (`10.200.3.0/24`) and drops SMB/RDP across the hybrid tunnel.
5. **Cloud VPC Tiers (WAF + Security Groups + NACLs + PrivateLink)**:
   - `FW-CLD-01` → `FW-CLD-03`: Enforces strict tier chaining `ALB/WAF (443)` → `Private App (8080, JWT verified)` → `RDS/PrivateLink (5432/443, mTLS)`.
   - `FW-CLD-04`: Explicitly blocks IMDSv1 SSRF (`169.254.169.254:80`); IMDSv2 with `hop-limit=1` enforced.
   - `FW-CLD-05`: Enforces zero direct internet egress (`0.0.0.0/0` denied) from Cloud Isolated Data.

---

## 3. Hybrid IDS/IPS Deployment & Placement Rationale (`configs/ids_sensors.yaml`, `src/ids_ips.py`)

A single sensor type leaves critical blind spots: **NIDS/NIPS** cannot read end-to-end encrypted payloads or host memory/syscalls, whereas **HIDS/EDR** lacks global cross-segment wire visibility and pre-perimeter drop capability. This blueprint pairs them deliberately:

| Sensor ID | Type | Mode | Placement | Why Placed Here & Compensating Control |
|---|---|---|---|---|
| `IDS-NIPS-PERIMETER` | **NIPS** | Inline Prevention | Edge NGFW / DMZ (post-TLS decrypt) | Drops known RCE/SQLi/Log4j payloads before they reach DMZ proxies. Compensated on host side by `IDS-HIDS-DMZ`. |
| `IDS-NIDS-CORE` | **NIDS** | Passive TAP/RSPAN | On-Prem Core Switch (VLANs 20/30/40) | Monitors East-West SMB sweeps, Kerberos anomalies, and beaconing with zero inline latency risk. Compensated by `IDS-HIDS-ENDPOINTS`. |
| `IDS-NIPS-CLOUD-GWLB` | **NIPS** | Inline Prevention | Cloud Inspection VPC (`GWLB + Suricata`) | Centralizes hybrid VPN & inter-VPC inspection on one scalable plane. Compensated inside containers by `IDS-HIDS-CLOUD-EBPF`. |
| `IDS-HIDS-ENDPOINTS` | **HIDS / EDR** | Active Prevention | Workstations & Internal Servers | Inspects decrypted memory, PowerShell/AMSI, LSASS access, and isolates compromised hosts via SOAR. |
| `IDS-HIDS-DMZ` | **HIDS + FIM** | Host Detection | DMZ Reverse Proxy, SEG, DNS | Detects web-shell drops and config tampering via File Integrity Monitoring (FIM). |
| `IDS-HIDS-CLOUD-EBPF` | **HIDS (eBPF)** | Runtime Prevention | Cloud EKS/ECS & Private App VMs | Monitors kernel syscalls, container escapes, and IMDS queries inside encrypted mTLS meshes. |

---

## 4. Malware Defense Strategy (`src/malware_defense.py`)

1. **Email Filtering (DMZ SEG)**: Enforces `SPF + DKIM + DMARC (p=reject)`, blocks dangerous executable/disk-image extensions (`.exe`, `.scr`, `.iso`, `.hta`), rewrites URLs for time-of-click inspection, and applies **Content Disarm & Reconstruction (CDR)** to strip active macros from otherwise clean documents.
2. **Zero-Day Sandboxing (SOC VLAN 40)**: Unknown attachments and carved files detonate in an isolated chamber scoring behavioral indicators (`lsass_memory_read`, `shadow_copy_delete`, `mass_file_entropy_encrypt`, `c2_http_beacon`).
3. **Closed-Loop IOC Propagation & Endpoint Protection (NGAV + EDR)**: Malicious sandbox verdicts automatically push file hashes to **Endpoint EDR** and C2 IPs/domains to the **NGFW Blocklist & DNS Sinkhole** (`FW-EXT-03`), while Endpoint EDR enforces pre-execution blocking and automatic SOAR host network isolation (`ISOLATE_HOST`).

---

## 5. Risk Assessment Table (`configs/risk_register.yaml`)

| Risk ID | Specific Threat | MITRE ATT&CK | Likelihood | Impact | Blueprint Mitigation Controls | Residual Risk |
|---|---|---|---|---|---|---|
| `RISK-01` | Phishing with Zero-Day Attachment Leading to Ransomware | `T1566.001 / T1486` | **High** | **Critical** | SEG DMARC/CDR (`FW-EXT-02`), Zero-Day Sandbox IOC push (`FW-DMZ-03`), EDR auto-quarantine (`IDS-HIDS-ENDPOINTS`), Peer SMB block (`FW-INT-02`) | **Low** |
| `RISK-02` | DMZ Web App Exploitation (SQLi / RCE / Web Shell) | `T1190 / T1505.003` | **High** | **High** | Edge TLS/WAF (`FW-EXT-01`), mTLS backend (`FW-DMZ-01`), DMZ-to-Internal block (`FW-DMZ-04`), `IDS-NIPS-PERIMETER` + `IDS-HIDS-DMZ` FIM | **Low** |
| `RISK-03` | Cross-Boundary Lateral Movement Across Hybrid VPN | `T1021 / T1570` | **Medium** | **Critical** | Hybrid mTLS-only (`FW-HYB-01`), SMB/RDP & User->Cloud block (`FW-HYB-02/03`), `IDS-NIPS-CLOUD-GWLB`, `IDS-NIDS-CORE` | **Low** |
| `RISK-04` | Cloud SSRF & IAM Credential Theft via IMDS | `T1552.005 / T1078.004` | **Medium** | **Critical** | WAF URI block (`FW-CLD-01/02`), explicit `169.254.169.254` deny (`FW-CLD-04`), IMDSv2 hop-limit=1, `IDS-HIDS-CLOUD-EBPF` | **Low** |
| `RISK-05` | Zero-Day Malware C2 Beaconing & Exfiltration | `T1071.001 / T1048` | **Medium** | **High** | Sandbox C2 extraction -> NGFW & DNS sinkhole (`FW-EXT-03`), JA4 TLS inspection (`IDS-NIPS-PERIMETER`), EDR host isolation | **Low** |
| `RISK-06` | Unauthorized Direct DB Access / Privilege Escalation | `T1078 / T1110` | **Medium** | **Critical** | Direct DB block (`FW-INT-03`, `FW-CLD-03`), MFA-recorded PAM Bastion (`FW-INT-04`), centralized SIEM logging (`FW-INT-05`) | **Low** |
| `RISK-07` | Misconfigured Cloud Storage / Isolated Tier Exfiltration | `T1530 / T1567` | **Medium** | **High** | Zero-IGW data subnet (`FW-CLD-05`), VPC PrivateLink (`10.200.3.50`) + org policies, `IDS-NIPS-CLOUD-GWLB` + `IDS-HIDS-CLOUD-EBPF` | **Low** |

---

## Quickstart

From `hybrid_cloud_defense_blueprint/`:

```bash
# Install dependencies (if not already installed)
python -m pip install -r requirements.txt

# Validate policies, generate .drawio & .png diagrams, run attack simulations, and export reports
python -m src.blueprint_runner

# Run automated pytest verification suite
pytest -v
```
