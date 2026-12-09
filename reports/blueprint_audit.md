# Simulated Enterprise Hybrid Cloud — Layered Defense Blueprint Audit Report

## 1. Network Topology & Trust Zones

| Zone ID | Zone Name | Environment | CIDR | Trust Level | Key Components |
|---|---|---|---|---|---|
| `external` | External / Untrusted Internet | `external` | `0.0.0.0/0` | `untrusted` | External Clients & Browsers, External SMTP Relays, Threat Actors / Botnets |
| `onprem_dmz` | On-Premises DMZ (VLAN 10) | `on_premises` | `10.10.10.0/24` | `semi_trusted` | Reverse Proxy / WAF (10.10.10.10), Public API Relay (10.10.10.20), Secure Email Gateway (10.10.10.30), External DNS + Sinkhole (10.10.10.40) |
| `onprem_users` | On-Prem Corporate Users (VLAN 20) | `on_premises` | `10.20.10.0/24` | `internal_restricted` | Employee Endpoints (EDR + HIDS), Internal Mail Client |
| `onprem_app_db` | On-Prem Internal App & DB (VLAN 30) | `on_premises` | `10.20.20.0/24` | `internal_sensitive` | Core ERP/App Server (10.20.20.20), Internal Mail Relay (10.20.20.40), Primary Database (10.20.20.100) |
| `onprem_soc_mgmt` | On-Prem SOC & Management (VLAN 40) | `on_premises` | `10.20.30.0/24` | `high_privilege` | SIEM / SOAR Platform (10.20.30.10), Zero-Day Malware Sandbox (10.20.30.20), PAM Jump / Bastion Host (10.20.30.30), IDS/IPS & EDR Manager (10.20.30.40) |
| `hybrid_interconnect` | Hybrid VPN / Direct Connect Transit | `hybrid_link` | `172.16.254.0/30` | `encrypted_transit` | IPsec VPN Tunnel (AES-256-GCM), BGP Route Reflector / Direct Connect |
| `cloud_inspection_vpc` | Cloud Security Inspection VPC | `cloud` | `10.100.0.0/24` | `security_inspection` | Transit Gateway (tgw-hybrid), Gateway Load Balancer (GWLB), Virtual NGFW + Suricata NIPS (10.100.0.10) |
| `cloud_public` | Cloud VPC Public Ingress Subnet | `cloud` | `10.200.1.0/24` | `semi_trusted` | Cloud ALB + OWASP WAF (10.200.1.10), Managed NAT Gateway (10.200.1.20) |
| `cloud_private_app` | Cloud VPC Private App Subnet | `cloud` | `10.200.2.0/24` | `internal_sensitive` | Microservice API Cluster (10.200.2.20), eBPF Runtime Sensor / Falco + EDR |
| `cloud_isolated_data` | Cloud VPC Isolated Data Subnet | `cloud` | `10.200.3.0/24` | `crown_jewels` | Managed RDS PostgreSQL (10.200.3.10), S3 / KMS PrivateLink Endpoint (10.200.3.50) |

## 2. Firewall Ruleset Matrix (Stateful + L7 Inspection)

- **Default Policy**: `DENY`
- **Stateful Inspection**: `enabled=True`, `drop_invalid=True`
- **Policy Audit**: `21` rules across `8` boundaries; shadowed rules=`0`; uncovered boundaries=`0`.

| Rule ID | Boundary | Source -> Dest | Proto/Ports | Action | L7 App-ID & Filtering | Rationale |
|---|---|---|---|---|---|---|
| `FW-EXT-01` | `bnd_ext_dmz` | `external` (`0.0.0.0/0`) -> `onprem_dmz` (`10.10.10.10/32`) | `TCP/443` | **ALLOW** | `https-tls1.3` | Permit public HTTPS to DMZ reverse proxy/WAF with TLS 1.3 and OWASP L7 inspection. |
| `FW-EXT-02` | `bnd_ext_dmz` | `external` (`0.0.0.0/0`) -> `onprem_dmz` (`10.10.10.30/32`) | `TCP/25,587` | **ALLOW** | `smtp-starttls` | Allow inbound SMTP only to Secure Email Gateway with STARTTLS and DMARC/sandbox enforcement. |
| `FW-EXT-03` | `bnd_ext_dmz` | `onprem_dmz` (`10.10.10.40/32`) -> `external` (`0.0.0.0/0`) | `UDP/53` | **ALLOW** | `dns-dnssec` | Permit outbound DNS only from DMZ DNS resolver with DNSSEC and malicious domain sinkholing. |
| `FW-EXT-99` | `bnd_ext_dmz` | `external` (`0.0.0.0/0`) -> `onprem_dmz` (`10.10.10.0/24`) | `ANY/ANY` | **DENY** | `any` | Explicit perimeter catch-all deny for unsolicited ports (SSH, RDP, SMB, raw HTTP). |
| `FW-DMZ-01` | `bnd_dmz_internal` | `onprem_dmz` (`10.10.10.10/32`) -> `onprem_app_db` (`10.20.20.20/32`) | `TCP/8443` | **ALLOW** | `mtls-rest-api` | Allow DMZ WAF proxy to reach internal app tier strictly over mTLS port 8443. |
| `FW-DMZ-02` | `bnd_dmz_internal` | `onprem_dmz` (`10.10.10.30/32`) -> `onprem_app_db` (`10.20.20.40/32`) | `TCP/587` | **ALLOW** | `smtp-clean-relay` | Forward only sandbox-verified and CDR-sanitized mail from SEG to internal mail relay. |
| `FW-DMZ-03` | `bnd_dmz_internal` | `onprem_dmz` (`10.10.10.30/32`) -> `onprem_soc_mgmt` (`10.20.30.20/32`) | `TCP/443` | **ALLOW** | `sandbox-submission-api` | Allow SEG to submit suspicious attachments to the isolated SOC sandbox. |
| `FW-DMZ-04` | `bnd_dmz_internal` | `onprem_dmz` (`10.10.10.0/24`) -> `ANY` (`10.20.0.0/16`) | `ANY/ANY` | **DENY** | `any` | Prevent compromised DMZ hosts from initiating lateral connections to internal subnets or DBs. |
| `FW-INT-01` | `bnd_users_app` | `onprem_users` (`10.20.10.0/24`) -> `onprem_app_db` (`10.20.20.20/32`) | `TCP/443,8443` | **ALLOW** | `internal-web-oidc` | Workstations access internal apps via HTTPS with OIDC identity checks; no direct DB access. |
| `FW-INT-02` | `bnd_users_app` | `onprem_users` (`10.20.10.0/24`) -> `onprem_users` (`10.20.10.0/24`) | `TCP/135,139,445,3389,5985,5986` | **DENY** | `lateral-admin-block` | Block workstation-to-workstation SMB, RPC, RDP, and WinRM to halt ransomware propagation. |
| `FW-INT-03` | `bnd_users_app` | `onprem_users` (`10.20.10.0/24`) -> `onprem_app_db` (`10.20.20.100/32`) | `TCP/5432,22,3389,445` | **DENY** | `direct-db-block` | Enforce tiered access: user workstations may never connect directly to primary database. |
| `FW-INT-04` | `bnd_soc_telemetry` | `onprem_soc_mgmt` (`10.20.30.30/32`) -> `ANY` (`10.0.0.0/8`) | `TCP/22,3389` | **ALLOW** | `pam-recorded-admin` | Allow administrative SSH/RDP exclusively from MFA-enforced PAM Bastion with full session recording. |
| `FW-INT-05` | `bnd_soc_telemetry` | `ANY` (`10.0.0.0/8`) -> `onprem_soc_mgmt` (`10.20.30.10/32`) | `TCP/443,6514` | **ALLOW** | `syslog-tls-edr-telemetry` | Permit encrypted syslog/EDR telemetry ingestion from all zones into the SOC SIEM. |
| `FW-HYB-01` | `bnd_hybrid_tunnel` | `onprem_app_db` (`10.20.20.0/24`) -> `cloud_private_app` (`10.200.2.0/24`) | `TCP/8443` | **ALLOW** | `grpc-mtls-hybrid` | Permit authenticated mTLS service-to-service traffic from On-Prem App tier to Cloud Private App. |
| `FW-HYB-02` | `bnd_hybrid_tunnel` | `onprem_users` (`10.20.10.0/24`) -> `cloud_isolated_data` (`10.200.3.0/24`) | `ANY/ANY` | **DENY** | `hybrid-data-block` | Block corporate endpoints from reaching cloud isolated data subnets across the hybrid VPN. |
| `FW-HYB-03` | `bnd_hybrid_tunnel` | `ANY` (`10.0.0.0/8`) -> `ANY` (`10.200.0.0/16`) | `TCP/445,139,3389` | **DENY** | `hybrid-lateral-block` | Prevent SMB/RDP lateral movement from traversing the on-prem-to-cloud hybrid boundary. |
| `FW-CLD-01` | `bnd_cloud_ingress` | `external` (`0.0.0.0/0`) -> `cloud_public` (`10.200.1.10/32`) | `TCP/443` | **ALLOW** | `https-cloud-waf` | Expose Cloud ALB/WAF strictly on HTTPS/443 with OWASP filtering and SSRF pattern blocking. |
| `FW-CLD-02` | `bnd_cloud_app` | `cloud_public` (`10.200.1.0/24`) -> `cloud_private_app` (`10.200.2.0/24`) | `TCP/8080` | **ALLOW** | `http-signed-jwt` | Cloud ALB forwards only authenticated API calls to private microservices on TCP/8080. |
| `FW-CLD-03` | `bnd_cloud_data` | `cloud_private_app` (`10.200.2.0/24`) -> `cloud_isolated_data` (`10.200.3.0/24`) | `TCP/5432,443` | **ALLOW** | `postgres-tls-privatelink` | Allow Cloud Private App tier to query RDS PostgreSQL (5432) and KMS/S3 PrivateLink (443). |
| `FW-CLD-04` | `bnd_cloud_data` | `cloud_private_app` (`10.200.2.0/24`) -> `external` (`169.254.169.254/32`) | `TCP/80` | **DENY** | `imdsv1-ssrf-block` | Mitigate cloud instance metadata SSRF attacks (IMDSv2 token + hop-limit=1 enforced). |
| `FW-CLD-05` | `bnd_cloud_data` | `cloud_isolated_data` (`10.200.3.0/24`) -> `external` (`0.0.0.0/0`) | `ANY/ANY` | **DENY** | `no-egress-data-tier` | Enforce zero direct internet egress from Cloud Isolated Data subnet to prevent exfiltration. |

## 3. Hybrid IDS/IPS Deployment & Placement Justification

| Sensor ID | Type | Mode | Placement Zone | Location | Compensated By |
|---|---|---|---|---|---|
| `IDS-NIPS-PERIMETER` | **NIPS** | `inline_prevention` | `onprem_dmz` | Inline between fw-onprem-edge and DMZ switch (post-TLS decrypt) | `IDS-HIDS-DMZ`, `IDS-NIDS-CORE` |
| `IDS-NIDS-CORE` | **NIDS** | `passive_detection` | `onprem_app_db` | Out-of-band optical TAP / RSPAN on Core L3 Switch (VLANs 20, 30, 40) | `IDS-HIDS-ENDPOINTS` |
| `IDS-NIPS-CLOUD-GWLB` | **NIPS** | `inline_prevention` | `cloud_inspection_vpc` | Transit Gateway Inspection VPC behind Gateway Load Balancer | `IDS-HIDS-CLOUD-EBPF` |
| `IDS-HIDS-ENDPOINTS` | **HIDS** | `active_host_prevention` | `onprem_users` | All Corporate Workstations (VLAN 20) & Internal Servers (VLAN 30) | `IDS-NIDS-CORE` |
| `IDS-HIDS-DMZ` | **HIDS** | `host_detection_and_fim` | `onprem_dmz` | Reverse Proxy, Public API Relay, SEG, and DNS nodes in DMZ | `IDS-NIPS-PERIMETER` |
| `IDS-HIDS-CLOUD-EBPF` | **HIDS** | `runtime_prevention` | `cloud_private_app` | DaemonSet / Agent on Cloud EKS/ECS nodes & Private App VMs | `IDS-NIPS-CLOUD-GWLB` |

### Sensor Placement Rationale

- **`IDS-NIPS-PERIMETER` (Perimeter Inline NIPS (Suricata / NGFW Engine))**: Inline NIPS at the DMZ perimeter drops known exploit payloads (Log4j, SQLi, web shells) before they strike DMZ proxies, while TLS decryption on fw-onprem-edge restores L7 payload visibility without overloading internal core switches.
- **`IDS-NIDS-CORE` (Internal Core Passive NIDS (Zeek + Suricata TAP))**: Passive TAP-based NIDS inspects high-throughput East-West traffic across VLANs 20/30/40 without introducing inline latency or a single point of failure, detecting lateral movement and reconnaissance that bypasses perimeter firewalls.
- **`IDS-NIPS-CLOUD-GWLB` (Cloud Inspection VPC NIPS (GWLB + Suricata))**: Centralizing Suricata NIPS behind AWS/Cloud GWLB in an Inspection VPC forces all hybrid VPN and cross-VPC traffic through one scalable inspection plane, eliminating policy drift between on-premises and cloud boundaries.
- **`IDS-HIDS-ENDPOINTS` (Endpoint HIDS / EDR Agent (Wazuh + Behavioral EDR))**: NIDS cannot inspect TLS-encrypted endpoints or local file/registry/memory execution. Host-based EDR/HIDS observes the decrypted endpoint context, stops living-off-the-land binaries (LOLBins), and isolates compromised hosts immediately via SOAR.
- **`IDS-HIDS-DMZ` (DMZ Server HIDS + File Integrity Monitor)**: DMZ hosts are exposed to untrusted input; HIDS + FIM detects web-shell drops or nginx/postfix binary tampering even if an attacker chains a zero-day exploit past the WAF.
- **`IDS-HIDS-CLOUD-EBPF` (Cloud Workload eBPF Runtime HIDS (Falco + Cloud EDR))**: Ephemeral containers and encrypted service-mesh (mTLS) traffic evade traditional perimeter network sensors. Kernel-level eBPF HIDS monitors syscalls in real time and kills drifting containers before cloud credentials or RDS databases are accessed.

## 4. Malware Defense Strategy (Endpoint + Email + Zero-Day Sandbox)

1. **Email Filtering (DMZ SEG)**: Enforces SPF/DKIM/DMARC `p=reject`, blocks risky executable/script extensions, performs URL time-of-click rewriting, and runs Content Disarm & Reconstruction (CDR) to strip active macros.
2. **Zero-Day Sandboxing (SOC VLAN 40)**: Unknown attachments and carved files detonate in an isolated chamber scoring behavioral indicators (LSASS access, shadow-copy deletion, C2 beaconing). Malicious verdicts trigger automated STIX IOC propagation to Firewall DNS sinkhole, IP blocklists, and Endpoint EDR.
3. **Endpoint Protection (NGAV + EDR)**: Combines pre-execution ML/hash blocking, AMSI script inspection, and automated SOAR host isolation on ransomware/credential-dumping behaviors.

## 5. Risk Assessment Table

| Risk ID | Specific Threat | MITRE ATT&CK | Likelihood | Impact | Blueprint Mitigation Controls | Residual Risk |
|---|---|---|---|---|---|---|
| `RISK-01` | Phishing with Zero-Day Malicious Attachment Leading to Ransomware | `T1566.001 / T1486` | **High** | **Critical** | Email Filtering: SEG enforces SPF/DKIM/DMARC reject, URL rewriting, and CDR (FW-EXT-02). <br> Zero-Day Sandboxing: Unknown attachments detonated in SOC Sandbox (10.20.30.20) with automated STIX IOC push (FW-DMZ-03). <br> Endpoint & Segmentation: NGAV/EDR + HIDS (IDS-HIDS-ENDPOINTS) blocks behavioral encryption and FW-INT-02 blocks peer-to-peer SMB/445. | **Low** |
| `RISK-02` | DMZ Web Application Exploitation (SQLi / RCE / Web Shell) | `T1190 / T1505.003` | **High** | **High** | Firewall & WAF: FW-EXT-01 enforces TLS 1.3 inspection and OWASP WAF rules; FW-DMZ-01 restricts backend to mTLS 8443. <br> Boundary Isolation: FW-DMZ-04 blocks DMZ-to-DB/workstation lateral initiation. <br> IDS/IPS: IDS-NIPS-PERIMETER drops exploit payloads inline; IDS-HIDS-DMZ detects web-root/shell tampering via FIM. | **Low** |
| `RISK-03` | Cross-Boundary Lateral Movement Across Hybrid VPN Tunnel | `T1021 / T1570` | **Medium** | **Critical** | Hybrid Firewalling: FW-HYB-01 restricts hybrid traffic to App-tier mTLS 8443; FW-HYB-02 & FW-HYB-03 block Corp Users and SMB/RDP across tunnel. <br> Centralized Inspection: IDS-NIPS-CLOUD-GWLB inspects all Transit Gateway cross-boundary flows inline. <br> Host Telemetry: IDS-NIDS-CORE + IDS-HIDS-ENDPOINTS detect credential dumping before tunnel pivot. | **Low** |
| `RISK-04` | Cloud SSRF & IAM Credential Theft via Instance Metadata Service | `T1552.005 / T1078.004` | **Medium** | **Critical** | L7 & SG Controls: FW-CLD-01/02 filter 169.254.169.254 in URIs; FW-CLD-04 explicitly denies IMDSv1 access; IMDSv2 hop-limit=1 enforced. <br> Workload HIDS: IDS-HIDS-CLOUD-EBPF (Falco) flags non-agent processes querying metadata or spawning shells. <br> Data Perimeter: FW-CLD-05 blocks direct internet egress from Cloud Isolated Data subnet. | **Low** |
| `RISK-05` | Zero-Day Malware Command-and-Control (C2) Beaconing & Data Exfiltration | `T1071.001 / T1048` | **Medium** | **High** | Malware Countermeasures: Zero-Day Sandbox extracts C2 IPs/domains and updates NGFW blocklist and DNS sinkhole (FW-EXT-03). <br> IDS/IPS: IDS-NIPS-PERIMETER uses JA4 TLS fingerprinting + TLS decryption; IDS-NIDS-CORE detects periodic beacon intervals. <br> EDR Containment: IDS-HIDS-ENDPOINTS automatically quarantines beaconing endpoints via SOAR playbook. | **Low** |
| `RISK-06` | Unauthorized Direct Database Access or Credential-Based Privilege Escalation | `T1078 / T1110` | **Medium** | **Critical** | Micro-Segmentation: FW-INT-03 blocks workstations from DB port 5432 and admin ports; FW-CLD-03 restricts RDS strictly to Private App mTLS. <br> PAM Enforcement: FW-INT-04 permits SSH/RDP exclusively from MFA-protected PAM Bastion (10.20.30.30) with session recording. <br> Telemetry & Alerting: Failed access logs stream to SOC SIEM (FW-INT-05). | **Low** |
| `RISK-07` | Misconfigured Cloud Storage / Unauthorized Data Egress from Isolated Tier | `T1530 / T1567` | **Medium** | **High** | Air-Gapped Data Subnet: Cloud Isolated Data (10.200.3.0/24) has zero IGW route and explicit egress deny (FW-CLD-05). <br> PrivateLink & KMS: S3/KMS accessed exclusively via VPC Endpoint (10.200.3.50) with org-ID resource condition policies. <br> Cloud Inspection: IDS-NIPS-CLOUD-GWLB + IDS-HIDS-CLOUD-EBPF alert on anomalous outbound byte volume. | **Low** |

## 6. Automated Defense Simulation Results

- **Scenarios Passed**: `8 / 8`

| Scenario ID | Test Case | Expected | Actual | Status | Telemetry Details |
|---|---|---|---|---|---|
| `SIM-01` | Legitimate HTTPS Public -> DMZ WAF & Stateful Return | `ALLOW` | `ALLOW` | **PASS** | NEW=FW-EXT-01, RETURN=STATE-ESTABLISHED |
| `SIM-02` | External RCE/Log4j Probe Against DMZ Reverse Proxy | `BLOCKED` | `BLOCKED` | **PASS** | FW=FW-EXT-01:L7-BLOCK (WAF blocked malicious URI pattern '${jndi:'.); NIPS alerts=1 |
| `SIM-03` | Zero-Day Phishing Detonation & Closed-Loop IOC Propagation | `QUARANTINED_AND_PROPAGATED` | `QUARANTINED_MALWARE` | **PASS** | SEG=QUARANTINED_MALWARE; DNS=TI-DNS-SINKHOLE; EDR=BLOCK_AND_QUARANTINE_FILE |
| `SIM-04` | Internal Lateral Movement (SMB/445) & Direct DB Bypass | `BLOCKED` | `BLOCKED` | **PASS** | SMB=FW-INT-02, DB=FW-INT-03, Core-NIDS=IDS-NIDS-CORE |
| `SIM-05` | Hybrid VPN Boundary: Legit App mTLS vs Workstation->Cloud Data Attack | `LEGIT_ALLOW_ATTACK_DENY` | `ALLOW_DENY` | **PASS** | Legit=FW-HYB-01, Attack=FW-HYB-02 |
| `SIM-06` | Cloud IMDSv1 SSRF Credential Theft Attempt | `BLOCKED` | `BLOCKED` | **PASS** | FW=FW-CLD-04; Cloud-HIDS=IDS-HIDS-CLOUD-EBPF |
| `SIM-07` | Cloud Data Tier: Legit RDS mTLS vs Unauthorized Internet Exfiltration | `LEGIT_ALLOW_EXFIL_DENY` | `ALLOW_DENY` | **PASS** | RDS=FW-CLD-03, Exfil=FW-CLD-05 |
| `SIM-08` | Endpoint Ransomware & LSASS Credential Dump Containment | `HOST_ISOLATED` | `ISOLATE_HOST` | **PASS** | EDR=ISOLATE_HOST; HIDS_Quarantine=wks-eng-19 |
