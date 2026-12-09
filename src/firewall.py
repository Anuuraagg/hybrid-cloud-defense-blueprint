"""Stateful L3/L4 and Application-Layer (L7) Firewall Policy Engine & Auditor."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import unquote_plus

from src.config import FirewallConfig, FirewallRule, TopologyConfig


@dataclass(frozen=True)
class PacketContext:
    """Represents a network flow or packet evaluated against boundary firewalls."""

    source_ip: str
    dest_ip: str
    source_zone: str
    dest_zone: str
    protocol: Literal["TCP", "UDP", "ICMP"]
    dest_port: int
    connection_state: Literal["NEW", "ESTABLISHED", "RELATED", "INVALID"] = "NEW"
    app_id: str | None = None
    http_method: str | None = None
    uri_path: str | None = None
    dns_query: str | None = None
    tls_mtls_verified: bool = False
    oidc_verified: bool = False
    mfa_verified: bool = False
    starttls_active: bool = False
    sandbox_clean: bool = False


@dataclass
class FirewallDecision:
    """Outcome of stateful + L7 firewall inspection."""

    action: Literal["ALLOW", "DENY"]
    matched_rule_id: str
    reason: str
    inspection_layer: Literal["STATEFUL", "L3_L4", "L7_APP", "THREAT_INTEL", "DEFAULT_DENY"]
    log_level: str = "INFO"


@dataclass
class PolicyAuditReport:
    """Static analysis report of firewall rule quality and boundary coverage."""

    total_rules: int
    shadowed_rules: list[tuple[str, str]] = field(default_factory=list)
    uncovered_boundaries: list[str] = field(default_factory=list)
    rules_by_boundary: dict[str, int] = field(default_factory=dict)

    @property
    def is_clean(self) -> bool:
        return not self.shadowed_rules and not self.uncovered_boundaries


class StatefulL7Firewall:
    """Evaluates hybrid cloud traffic using stateful tracking, L3/L4 tuples, L7 profiles, and dynamic IOCs."""

    def __init__(self, config: FirewallConfig, topology: TopologyConfig) -> None:
        self.config = config
        self.topology = topology
        self.sorted_rules = sorted(config.rules, key=lambda r: r.priority)
        self.active_sessions: set[tuple[str, str, str, int]] = set()
        self.blocked_ips: set[str] = set()
        self.blocked_domains: set[str] = set()

    def push_threat_ioc(self, ip: str | None = None, domain: str | None = None) -> None:
        """Dynamically block an IP or domain learned from the Zero-Day Sandbox or EDR."""
        if ip:
            self.blocked_ips.add(ip)
        if domain:
            self.blocked_domains.add(domain.lower())

    def evaluate(self, packet: PacketContext) -> FirewallDecision:
        """Inspect a packet through Threat Intel -> Stateful -> Ordered Rules -> L7 Profile."""
        # 1. Dynamic Threat Intelligence Feed (from Sandbox / SOAR)
        if packet.source_ip in self.blocked_ips or packet.dest_ip in self.blocked_ips:
            return FirewallDecision(
                action="DENY",
                matched_rule_id="TI-IOC-BLOCK",
                reason="Blocked by dynamic threat intelligence IP feed.",
                inspection_layer="THREAT_INTEL",
                log_level="CRITICAL",
            )
        if packet.dns_query and packet.dns_query.lower() in self.blocked_domains:
            return FirewallDecision(
                action="DENY",
                matched_rule_id="TI-DNS-SINKHOLE",
                reason=f"DNS query '{packet.dns_query}' sinkholed by dynamic threat feed.",
                inspection_layer="THREAT_INTEL",
                log_level="CRITICAL",
            )

        # 2. Stateful Inspection (drop INVALID, fast-path verified ESTABLISHED/RELATED)
        if self.config.stateful_inspection.enabled:
            if self.config.stateful_inspection.drop_invalid_state and packet.connection_state == "INVALID":
                return FirewallDecision(
                    action="DENY",
                    matched_rule_id="STATE-INVALID-DROP",
                    reason="Packet has INVALID TCP/connection state.",
                    inspection_layer="STATEFUL",
                    log_level="HIGH",
                )

            session_key = (packet.source_ip, packet.dest_ip, packet.protocol, packet.dest_port)
            reverse_key = (packet.dest_ip, packet.source_ip, packet.protocol, packet.dest_port)
            if (
                self.config.stateful_inspection.allow_established_related
                and packet.connection_state in {"ESTABLISHED", "RELATED"}
                and (session_key in self.active_sessions or reverse_key in self.active_sessions)
            ):
                return FirewallDecision(
                    action="ALLOW",
                    matched_rule_id="STATE-ESTABLISHED",
                    reason="Permitted by active stateful session table.",
                    inspection_layer="STATEFUL",
                    log_level="INFO",
                )

        # 3. Ordered L3/L4 + L7 Rule Matching
        src_ip = ipaddress.ip_address(packet.source_ip)
        dst_ip = ipaddress.ip_address(packet.dest_ip)

        for rule in self.sorted_rules:
            if not self._matches_tuple(rule, packet, src_ip, dst_ip):
                continue

            if rule.action == "DENY":
                return FirewallDecision(
                    action="DENY",
                    matched_rule_id=rule.id,
                    reason=rule.rationale,
                    inspection_layer="L3_L4",
                    log_level=rule.log_level,
                )

            # L7 Application-Layer Inspection for ALLOW rules
            l7_violation = self._check_l7_profile(rule, packet)
            if l7_violation is not None:
                return FirewallDecision(
                    action="DENY",
                    matched_rule_id=f"{rule.id}:L7-BLOCK",
                    reason=l7_violation,
                    inspection_layer="L7_APP",
                    log_level="CRITICAL",
                )

            if rule.stateful_track and packet.connection_state == "NEW":
                self.active_sessions.add((packet.source_ip, packet.dest_ip, packet.protocol, packet.dest_port))

            return FirewallDecision(
                action="ALLOW",
                matched_rule_id=rule.id,
                reason=rule.rationale,
                inspection_layer="L7_APP" if rule.app_layer_profile else "L3_L4",
                log_level=rule.log_level,
            )

        # 4. Implicit Default Deny
        return FirewallDecision(
            action=self.config.default_policy,
            matched_rule_id="DEFAULT-DENY",
            reason="No matching rule; enforced zero-trust default deny.",
            inspection_layer="DEFAULT_DENY",
            log_level="HIGH",
        )

    @staticmethod
    def _matches_tuple(
        rule: FirewallRule,
        packet: PacketContext,
        src_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
        dst_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    ) -> bool:
        if rule.source_zone != "ANY" and rule.source_zone != packet.source_zone:
            return False
        if rule.dest_zone != "ANY" and rule.dest_zone != packet.dest_zone:
            return False
        if rule.protocol != "ANY" and rule.protocol != packet.protocol:
            return False
        if rule.dest_ports and packet.dest_port not in rule.dest_ports:
            return False
        if src_ip not in ipaddress.ip_network(rule.source_cidr, strict=False):
            return False
        if dst_ip not in ipaddress.ip_network(rule.dest_cidr, strict=False):
            return False
        return True

    @staticmethod
    def _check_l7_profile(rule: FirewallRule, packet: PacketContext) -> str | None:
        profile = rule.app_layer_profile
        if not profile:
            return None

        expected_app = profile.get("app_id")
        if expected_app and expected_app != "any" and packet.app_id and packet.app_id != expected_app:
            return f"L7 App-ID mismatch: expected '{expected_app}', observed '{packet.app_id}'."

        allowed_methods = profile.get("allowed_http_methods")
        if allowed_methods and packet.http_method and packet.http_method.upper() not in allowed_methods:
            return f"HTTP method '{packet.http_method}' blocked by L7 WAF policy."

        if packet.uri_path:
            normalized_uri = unquote_plus(unquote_plus(packet.uri_path)).lower()
            for pattern in profile.get("blocked_uri_patterns", []):
                if pattern.lower() in normalized_uri:
                    return f"WAF blocked malicious URI pattern '{pattern}'."

        if packet.dns_query:
            blocked_domains = {d.lower() for d in profile.get("blocked_domains", [])}
            if packet.dns_query.lower() in blocked_domains:
                return f"DNS sinkhole blocked malicious domain '{packet.dns_query}'."

        if profile.get("require_mtls") and not packet.tls_mtls_verified:
            return "L7 policy requires verified mutual TLS (mTLS) client certificate."
        if profile.get("require_oidc_token") and not packet.oidc_verified:
            return "L7 policy requires verified OIDC/JWT identity token."
        if profile.get("require_mfa") and not packet.mfa_verified:
            return "L7 PAM policy requires active MFA verification."
        if profile.get("require_starttls") and not packet.starttls_active:
            return "L7 SMTP policy requires STARTTLS encryption."
        if profile.get("require_sandbox_clean") and not packet.sandbox_clean:
            return "L7 SEG gate requires clean Zero-Day Sandbox verdict before internal relay."

        return None

    def audit_rules(self) -> PolicyAuditReport:
        """Analyze firewall rules for priority shadowing and boundary coverage."""
        shadowed: list[tuple[str, str]] = []
        rules_by_boundary: dict[str, int] = {b.id: 0 for b in self.topology.boundaries}

        for rule in self.sorted_rules:
            rules_by_boundary[rule.boundary] = rules_by_boundary.get(rule.boundary, 0) + 1

        for idx, higher in enumerate(self.sorted_rules):
            h_src = ipaddress.ip_network(higher.source_cidr, strict=False)
            h_dst = ipaddress.ip_network(higher.dest_cidr, strict=False)
            for lower in self.sorted_rules[idx + 1 :]:
                if higher.source_zone not in {"ANY", lower.source_zone}:
                    continue
                if higher.dest_zone not in {"ANY", lower.dest_zone}:
                    continue
                if higher.protocol not in {"ANY", lower.protocol}:
                    continue
                l_src = ipaddress.ip_network(lower.source_cidr, strict=False)
                l_dst = ipaddress.ip_network(lower.dest_cidr, strict=False)
                if not (l_src.subnet_of(h_src) and l_dst.subnet_of(h_dst)):  # type: ignore[arg-type]
                    continue
                if not higher.dest_ports or (
                    lower.dest_ports and set(lower.dest_ports).issubset(set(higher.dest_ports))
                ):
                    shadowed.append((higher.id, lower.id))

        uncovered = [bnd_id for bnd_id, count in rules_by_boundary.items() if count == 0]
        return PolicyAuditReport(
            total_rules=len(self.sorted_rules),
            shadowed_rules=shadowed,
            uncovered_boundaries=uncovered,
            rules_by_boundary=rules_by_boundary,
        )
