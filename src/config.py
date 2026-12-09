"""Configuration paths, Pydantic schemas, and cross-config integrity validation."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = PROJECT_ROOT / "configs"
DIAGRAM_DIR = PROJECT_ROOT / "diagrams"
REPORT_DIR = PROJECT_ROOT / "reports"


class Zone(BaseModel):
    """Network security zone definition."""

    id: str
    name: str
    environment: Literal["external", "on_premises", "hybrid_link", "cloud"]
    trust_level: str
    cidr: str
    gateway: str | None = None
    vpc_cidr: str | None = None
    description: str
    components: list[str] = Field(default_factory=list)

    @field_validator("cidr", "vpc_cidr")
    @classmethod
    def validate_cidr(cls, value: str | None) -> str | None:
        if value is not None:
            ipaddress.ip_network(value, strict=False)
        return value


class Boundary(BaseModel):
    """Trust boundary between two network zones."""

    id: str
    name: str
    source_zone: str
    target_zone: str
    controls: list[str]


class TopologyConfig(BaseModel):
    """Complete hybrid cloud network topology specification."""

    organization: str
    version: str
    zones: list[Zone]
    boundaries: list[Boundary]

    @model_validator(mode="after")
    def validate_topology_integrity(self) -> TopologyConfig:
        zone_ids = {z.id for z in self.zones}
        if len(zone_ids) != len(self.zones):
            raise ValueError("Duplicate zone IDs detected in topology configuration.")

        for bnd in self.boundaries:
            if bnd.source_zone not in zone_ids:
                raise ValueError(f"Boundary {bnd.id} references unknown source_zone '{bnd.source_zone}'.")
            if bnd.target_zone not in zone_ids:
                raise ValueError(f"Boundary {bnd.id} references unknown target_zone '{bnd.target_zone}'.")

        # Verify internal/cloud zone CIDRs do not overlap one another
        non_external = [
            (z.id, ipaddress.ip_network(z.cidr, strict=False))
            for z in self.zones
            if z.environment != "external"
        ]
        for idx, (id_a, net_a) in enumerate(non_external):
            for id_b, net_b in non_external[idx + 1 :]:
                if net_a.overlaps(net_b):
                    raise ValueError(f"Overlapping CIDRs between zones '{id_a}' ({net_a}) and '{id_b}' ({net_b}).")
        return self

    def zone_map(self) -> dict[str, Zone]:
        return {z.id: z for z in self.zones}


class StatefulInspectionConfig(BaseModel):
    """Global stateful packet inspection configuration."""

    enabled: bool = True
    drop_invalid_state: bool = True
    allow_established_related: bool = True
    session_timeout_seconds: dict[str, int] = Field(default_factory=dict)


class FirewallRule(BaseModel):
    """Single stateful and L7-aware firewall rule."""

    id: str
    boundary: str
    priority: int
    source_zone: str
    source_cidr: str
    dest_zone: str
    dest_cidr: str
    protocol: Literal["TCP", "UDP", "ICMP", "ANY"]
    dest_ports: list[int] = Field(default_factory=list)
    action: Literal["ALLOW", "DENY"]
    stateful_track: bool = True
    app_layer_profile: dict[str, Any] = Field(default_factory=dict)
    log_level: Literal["INFO", "HIGH", "CRITICAL"] = "INFO"
    rationale: str

    @field_validator("source_cidr", "dest_cidr")
    @classmethod
    def validate_rule_cidr(cls, value: str) -> str:
        ipaddress.ip_network(value, strict=False)
        return value

    @field_validator("dest_ports")
    @classmethod
    def validate_ports(cls, ports: list[int]) -> list[int]:
        for port in ports:
            if not 1 <= port <= 65535:
                raise ValueError(f"Invalid TCP/UDP port: {port}")
        return ports


class FirewallConfig(BaseModel):
    """Full firewall ruleset across all trust boundaries."""

    default_policy: Literal["DENY", "ALLOW"] = "DENY"
    stateful_inspection: StatefulInspectionConfig
    rules: list[FirewallRule]

    @model_validator(mode="after")
    def validate_unique_ids(self) -> FirewallConfig:
        ids = [r.id for r in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate firewall rule IDs detected.")
        return self


class IDSSensor(BaseModel):
    """NIDS, NIPS, or HIDS sensor placement specification."""

    id: str
    name: str
    sensor_type: Literal["NIDS", "NIPS", "HIDS"]
    mode: str
    placement_zone: str
    location: str
    visibility_scope: list[str]
    capabilities: list[str]
    justification: str
    limitations_compensated_by: list[str] = Field(default_factory=list)


class IDSSignature(BaseModel):
    """Detection/prevention rule signature."""

    id: str
    name: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    pattern: str
    sensor_targets: list[Literal["NIDS", "NIPS", "HIDS"]]
    action: Literal["ALERT", "DROP", "ALERT_AND_BLOCK", "QUARANTINE_HOST", "KILL_PROCESS"]
    mitre_technique: str


class IDSConfig(BaseModel):
    """Complete IDS/IPS deployment and signature catalog."""

    sensors: list[IDSSensor]
    signatures: list[IDSSignature]


class RiskEntry(BaseModel):
    """Risk register threat item."""

    id: str
    threat: str
    attack_vector: str
    mitre_attack: str
    likelihood: Literal["Low", "Medium", "High"]
    impact: Literal["Low", "Medium", "High", "Critical"]
    inherent_risk: Literal["Low", "Medium", "High", "Critical"]
    mitigation_controls: list[str]
    residual_risk: Literal["Low", "Medium", "High"]


class RiskRegisterConfig(BaseModel):
    """Risk assessment table configuration."""

    risk_register: list[RiskEntry]


class BlueprintBundle(BaseModel):
    """Aggregated and cross-validated defense blueprint configuration."""

    topology: TopologyConfig
    firewall: FirewallConfig
    ids: IDSConfig
    risks: RiskRegisterConfig

    @model_validator(mode="after")
    def cross_validate(self) -> BlueprintBundle:
        zone_ids = set(self.topology.zone_map().keys())
        boundary_ids = {b.id for b in self.topology.boundaries}
        sensor_ids = {s.id for s in self.ids.sensors}

        for rule in self.firewall.rules:
            if rule.boundary not in boundary_ids:
                raise ValueError(f"Rule {rule.id} references unknown boundary '{rule.boundary}'.")
            if rule.source_zone != "ANY" and rule.source_zone not in zone_ids:
                raise ValueError(f"Rule {rule.id} references unknown source_zone '{rule.source_zone}'.")
            if rule.dest_zone != "ANY" and rule.dest_zone not in zone_ids:
                raise ValueError(f"Rule {rule.id} references unknown dest_zone '{rule.dest_zone}'.")

        for sensor in self.ids.sensors:
            if sensor.placement_zone not in zone_ids:
                raise ValueError(f"Sensor {sensor.id} references unknown zone '{sensor.placement_zone}'.")
            for comp in sensor.limitations_compensated_by:
                if comp not in sensor_ids:
                    raise ValueError(f"Sensor {sensor.id} references unknown compensating sensor '{comp}'.")
        return self


def _load_yaml(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Expected mapping in YAML file: {path}")
    return data


def load_blueprint_bundle(config_dir: Path = CONFIG_DIR) -> BlueprintBundle:
    """Load and cross-validate all hybrid cloud defense YAML configurations."""
    topology = TopologyConfig(**_load_yaml(config_dir / "topology.yaml"))
    firewall = FirewallConfig(**_load_yaml(config_dir / "firewall_rules.yaml"))
    ids = IDSConfig(**_load_yaml(config_dir / "ids_sensors.yaml"))
    risks = RiskRegisterConfig(**_load_yaml(config_dir / "risk_register.yaml"))
    return BlueprintBundle(topology=topology, firewall=firewall, ids=ids, risks=risks)
