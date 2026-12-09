"""Hybrid IDS/IPS Deployment Engine (NIPS + Passive NIDS + Host/eBPF HIDS)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from src.config import IDSConfig, IDSSensor, IDSSignature


@dataclass(frozen=True)
class TelemetryEvent:
    """Network or host-level event inspected by placed IDS/IPS sensors."""

    event_id: str
    zone: str
    source_ip: str
    host_id: str
    payload_or_behavior: str
    is_encrypted_tls: bool = False
    channel: Literal["network", "host"] = "network"


@dataclass
class IDSAlert:
    """Alert or prevention action emitted by an IDS/IPS sensor."""

    sensor_id: str
    sensor_type: str
    signature_id: str
    signature_name: str
    severity: str
    action_taken: str
    mitre_technique: str
    zone: str
    host_id: str


@dataclass
class IDSInspectionResult:
    """Combined inspection outcome across all sensors covering the target zone."""

    blocked: bool
    quarantined_host: str | None = None
    alerts: list[IDSAlert] = field(default_factory=list)


class HybridIDSIPSManager:
    """Coordinates NIPS, passive TAP NIDS, and HIDS/eBPF sensors across hybrid boundaries."""

    def __init__(self, config: IDSConfig) -> None:
        self.config = config
        self.sensors_by_zone: dict[str, list[IDSSensor]] = {}
        for sensor in config.sensors:
            self.sensors_by_zone.setdefault(sensor.placement_zone, []).append(sensor)

    def inspect_event(self, event: TelemetryEvent) -> IDSInspectionResult:
        """Evaluate network or host telemetry against sensors deployed in the target zone."""
        sensors = self._select_applicable_sensors(event)
        alerts: list[IDSAlert] = []
        blocked = False
        quarantined_host: str | None = None
        lower_payload = event.payload_or_behavior.lower()

        for sensor in sensors:
            # Network sensors without decryption cannot inspect raw encrypted host payloads
            if sensor.sensor_type in {"NIDS", "NIPS"} and event.is_encrypted_tls and event.channel == "host":
                continue

            for sig in self.config.signatures:
                if sensor.sensor_type not in sig.sensor_targets:
                    continue
                if sig.pattern.lower() not in lower_payload:
                    continue

                alerts.append(
                    IDSAlert(
                        sensor_id=sensor.id,
                        sensor_type=sensor.sensor_type,
                        signature_id=sig.id,
                        signature_name=sig.name,
                        severity=sig.severity,
                        action_taken=sig.action,
                        mitre_technique=sig.mitre_technique,
                        zone=event.zone,
                        host_id=event.host_id,
                    )
                )
                if sig.action in {"DROP", "ALERT_AND_BLOCK", "KILL_PROCESS"}:
                    blocked = True
                if sig.action == "QUARANTINE_HOST":
                    blocked = True
                    quarantined_host = event.host_id

        return IDSInspectionResult(blocked=blocked, quarantined_host=quarantined_host, alerts=alerts)

    def _select_applicable_sensors(self, event: TelemetryEvent) -> list[IDSSensor]:
        zone_sensors = list(self.sensors_by_zone.get(event.zone, []))
        # Cloud inspection VPC NIPS inspects hybrid cross-boundary traffic targeting cloud tiers
        if event.channel == "network" and event.zone.startswith("cloud_") and event.zone != "cloud_inspection_vpc":
            zone_sensors.extend(self.sensors_by_zone.get("cloud_inspection_vpc", []))
        return zone_sensors

    def placement_coverage_summary(self) -> dict[str, list[dict[str, object]]]:
        """Summarize NIPS/NIDS/HIDS placement and mutual blind-spot compensation."""
        return {
            sensor.sensor_type: [
                {
                    "id": s.id,
                    "zone": s.placement_zone,
                    "mode": s.mode,
                    "compensated_by": s.limitations_compensated_by,
                }
                for s in self.config.sensors
                if s.sensor_type == sensor.sensor_type
            ]
            for sensor in self.config.sensors
        }
