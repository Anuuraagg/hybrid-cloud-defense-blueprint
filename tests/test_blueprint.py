"""Unit and integration tests verifying every requirement of the Hybrid Cloud Layered Defense Blueprint."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from src.blueprint_runner import run_pipeline
from src.config import CONFIG_DIR, load_blueprint_bundle
from src.diagram_generator import generate_drawio_diagram, generate_png_diagram
from src.firewall import PacketContext, StatefulL7Firewall
from src.ids_ips import HybridIDSIPSManager, TelemetryEvent
from src.malware_defense import (
    EmailSubmission,
    EndpointEDR,
    EndpointExecutionEvent,
    SecureEmailGateway,
    ZeroDaySandbox,
)


def test_configs_validate_and_cover_required_zones() -> None:
    bundle = load_blueprint_bundle(CONFIG_DIR)
    zones = bundle.topology.zone_map()
    assert "onprem_dmz" in zones
    assert any(z.environment == "on_premises" and "Users" in z.name for z in bundle.topology.zones)
    assert any(z.environment == "on_premises" and "App & DB" in z.name for z in bundle.topology.zones)
    assert "cloud_private_app" in zones and "cloud_isolated_data" in zones
    assert len(bundle.risks.risk_register) >= 5


def test_firewall_policy_audit_has_no_shadowing_or_gaps() -> None:
    bundle = load_blueprint_bundle(CONFIG_DIR)
    fw = StatefulL7Firewall(bundle.firewall, bundle.topology)
    audit = fw.audit_rules()
    assert audit.is_clean, f"Shadowed={audit.shadowed_rules}, Uncovered={audit.uncovered_boundaries}"


def test_stateful_and_l7_firewall_enforcement() -> None:
    bundle = load_blueprint_bundle(CONFIG_DIR)
    fw = StatefulL7Firewall(bundle.firewall, bundle.topology)

    # Invalid state must always drop
    invalid = fw.evaluate(
        PacketContext(
            source_ip="203.0.113.10",
            dest_ip="10.10.10.10",
            source_zone="external",
            dest_zone="onprem_dmz",
            protocol="TCP",
            dest_port=443,
            connection_state="INVALID",
        )
    )
    assert invalid.action == "DENY"
    assert invalid.inspection_layer == "STATEFUL"

    # L7 WAF must block SQLi URI even on allowed TCP/443
    sqli = fw.evaluate(
        PacketContext(
            source_ip="203.0.113.10",
            dest_ip="10.10.10.10",
            source_zone="external",
            dest_zone="onprem_dmz",
            protocol="TCP",
            dest_port=443,
            app_id="https-tls1.3",
            http_method="GET",
            uri_path="/search?q=1+union+select+password+from+users",
        )
    )
    assert sqli.action == "DENY"
    assert sqli.inspection_layer == "L7_APP"

    # Unverified mTLS from DMZ to Internal App must be rejected at L7
    no_mtls = fw.evaluate(
        PacketContext(
            source_ip="10.10.10.10",
            dest_ip="10.20.20.20",
            source_zone="onprem_dmz",
            dest_zone="onprem_app_db",
            protocol="TCP",
            dest_port=8443,
            app_id="mtls-rest-api",
            tls_mtls_verified=False,
        )
    )
    assert no_mtls.action == "DENY"


def test_ids_ips_hybrid_coverage_and_encryption_compensation() -> None:
    bundle = load_blueprint_bundle(CONFIG_DIR)
    ids = HybridIDSIPSManager(bundle.ids)
    summary = ids.placement_coverage_summary()
    assert {"NIPS", "NIDS", "HIDS"}.issubset(summary.keys())

    # Encrypted host-level LSASS attack is caught by HIDS even when network channel is TLS-encrypted
    res = ids.inspect_event(
        TelemetryEvent(
            event_id="T-HIDS-1",
            zone="onprem_users",
            source_ip="10.20.10.50",
            host_id="wks-01",
            payload_or_behavior="powershell_enc_lsass",
            is_encrypted_tls=True,
            channel="host",
        )
    )
    assert res.blocked
    assert res.quarantined_host == "wks-01"
    assert any(a.sensor_type == "HIDS" for a in res.alerts)


def test_malware_closed_loop_sandbox_to_firewall_and_edr() -> None:
    bundle = load_blueprint_bundle(CONFIG_DIR)
    fw = StatefulL7Firewall(bundle.firewall, bundle.topology)
    sandbox = ZeroDaySandbox()
    edr = EndpointEDR()
    seg = SecureEmailGateway(sandbox=sandbox, edr=edr, firewall=fw)

    mal_hash = "deadbeef" * 8
    email_res = seg.process_email(
        EmailSubmission(
            sender_domain="attacker.example",
            recipient="user@enterprise.local",
            spf_pass=True,
            dkim_pass=True,
            dmarc_aligned=True,
            attachment_name="urgent.docm",
            attachment_sha256=mal_hash,
            attachment_behaviors=["lsass_memory_read", "c2_http_beacon"],
            embedded_c2_ip="198.51.100.99",
            embedded_c2_domain="evil-c2-sync.bad",
            contains_macros=True,
        )
    )
    assert email_res.disposition == "QUARANTINED_MALWARE"
    assert email_res.iocs_propagated

    # Clean macro document is sanitized via CDR rather than blocked
    cdr_res = seg.process_email(
        EmailSubmission(
            sender_domain="trusted.example",
            recipient="user@enterprise.local",
            spf_pass=True,
            dkim_pass=True,
            dmarc_aligned=True,
            attachment_name="report.xlsm",
            attachment_sha256="0" * 64,
            attachment_behaviors=[],
            contains_macros=True,
        )
    )
    assert cdr_res.disposition == "CDR_SANITIZED_DELIVERED"

    # Firewall DNS sinkhole & EDR hash block now enforce the learned IOCs
    dns_check = fw.evaluate(
        PacketContext(
            source_ip="10.10.10.40",
            dest_ip="8.8.8.8",
            source_zone="onprem_dmz",
            dest_zone="external",
            protocol="UDP",
            dest_port=53,
            dns_query="evil-c2-sync.bad",
        )
    )
    assert dns_check.action == "DENY"
    edr_check = edr.inspect_execution(
        EndpointExecutionEvent(host_id="wks-02", file_sha256=mal_hash, process_name="bad.exe")
    )
    assert edr_check.action == "BLOCK_AND_QUARANTINE_FILE"


def test_diagram_and_full_pipeline_artifacts(tmp_path: Path) -> None:
    bundle = load_blueprint_bundle(CONFIG_DIR)
    drawio_file = generate_drawio_diagram(bundle, tmp_path / "test_topology.drawio")
    png_file = generate_png_diagram(bundle, tmp_path / "test_topology.png")

    assert drawio_file.exists() and drawio_file.stat().st_size > 1000
    assert png_file.exists() and png_file.stat().st_size > 10000

    # Verify generated .drawio is valid mxfile XML containing DMZ, internal, and cloud VPC nodes
    root = ET.parse(drawio_file).getroot()
    assert root.tag == "mxfile"
    xml_text = drawio_file.read_text(encoding="utf-8")
    assert "zone_onprem_dmz" in xml_text
    assert "zone_onprem_app_db" in xml_text
    assert "zone_cloud_private_app" in xml_text

    # Run full pipeline into tmp_path reports & diagrams
    result = run_pipeline(
        config_dir=CONFIG_DIR,
        diagram_dir=tmp_path / "diagrams",
        report_dir=tmp_path / "reports",
    )
    sim = result["simulation"]
    assert sim["passed_scenarios"] == sim["total_scenarios"] == 8
    assert (tmp_path / "reports" / "blueprint_audit.md").exists()
    assert (tmp_path / "reports" / "simulation_results.json").exists()
