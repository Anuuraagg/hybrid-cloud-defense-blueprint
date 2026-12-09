"""Generate native draw.io (.drawio) XML and high-resolution PNG network topology diagrams."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import matplotlib.patches as patches
import matplotlib.pyplot as plt

from src.config import DIAGRAM_DIR, BlueprintBundle


# Fixed layout coordinates (x, y, w, h) in draw.io canvas space for deterministic, overlap-free diagrams
_ZONE_LAYOUT: dict[str, dict[str, object]] = {
    "external": {
        "x": 40,
        "y": 40,
        "w": 220,
        "h": 540,
        "fill": "#f8cecc",
        "stroke": "#b85450",
    },
    "onprem_dmz": {
        "x": 340,
        "y": 40,
        "w": 260,
        "h": 250,
        "fill": "#ffe6cc",
        "stroke": "#d79b00",
    },
    "onprem_users": {
        "x": 340,
        "y": 330,
        "w": 260,
        "h": 250,
        "fill": "#dae8fc",
        "stroke": "#6c8ebf",
    },
    "onprem_app_db": {
        "x": 660,
        "y": 40,
        "w": 270,
        "h": 250,
        "fill": "#d5e8d4",
        "stroke": "#82b366",
    },
    "onprem_soc_mgmt": {
        "x": 660,
        "y": 330,
        "w": 270,
        "h": 250,
        "fill": "#e1d5e7",
        "stroke": "#9673a6",
    },
    "hybrid_interconnect": {
        "x": 970,
        "y": 115,
        "w": 225,
        "h": 115,
        "fill": "#fff2cc",
        "stroke": "#d6b656",
    },
    "cloud_inspection_vpc": {
        "x": 1265,
        "y": 65,
        "w": 260,
        "h": 210,
        "fill": "#e1d5e7",
        "stroke": "#9673a6",
    },
    "cloud_public": {
        "x": 1575,
        "y": 40,
        "w": 275,
        "h": 160,
        "fill": "#ffe6cc",
        "stroke": "#d79b00",
    },
    "cloud_private_app": {
        "x": 1575,
        "y": 230,
        "w": 275,
        "h": 170,
        "fill": "#d5e8d4",
        "stroke": "#82b366",
    },
    "cloud_isolated_data": {
        "x": 1575,
        "y": 430,
        "w": 275,
        "h": 150,
        "fill": "#f5f5f5",
        "stroke": "#666666",
    },
}

_EDGE_DEFINITIONS: list[tuple[str, str, str, str]] = [
    ("external", "onprem_dmz", "fw-onprem-edge\nTLS 1.3 + WAF + Inline NIPS\nTCP 443 / SMTP 25,587", "#b85450"),
    ("external", "cloud_public", "Cloud Edge WAF + Shield\nHTTPS 443 Only (OWASP CRS)", "#b85450"),
    ("onprem_dmz", "onprem_app_db", "fw-onprem-core\nmTLS 8443 + CDR Clean Mail\n(DMZ -> DB Blocked)", "#d79b00"),
    ("onprem_dmz", "onprem_soc_mgmt", "Sandbox API (TCP 443)\nUnknown Attachment Detonation", "#9673a6"),
    ("onprem_users", "onprem_app_db", "fw-onprem-core\nOIDC HTTPS 443/8443\n(Direct DB & SMB/445 Blocked)", "#6c8ebf"),
    ("onprem_soc_mgmt", "onprem_app_db", "PAM Bastion MFA + SIEM TLS\nOut-of-Band Control Plane", "#9673a6"),
    ("onprem_app_db", "hybrid_interconnect", "IPsec IKEv2 + BGP\nAES-256-GCM", "#d6b656"),
    ("hybrid_interconnect", "cloud_inspection_vpc", "Transit Gateway\nGWLB + Suricata NIPS", "#9673a6"),
    ("cloud_inspection_vpc", "cloud_private_app", "mTLS 8443\n(SMB/RDP & User->Data Blocked)", "#82b366"),
    ("cloud_public", "cloud_private_app", "Stateful SG + NACL\nJWT Verified TCP 8080", "#d79b00"),
    ("cloud_private_app", "cloud_isolated_data", "Stateful SG + PrivateLink\nRDS 5432 / KMS 443 (No IGW)", "#666666"),
]


def _add_drawio_cell(
    root_node: ET.Element,
    cell_id: str,
    value: str,
    style: str,
    x: int,
    y: int,
    w: int,
    h: int,
    parent: str = "1",
) -> None:
    cell = ET.SubElement(
        root_node,
        "mxCell",
        id=cell_id,
        value=value,
        style=style,
        vertex="1",
        parent=parent,
    )
    ET.SubElement(
        cell,
        "mxGeometry",
        attrib={"x": str(x), "y": str(y), "width": str(w), "height": str(h), "as": "geometry"},
    )


def _add_drawio_edge(
    root_node: ET.Element,
    edge_id: str,
    source_id: str,
    target_id: str,
    label: str,
    stroke_color: str,
) -> None:
    style = (
        f"edgeStyle=orthogonalEdgeStyle;rounded=1;orthogonalLoop=1;jettySize=auto;"
        f"html=1;strokeWidth=2;strokeColor={stroke_color};fontSize=10;fontStyle=1;"
        f"labelBackgroundColor=#ffffff;"
    )
    cell = ET.SubElement(
        root_node,
        "mxCell",
        id=edge_id,
        value=label,
        style=style,
        edge="1",
        parent="1",
        source=source_id,
        target=target_id,
    )
    ET.SubElement(cell, "mxGeometry", attrib={"relative": "1", "as": "geometry"})


def generate_drawio_diagram(bundle: BlueprintBundle, output_path: Path) -> Path:
    """Build and write a native draw.io XML file representing the hybrid cloud topology."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    mxfile = ET.Element(
        "mxfile",
        host="app.diagrams.net",
        modified="2026-12-08T00:00:00.000Z",
        agent="hybrid_cloud_defense_blueprint",
        version="24.0.0",
        type="device",
    )
    diagram = ET.SubElement(mxfile, "diagram", id="hybrid-defense-topology", name="Hybrid Cloud Defense Blueprint")
    graph_model = ET.SubElement(
        diagram,
        "mxGraphModel",
        dx="1880",
        dy="980",
        grid="1",
        gridSize="10",
        guides="1",
        tooltips="1",
        connect="1",
        arrows="1",
        fold="1",
        page="1",
        pageScale="1",
        pageWidth="1900",
        pageHeight="700",
        math="0",
        shadow="0",
    )
    root_node = ET.SubElement(graph_model, "root")
    ET.SubElement(root_node, "mxCell", id="0")
    ET.SubElement(root_node, "mxCell", id="1", parent="0")

    # Background environment group containers
    _add_drawio_cell(
        root_node,
        "grp_onprem",
        "ON-PREMISES ENTERPRISE NETWORK (10.10.0.0/16 & 10.20.0.0/16)",
        "rounded=1;whiteSpace=wrap;html=1;fillColor=none;strokeColor=#333333;strokeWidth=2;dashed=1;verticalAlign=top;fontStyle=1;fontSize=12;",
        315,
        10,
        640,
        595,
    )
    _add_drawio_cell(
        root_node,
        "grp_cloud",
        "CLOUD PRODUCTION VPC (10.200.0.0/16) + INSPECTION HUB (10.100.0.0/24)",
        "rounded=1;whiteSpace=wrap;html=1;fillColor=none;strokeColor=#0066cc;strokeWidth=2;dashed=1;verticalAlign=top;fontStyle=1;fontSize=12;",
        1245,
        10,
        625,
        595,
    )

    sensors_by_zone: dict[str, list[str]] = {}
    for sensor in bundle.ids.sensors:
        sensors_by_zone.setdefault(sensor.placement_zone, []).append(f"[{sensor.sensor_type}] {sensor.id}")

    zone_cell_ids: dict[str, str] = {}
    for zone in bundle.topology.zones:
        layout = _ZONE_LAYOUT[zone.id]
        cell_id = f"zone_{zone.id}"
        zone_cell_ids[zone.id] = cell_id

        components_text = "<br/>".join(f"• {c}" for c in zone.components)
        sensor_badges = "<br/>".join(sensors_by_zone.get(zone.id, []))
        sensor_block = f"<br/><b>Sensors:</b><br/>{sensor_badges}" if sensor_badges else ""
        label = (
            f"<b>{zone.name}</b><br/>"
            f"<i>CIDR: {zone.cidr} | Trust: {zone.trust_level}</i><br/>"
            f"<hr/>{components_text}{sensor_block}"
        )
        style = (
            f"rounded=1;whiteSpace=wrap;html=1;fillColor={layout['fill']};"
            f"strokeColor={layout['stroke']};strokeWidth=2;align=left;verticalAlign=top;"
            f"spacing=8;fontSize=11;"
        )
        _add_drawio_cell(
            root_node,
            cell_id,
            label,
            style,
            int(layout["x"]),
            int(layout["y"]),
            int(layout["w"]),
            int(layout["h"]),
        )

    for idx, (src_zone, dst_zone, edge_label, color) in enumerate(_EDGE_DEFINITIONS, start=1):
        _add_drawio_edge(
            root_node,
            f"edge_{idx:02d}",
            zone_cell_ids[src_zone],
            zone_cell_ids[dst_zone],
            edge_label.replace("\n", "<br/>"),
            color,
        )

    # Legend box
    legend_text = (
        "<b>Defense-in-Depth Layers</b><br/>"
        "1. Stateful + L7 NGFW &amp; WAF at every boundary<br/>"
        "2. Inline NIPS (DMZ + Cloud GWLB) &amp; Passive TAP NIDS (Core)<br/>"
        "3. HIDS / EDR + eBPF Runtime (Endpoints, DMZ, Cloud)<br/>"
        "4. SEG DMARC/CDR + Zero-Day Sandbox -> Automated STIX IOC Push"
    )
    _add_drawio_cell(
        root_node,
        "legend_box",
        legend_text,
        "rounded=1;whiteSpace=wrap;html=1;fillColor=#ffffcc;strokeColor=#999900;align=left;verticalAlign=top;spacing=8;fontSize=11;",
        980,
        360,
        220,
        220,
    )

    tree = ET.ElementTree(mxfile)
    ET.indent(tree, space="  ")
    tree.write(output_path, encoding="utf-8", xml_declaration=True)
    return output_path


def generate_png_diagram(bundle: BlueprintBundle, output_path: Path) -> Path:
    """Render a clean, high-resolution PNG schematic matching the draw.io topology."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    fig, ax = plt.subplots(figsize=(21, 10), dpi=180)
    ax.set_xlim(0, 1900)
    ax.set_ylim(-55, 650)
    ax.invert_yaxis()
    ax.axis("off")

    fig.patch.set_facecolor("#ffffff")
    ax.set_title(
        "Hybrid Cloud Layered Defense Blueprint — Network Topology, Trust Boundaries & Sensors",
        fontsize=15,
        fontweight="bold",
        pad=14,
        color="#1a1a2e",
    )

    # Group boundary boxes
    onprem_grp = patches.FancyBboxPatch(
        (315, 15), 640, 595, boxstyle="round,pad=4", fill=False, edgecolor="#333333", linewidth=1.8, linestyle="--"
    )
    ax.add_patch(onprem_grp)
    ax.text(325, 32, "ON-PREMISES ENTERPRISE (VLANs 10 / 20 / 30 / 40)", fontsize=10, fontweight="bold", color="#333333")

    cloud_grp = patches.FancyBboxPatch(
        (1245, 15), 625, 595, boxstyle="round,pad=4", fill=False, edgecolor="#0055aa", linewidth=1.8, linestyle="--"
    )
    ax.add_patch(cloud_grp)
    ax.text(1255, 32, "CLOUD VPC (10.200.0.0/16) & INSPECTION HUB (10.100.0.0/24)", fontsize=10, fontweight="bold", color="#0055aa")

    sensors_by_zone: dict[str, list[str]] = {}
    for sensor in bundle.ids.sensors:
        sensors_by_zone.setdefault(sensor.placement_zone, []).append(f"[{sensor.sensor_type}] {sensor.id}")

    centers: dict[str, tuple[float, float]] = {}
    for zone in bundle.topology.zones:
        layout = _ZONE_LAYOUT[zone.id]
        x, y, w, h = int(layout["x"]), int(layout["y"]), int(layout["w"]), int(layout["h"])
        centers[zone.id] = (x + w / 2, y + h / 2)

        box = patches.FancyBboxPatch(
            (x, y),
            w,
            h,
            boxstyle="round,pad=4,rounding_size=8",
            facecolor=str(layout["fill"]),
            edgecolor=str(layout["stroke"]),
            linewidth=2.0,
        )
        ax.add_patch(box)

        lines = [zone.name, f"CIDR: {zone.cidr}", f"Trust: {zone.trust_level}", "-" * 24]
        lines.extend(f"* {comp}" for comp in zone.components)
        zone_sensors = sensors_by_zone.get(zone.id, [])
        if zone_sensors:
            lines.append("Sensors:")
            lines.extend(f"  {s}" for s in zone_sensors)

        ax.text(
            x + 10,
            y + 14,
            "\n".join(lines),
            fontsize=7.2,
            va="top",
            ha="left",
            color="#111111",
            family="monospace",
        )

    # Route External -> Cloud Public overhead so it does not cross On-Prem boxes
    ax.plot([150, 150, 1712], [40, -25, -25], color="#b85450", lw=2.0)
    ax.annotate(
        "",
        xy=(1712, 40),
        xytext=(1712, -25),
        arrowprops={"arrowstyle": "-|>", "color": "#b85450", "lw": 2.0},
    )
    ax.text(
        930,
        -25,
        "Cloud Edge WAF + Shield | HTTPS 443 Only (OWASP CRS)",
        fontsize=7.6,
        fontweight="bold",
        ha="center",
        va="center",
        color="#222222",
        bbox={"boxstyle": "round,pad=0.25", "facecolor": "#ffffff", "edgecolor": "#b85450"},
    )

    # Draw remaining boundary connectors with concise labels
    short_edges = [
        ("external", "onprem_dmz", "fw-edge\nTLS/WAF/NIPS", "#b85450", (260, 165), (340, 165)),
        ("onprem_dmz", "onprem_app_db", "fw-core\nmTLS 8443", "#d79b00", (600, 150), (660, 150)),
        ("onprem_dmz", "onprem_soc_mgmt", "Sandbox\nTCP 443", "#9673a6", (560, 290), (660, 390)),
        ("onprem_users", "onprem_app_db", "OIDC 443\nNo DB/SMB", "#6c8ebf", (560, 330), (660, 250)),
        ("onprem_soc_mgmt", "onprem_app_db", "PAM/SIEM", "#9673a6", (795, 330), (795, 290)),
        ("onprem_app_db", "hybrid_interconnect", "IPsec\nBGP", "#d6b656", (930, 170), (970, 170)),
        ("hybrid_interconnect", "cloud_inspection_vpc", "TGW\nGWLB+NIPS", "#9673a6", (1195, 170), (1265, 170)),
        ("cloud_inspection_vpc", "cloud_private_app", "mTLS 8443\nFiltered", "#82b366", (1525, 230), (1575, 290)),
        ("cloud_public", "cloud_private_app", "SG/JWT\nTCP 8080", "#d79b00", (1712, 200), (1712, 230)),
        ("cloud_private_app", "cloud_isolated_data", "PrivateLink\nRDS 5432", "#666666", (1712, 400), (1712, 430)),
    ]

    for _, _, label, color, start_pt, end_pt in short_edges:
        ax.annotate(
            "",
            xy=end_pt,
            xytext=start_pt,
            arrowprops={"arrowstyle": "-|>", "color": color, "lw": 2.0, "shrinkA": 2, "shrinkB": 2},
        )
        mid_x = (start_pt[0] + end_pt[0]) / 2
        mid_y = (start_pt[1] + end_pt[1]) / 2
        ax.text(
            mid_x,
            mid_y - 4,
            label,
            fontsize=7.2,
            fontweight="bold",
            ha="center",
            va="center",
            color="#222222",
            bbox={"boxstyle": "round,pad=0.2", "facecolor": "#ffffff", "edgecolor": color, "alpha": 0.92},
        )

    # Legend panel
    legend = patches.FancyBboxPatch(
        (980, 330), 220, 250, boxstyle="round,pad=4,rounding_size=8", facecolor="#ffffdf", edgecolor="#999900", linewidth=1.8
    )
    ax.add_patch(legend)
    legend_lines = [
        "LAYERED CONTROLS SUMMARY",
        "-" * 26,
        "1. Boundary Firewalls:",
        "   Stateful L3/L4 + L7 App-ID",
        "   Default-Deny across zones",
        "2. Hybrid IDS/IPS:",
        "   Inline NIPS (DMZ, GWLB)",
        "   Passive TAP NIDS (Core)",
        "   HIDS/EDR + eBPF (Hosts)",
        "3. Malware Countermeasures:",
        "   SEG DMARC + CDR",
        "   Zero-Day Sandbox -> IOCs",
        "   NGAV/EDR Auto-Quarantine",
    ]
    ax.text(990, 344, "\n".join(legend_lines), fontsize=7.8, va="top", ha="left", family="monospace", color="#222222")

    plt.tight_layout()
    fig.savefig(output_path, dpi=180, bbox_inches="tight")
    plt.close(fig)
    return output_path


def generate_all_diagrams(bundle: BlueprintBundle, diagram_dir: Path = DIAGRAM_DIR) -> tuple[Path, Path]:
    """Generate both the .drawio XML file and the .png schematic."""
    drawio_path = generate_drawio_diagram(bundle, diagram_dir / "hybrid_cloud_topology.drawio")
    png_path = generate_png_diagram(bundle, diagram_dir / "hybrid_cloud_topology.png")
    return drawio_path, png_path
