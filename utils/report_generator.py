"""Professional PDF security report generator using fpdf2 and matplotlib."""

from __future__ import annotations

import os
import tempfile
from collections import Counter
from typing import List, Sequence

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from fpdf import FPDF
from fpdf.enums import XPos, YPos

from core.packet_analyzer import PacketRecord
from core.threat_detector import ThreatAlert
from core.threat_scoring import ThreatScoreResult
from utils.helpers import format_bytes, format_duration, now_utc_iso


def _safe_pdf_text(text: object) -> str:
    """Normalize text for built-in Helvetica PDF font (latin-1 safe)."""
    return str(text or "").encode("latin-1", errors="replace").decode("latin-1")


class _NetSentryPDF(FPDF):
    def header(self) -> None:
        self.set_fill_color(13, 19, 33)
        self.rect(0, 0, 210, 22, "F")
        self.set_font("Helvetica", "B", 14)
        self.set_text_color(0, 212, 255)
        self.set_xy(12, 5)
        self.cell(0, 8, "NetSentry - Network Traffic Analysis Report", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(180, 196, 220)
        self.set_xy(12, 13)
        self.cell(
            0,
            5,
            f"Generated: {now_utc_iso()} | Educational SOC Telemetry (Metadata Only)",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        self.set_xy(self.l_margin, 26)

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(110, 125, 145)
        self.cell(0, 8, f"NetSentry Security Analyzer | Page {self.page_no()}", align="C")


def _generate_charts(packets: Sequence[PacketRecord], tmp_dir: str) -> List[str]:
    """Render high-DPI PNG charts for embedding into the PDF report."""
    chart_paths: List[str] = []
    if not packets:
        return chart_paths

    plt.style.use("dark_background")

    proto_counts = Counter(p.protocol for p in packets)
    fig, ax = plt.subplots(figsize=(5.5, 3.2), dpi=150)
    fig.patch.set_facecolor("#0D1321")
    ax.set_facecolor("#111A2E")
    labels = list(proto_counts.keys())
    values = list(proto_counts.values())
    colors = ["#00D4FF", "#3B82F6", "#10B981", "#F59E0B", "#8B5CF6", "#EC4899"]
    ax.pie(
        values,
        labels=labels,
        autopct="%1.1f%%",
        startangle=140,
        colors=colors[: len(labels)],
        textprops={"color": "#E6EDF7", "fontsize": 8},
    )
    ax.set_title("Protocol Distribution", color="#00D4FF", fontsize=11, fontweight="bold")
    proto_path = os.path.join(tmp_dir, "protocol_dist.png")
    fig.tight_layout()
    fig.savefig(proto_path, facecolor=fig.get_facecolor())
    plt.close(fig)
    chart_paths.append(proto_path)

    src_counts = Counter(p.src_ip for p in packets).most_common(6)
    if src_counts:
        fig, ax = plt.subplots(figsize=(5.5, 3.2), dpi=150)
        fig.patch.set_facecolor("#0D1321")
        ax.set_facecolor("#111A2E")
        ips = [item[0] for item in reversed(src_counts)]
        counts = [item[1] for item in reversed(src_counts)]
        ax.barh(ips, counts, color="#3B82F6", edgecolor="#00D4FF", linewidth=0.7)
        ax.set_title("Top Communicating Source IPs", color="#00D4FF", fontsize=11, fontweight="bold")
        ax.set_xlabel("Packet Count", color="#8B9BB4", fontsize=8)
        ax.tick_params(colors="#E6EDF7", labelsize=8)
        ip_path = os.path.join(tmp_dir, "top_ips.png")
        fig.tight_layout()
        fig.savefig(ip_path, facecolor=fig.get_facecolor())
        plt.close(fig)
        chart_paths.append(ip_path)

    return chart_paths


def generate_pdf_report(
    packets: Sequence[PacketRecord],
    alerts: Sequence[ThreatAlert],
    score_result: ThreatScoreResult,
    session_source: str = "Active Capture Session",
    capture_mode: str = "Demo Mode",
    duration_seconds: float = 0.0,
) -> bytes:
    """Build a polished PDF analysis report and return raw PDF bytes."""
    pdf = _NetSentryPDF()
    pdf.set_margins(12, 26, 12)
    pdf.set_auto_page_break(auto=True, margin=16)
    pdf.add_page()

    total_packets = len(packets)
    total_bytes = sum(p.size for p in packets)
    unique_src = len({p.src_ip for p in packets})
    unique_dst = len({p.dst_ip for p in packets})
    is_sim = any(p.is_simulated for p in packets) or score_result.is_simulated
    usable_w = pdf.epw

    if is_sim:
        pdf.set_fill_color(245, 158, 11)
        pdf.set_text_color(15, 23, 42)
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(
            usable_w,
            7,
            _safe_pdf_text("NOTICE: This report includes SIMULATED Demo Mode telemetry for educational demonstration."),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
            fill=True,
        )
        pdf.ln(3)

    # Section 1: Capture Session Summary
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(17, 26, 46)
    pdf.cell(usable_w, 8, "1. Capture Session Details", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(40, 50, 70)
    details = [
        f"Source / Interface: {session_source}",
        f"Analysis Mode: {capture_mode}",
        f"Capture Duration: {format_duration(duration_seconds)}",
        f"Total Packets Analyzed: {total_packets:,}",
        f"Total Data Transferred: {format_bytes(total_bytes)}",
        f"Unique Source IPs: {unique_src} | Unique Destination IPs: {unique_dst}",
    ]
    for line in details:
        pdf.cell(usable_w, 6, _safe_pdf_text(line), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)

    # Section 2: NetSentry Threat Score
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(17, 26, 46)
    pdf.cell(usable_w, 8, "2. NetSentry Threat Score & Assessment", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "B", 11)
    if score_result.risk_level == "High":
        pdf.set_text_color(220, 38, 38)
    elif score_result.risk_level == "Medium":
        pdf.set_text_color(217, 119, 6)
    else:
        pdf.set_text_color(5, 150, 105)
    pdf.cell(
        usable_w,
        7,
        _safe_pdf_text(f"Threat Score: {score_result.score}/100 ({score_result.risk_level} Risk)"),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(40, 50, 70)
    pdf.multi_cell(usable_w, 5, _safe_pdf_text(score_result.explanation), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "I", 8.5)
    pdf.set_text_color(95, 110, 130)
    pdf.multi_cell(usable_w, 4.5, _safe_pdf_text(score_result.disclaimer), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(3)

    # Section 3: Protocol & Top Talkers Summary + Charts
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(17, 26, 46)
    pdf.cell(usable_w, 8, "3. Traffic Statistics & Visualizations", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    proto_counts = Counter(p.protocol for p in packets)
    proto_summary = ", ".join(f"{k}: {v}" for k, v in proto_counts.most_common()) or "No packets"
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(40, 50, 70)
    pdf.multi_cell(usable_w, 5, _safe_pdf_text(f"Protocol Breakdown: {proto_summary}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    top_src = Counter(p.src_ip for p in packets).most_common(5)
    top_dst = Counter(p.dst_ip for p in packets).most_common(5)
    pdf.multi_cell(
        usable_w,
        5,
        _safe_pdf_text("Top Source IPs: " + (", ".join(f"{ip} ({cnt})" for ip, cnt in top_src) or "None")),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.multi_cell(
        usable_w,
        5,
        _safe_pdf_text("Top Destination IPs: " + (", ".join(f"{ip} ({cnt})" for ip, cnt in top_dst) or "None")),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.ln(2)

    with tempfile.TemporaryDirectory() as tmp_dir:
        charts = _generate_charts(packets, tmp_dir)
        if charts:
            y_start = pdf.get_y()
            if y_start > 205:
                pdf.add_page()
                y_start = pdf.get_y()
            x_positions = [12, 108]
            for idx, path in enumerate(charts[:2]):
                pdf.image(path, x=x_positions[idx], y=y_start, w=90)
            pdf.set_y(y_start + 56)

    # Section 4: Detected Suspicious Activities
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(17, 26, 46)
    pdf.cell(usable_w, 8, f"4. Detected Suspicious Indicators ({len(alerts)})", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(40, 50, 70)

    if not alerts:
        pdf.cell(usable_w, 6, "No heuristic alerts were triggered during this session.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    else:
        for alert in alerts[:15]:
            sim_tag = "[SIMULATED] " if alert.is_simulated else ""
            header_line = (
                f"{sim_tag}[{alert.severity.upper()}] {alert.alert_id} - {alert.alert_type} "
                f"({alert.source_ip} -> {alert.destination_ip})"
            )
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "B", 9)
            pdf.multi_cell(usable_w, 5, _safe_pdf_text(header_line), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "", 8.5)
            pdf.multi_cell(usable_w, 4.5, _safe_pdf_text(f"Reason: {alert.reason}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
            pdf.ln(1.5)

    # Section 5: Security Recommendations
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(17, 26, 46)
    pdf.cell(usable_w, 8, "5. Security Recommendations", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(40, 50, 70)
    recs: List[str] = [
        "- Audit any flagged source IPs against authorized scanners, management hosts, and scheduled services.",
        "- Restrict inbound access to sensitive ports (22, 23, 445, 3389, 4444) using host and perimeter firewalls.",
        "- Replace legacy cleartext protocols (Telnet, FTP) with encrypted alternatives (SSH, SFTP).",
        "- Configure SYN cookies and rate-limiting on internet-facing services if elevated SYN activity persists.",
        "- Retain baseline traffic profiles so future Traffic Burst alerts can be triaged accurately.",
    ]
    for rec in recs:
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(usable_w, 5, _safe_pdf_text(rec), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    raw = pdf.output()
    return bytes(raw) if isinstance(raw, (bytes, bytearray)) else raw.encode("latin-1")
