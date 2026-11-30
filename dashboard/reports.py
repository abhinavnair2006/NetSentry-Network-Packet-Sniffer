"""PDF & CSV Security Report Generation page for NetSentry."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import List

import streamlit as st

from core.packet_analyzer import PacketRecord
from core.pcap_handler import export_packets_csv
from core.threat_detector import ThreatAlert
from core.threat_scoring import ThreatScoreResult
from dashboard.styles import render_kpi_card, render_page_header
from utils.helpers import format_bytes, format_duration
from utils.report_generator import generate_pdf_report


def render_reports(
    packets: List[PacketRecord],
    alerts: List[ThreatAlert],
    score_result: ThreatScoreResult,
    source_name: str,
    mode_label: str,
    duration_seconds: float,
) -> None:
    """Render report preview and generate downloadable PDF and CSV security reports."""
    render_page_header(
        "Reports",
        "Compile executive PDF security summaries with charts, threat scores, and remediation advice.",
        badge_text="PDF REPORTING",
        badge_variant="cyan",
    )

    if not packets:
        st.warning(
            "**No packet data available.** Start a live capture, load sample traffic, or import a PCAP file "
            "before generating a report."
        )
        return

    session_title = st.text_input("Report Session Label", value=source_name or "NetSentry Analysis Session")
    st.caption("This label will appear in the PDF report header to identify the analysis session.")

    total_bytes = sum(p.size for p in packets)
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("Packets Included", f"{len(packets):,}", mode_label)
    with c2:
        render_kpi_card("Data Volume", format_bytes(total_bytes), f"Duration: {format_duration(duration_seconds)}")
    with c3:
        risk_color = "#EF4444" if score_result.risk_level == "High" else (
            "#F59E0B" if score_result.risk_level == "Medium" else "#10B981"
        )
        render_kpi_card("Threat Score", f"{score_result.score} / 100", f"{score_result.risk_level} Risk", risk_color)
    with c4:
        render_kpi_card("Alerts Included", f"{len(alerts)}", "Heuristic findings")

    with st.expander("📋 Preview Report Summary", expanded=True):
        proto_counts = Counter(p.protocol for p in packets)
        top_src = Counter(p.src_ip for p in packets).most_common(5)
        st.markdown(f"**Session:** `{session_title}`  |  **Data Source:** `{mode_label}`")
        st.markdown("**Protocol Distribution:** " + ", ".join(f"`{k}`: {v}" for k, v in proto_counts.most_common()))
        st.markdown("**Top Source IPs:** " + ", ".join(f"`{ip}` ({cnt})" for ip, cnt in top_src))
        st.markdown(f"**Threat Assessment:** {score_result.explanation}")
        st.caption(score_result.disclaimer)

    col_pdf, col_csv = st.columns(2)
    with col_pdf:
        if st.button("📄 Build PDF Security Report", type="primary", use_container_width=True):
            with st.spinner("Rendering charts and compiling PDF report…"):
                pdf_bytes = generate_pdf_report(
                    packets=packets,
                    alerts=alerts,
                    score_result=score_result,
                    session_source=session_title,
                    capture_mode=mode_label,
                    duration_seconds=duration_seconds,
                )
            st.session_state["generated_pdf_bytes"] = pdf_bytes
            st.success("✅ PDF report compiled and ready for download.")

        if "generated_pdf_bytes" in st.session_state:
            fname = f"netsentry_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
            st.download_button(
                "⬇ Download PDF Report",
                data=st.session_state["generated_pdf_bytes"],
                file_name=fname,
                mime="application/pdf",
                use_container_width=True,
            )

    with col_csv:
        st.download_button(
            "⬇ Download Packet Metadata (CSV)",
            data=export_packets_csv(packets),
            file_name=f"netsentry_packets_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            mime="text/csv",
            use_container_width=True,
            help="Exports header metadata for all captured packets. No payload content is included.",
        )
