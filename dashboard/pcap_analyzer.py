"""PCAP Analyzer — offline .pcap/.pcapng inspection, threat scan, and CSV export."""

from __future__ import annotations

from pathlib import Path
from typing import Callable, List

import plotly.express as px
import streamlit as st

from config.settings import DetectionConfig, MAX_PCAP_FILE_SIZE_MB, MAX_PCAP_PACKETS, SAMPLE_DATA_DIR
from core.packet_analyzer import PacketRecord
from core.pcap_handler import export_packets_csv, packets_to_dataframe, parse_pcap_bytes, parse_pcap_file
from core.threat_detector import ThreatDetector
from core.threat_scoring import calculate_threat_score
from dashboard.styles import apply_soc_plotly_layout, render_kpi_card, render_page_header
from utils.helpers import format_bytes


def render_pcap_analyzer(
    config: DetectionConfig,
    on_activate_pcap: Callable[[List[PacketRecord], str], None],
) -> None:
    """Render safe .pcap/.pcapng uploader, protocol statistics, threat scan, and CSV export."""
    render_page_header(
        "PCAP Analyzer",
        f"Inspect offline capture files for protocol statistics, threat indicators, and packet metadata. "
        f"Limit: {MAX_PCAP_FILE_SIZE_MB} MB / {MAX_PCAP_PACKETS:,} packets.",
        badge_text="OFFLINE FORENSICS",
        badge_variant="cyan",
    )

    st.markdown(
        "Upload any `.pcap` or `.pcapng` file captured from Wireshark, tcpdump, or any other compatible tool. "
        "**NetSentry extracts header metadata and DNS query names only** — raw payloads are never stored or displayed."
    )

    # ── File Upload & Sample Loader ───────────────────────────────────────────────
    up_col, sample_col = st.columns([2.2, 1.0])
    with up_col:
        uploaded = st.file_uploader(
            "📂 Upload Capture File (.pcap or .pcapng)",
            type=["pcap", "pcapng"],
            help="Payload data is discarded. Only IP headers, ports, protocol identifiers, and DNS query names are processed.",
        )
    with sample_col:
        st.write("")
        st.write("")
        sample_path = SAMPLE_DATA_DIR / "sample_network_traffic.pcap"
        load_sample = st.button(
            "Load Built-in Sample PCAP",
            use_container_width=True,
            disabled=not sample_path.exists(),
            help="Loads the included sample capture file for a quick demonstration.",
        )

    pcap_packets: List[PacketRecord] = st.session_state.get("pcap_packets", [])
    pcap_name: str = st.session_state.get("pcap_filename", "")

    if uploaded is not None:
        if st.session_state.get("last_uploaded_name") != f"{uploaded.name}:{uploaded.size}":
            with st.spinner(f"Parsing {uploaded.name}…"):
                parsed, msg = parse_pcap_bytes(uploaded.getvalue(), uploaded.name)
            st.session_state["last_uploaded_name"] = f"{uploaded.name}:{uploaded.size}"
            if parsed:
                st.session_state["pcap_packets"] = parsed
                st.session_state["pcap_filename"] = uploaded.name
                pcap_packets = parsed
                pcap_name = uploaded.name
                on_activate_pcap(parsed, uploaded.name)
                st.success(msg)
            else:
                st.error(msg)

    if load_sample and sample_path.exists():
        with st.spinner("Parsing sample PCAP…"):
            parsed, msg = parse_pcap_file(sample_path)
        if parsed:
            st.session_state["pcap_packets"] = parsed
            st.session_state["pcap_filename"] = sample_path.name
            pcap_packets = parsed
            pcap_name = sample_path.name
            on_activate_pcap(parsed, sample_path.name)
            st.success(msg)
        else:
            st.error(msg)

    if not pcap_packets:
        st.info(
            "📁 **No PCAP file loaded.** Upload a capture file above, or click **Load Built-in Sample PCAP** "
            "to analyze an example network traffic capture."
        )
        return

    # ── Analysis Results ─────────────────────────────────────────────────────────
    detector = ThreatDetector(config=config)
    pcap_alerts = detector.analyze(pcap_packets)
    pcap_score = calculate_threat_score(pcap_alerts)
    df = packets_to_dataframe(pcap_packets)

    st.markdown(f"### 📄 Analysis Results: `{pcap_name}`")
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("Packets Parsed", f"{len(pcap_packets):,}", "Header metadata records")
    with c2:
        render_kpi_card("Total Volume", format_bytes(int(df["size"].sum())), f"{df['src_ip'].nunique()} unique source IPs")
    with c3:
        risk_color = "#EF4444" if pcap_score.risk_level == "High" else (
            "#F59E0B" if pcap_score.risk_level == "Medium" else "#10B981"
        )
        render_kpi_card("Threat Score", f"{pcap_score.score} / 100", f"{pcap_score.risk_level} Risk", risk_color)
    with c4:
        render_kpi_card("Alerts Found", f"{len(pcap_alerts)}", "Heuristic indicators detected")

    # ── Action Buttons ────────────────────────────────────────────────────────────
    act1, act2 = st.columns([1, 1])
    with act1:
        if st.button("🔗 Set as Active Dashboard Dataset", type="primary", use_container_width=True):
            on_activate_pcap(pcap_packets, pcap_name)
            st.success(
                f"**'{pcap_name}'** is now the active dataset across Overview, Packet Explorer, "
                "Threat Detection, and Reports."
            )
    with act2:
        st.download_button(
            "⬇ Export Packet Metadata (CSV)",
            data=export_packets_csv(pcap_packets),
            file_name=f"{Path(pcap_name).stem}_metadata.csv",
            mime="text/csv",
            use_container_width=True,
        )

    # ── Protocol Charts ───────────────────────────────────────────────────────────
    ch1, ch2 = st.columns(2)
    with ch1:
        proto_df = df["protocol"].value_counts().reset_index()
        proto_df.columns = ["Protocol", "Count"]
        fig_p = px.pie(
            proto_df,
            names="Protocol",
            values="Count",
            hole=0.45,
            color_discrete_sequence=["#00D4FF", "#3B82F6", "#10B981", "#F59E0B", "#8B5CF6"],
        )
        apply_soc_plotly_layout(fig_p, title="PCAP Protocol Breakdown", height=300)
        st.plotly_chart(fig_p, use_container_width=True)

    with ch2:
        src_df = df["src_ip"].value_counts().head(8).reset_index()
        src_df.columns = ["Source IP", "Packets"]
        fig_s = px.bar(
            src_df.iloc[::-1],
            x="Packets",
            y="Source IP",
            orientation="h",
            color_discrete_sequence=["#00D4FF"],
        )
        apply_soc_plotly_layout(fig_s, title="Top Source IPs in PCAP", height=300)
        st.plotly_chart(fig_s, use_container_width=True)

    # ── Threat Alerts ─────────────────────────────────────────────────────────────
    if pcap_alerts:
        st.markdown("---")
        st.subheader(f"🚨 Threat Indicators Detected ({len(pcap_alerts)} alerts)")
        st.caption("These are heuristic findings based on traffic patterns. Review each alert in context before escalating.")
        for alert in pcap_alerts:
            expander_title = (
                f"[{alert.severity.upper()}] {alert.alert_id} — {alert.alert_type} "
                f"| {alert.source_ip} → {alert.destination_ip}"
            )
            with st.expander(expander_title, expanded=(alert.severity == "High")):
                st.markdown(f"**Detection Reason:** {alert.reason}")
                st.markdown("**Recommended Investigation Steps:**")
                st.text(alert.recommended_steps)

    # ── Packet Preview Table ──────────────────────────────────────────────────────
    st.markdown("---")
    st.subheader("📋 Imported Packet Preview (First 200 Packets)")
    st.caption("Displays header metadata only. Payload contents are not extracted or shown.")
    cols = ["packet_number", "timestamp_str", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "size", "tcp_flags", "dns_query"]
    st.dataframe(df[cols].head(200), use_container_width=True, hide_index=True, height=320)
