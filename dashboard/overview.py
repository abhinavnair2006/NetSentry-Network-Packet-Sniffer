"""Overview Dashboard page for NetSentry."""

from __future__ import annotations

from typing import List

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from config.settings import THEME_COLORS
from core.packet_analyzer import PacketRecord
from core.pcap_handler import packets_to_dataframe
from core.threat_detector import ThreatAlert
from core.threat_scoring import ThreatScoreResult
from dashboard.styles import apply_soc_plotly_layout, render_kpi_card, render_page_header
from utils.helpers import format_bytes


def render_overview(
    packets: List[PacketRecord],
    alerts: List[ThreatAlert],
    score_result: ThreatScoreResult,
    mode_label: str,
) -> None:
    """Render the executive SOC overview dashboard."""
    # Determine status badge
    if mode_label == "Live Capture":
        badge_text, badge_variant = "LIVE TELEMETRY", "green"
    elif mode_label == "PCAP Analysis":
        badge_text, badge_variant = "PCAP ANALYSIS", "blue"
    else:
        badge_text, badge_variant = "NETWORK TELEMETRY", "cyan"

    render_page_header(
        "Overview Dashboard",
        "Network telemetry summary — protocol distribution, top communicators, threat posture, and traffic timeline.",
        badge_text=badge_text,
        badge_variant=badge_variant,
    )

    if not packets:
        st.markdown(
            """
            <div style='text-align:center;padding:3rem 2rem;'>
                <div style='font-size:3rem;margin-bottom:1rem;'>📡</div>
                <h3 style='color:#E6EDF7;font-weight:700;'>No Packet Data Loaded</h3>
                <p style='color:#8B9BB4;font-size:0.95rem;'>
                    Go to <b style='color:#00D4FF;'>Live Packet Capture</b> to start monitoring your network,
                    upload a <b style='color:#00D4FF;'>PCAP file</b> for offline analysis,
                    or use the sidebar button to reload sample traffic.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        return

    df = packets_to_dataframe(packets)

    total_packets = len(packets)
    tcp_count = int((df["transport_protocol"] == "TCP").sum())
    udp_count = int((df["transport_protocol"] == "UDP").sum())
    icmp_count = int((df["transport_protocol"] == "ICMP").sum())
    dns_count = int(df["has_dns"].sum())
    total_bytes_val = int(df["size"].sum())
    unique_src = int(df["src_ip"].nunique())
    alert_count = len(alerts)
    high_alerts = sum(1 for a in alerts if a.severity == "High")

    # ── KPI Row 1 ─────────────────────────────────────────────────────────────
    r1c1, r1c2, r1c3, r1c4 = st.columns(4)
    with r1c1:
        render_kpi_card("Total Packets", f"{total_packets:,}", f"Active Mode: {mode_label}")
    with r1c2:
        render_kpi_card("TCP Packets", f"{tcp_count:,}", f"{(tcp_count / total_packets) * 100:.1f}% of traffic", "#3B82F6")
    with r1c3:
        render_kpi_card("UDP Packets", f"{udp_count:,}", f"{(udp_count / total_packets) * 100:.1f}% of traffic", "#00D4FF")
    with r1c4:
        render_kpi_card("ICMP Packets", f"{icmp_count:,}", f"{(icmp_count / total_packets) * 100:.1f}% of traffic", "#10B981")

    # ── KPI Row 2 ─────────────────────────────────────────────────────────────
    r2c1, r2c2, r2c3, r2c4 = st.columns(4)
    with r2c1:
        render_kpi_card("DNS Queries", f"{dns_count:,}", "Query domain names only", "#A78BFA")
    with r2c2:
        avg_pkt = total_bytes_val / total_packets if total_packets else 0
        render_kpi_card("Total Data", format_bytes(total_bytes_val), f"Avg {avg_pkt:.0f} B per packet")
    with r2c3:
        render_kpi_card("Unique Source IPs", f"{unique_src:,}", f"{df['dst_ip'].nunique()} unique destinations")
    with r2c4:
        alert_color = (
            THEME_COLORS["severity_high"] if high_alerts else
            THEME_COLORS["severity_medium"] if alert_count else
            THEME_COLORS["severity_low"]
        )
        render_kpi_card("Threat Alerts", f"{alert_count}", f"{high_alerts} High severity detected", alert_color)

    # ── Threat Score Gauge + Protocol Distribution ─────────────────────────────
    col_gauge, col_proto = st.columns([1.05, 1.25])

    with col_gauge:
        score_color = (
            THEME_COLORS["severity_high"] if score_result.risk_level == "High" else
            THEME_COLORS["severity_medium"] if score_result.risk_level == "Medium" else
            THEME_COLORS["severity_low"]
        )
        gauge_fig = go.Figure(
            go.Indicator(
                mode="gauge+number",
                value=score_result.score,
                number={"suffix": " / 100", "font": {"size": 26, "color": THEME_COLORS["text_primary"]}},
                title={
                    "text": f"NetSentry Threat Score<br><span style='font-size:0.75em;color:{score_color};'>"
                            f"{score_result.risk_level} Risk</span>",
                    "font": {"size": 13, "color": THEME_COLORS["text_primary"]},
                },
                gauge={
                    "axis": {"range": [0, 100], "tickcolor": THEME_COLORS["text_muted"]},
                    "bar": {"color": score_color, "thickness": 0.75},
                    "bgcolor": "#0D1321",
                    "borderwidth": 1,
                    "bordercolor": THEME_COLORS["border"],
                    "steps": [
                        {"range": [0, 30],  "color": "rgba(16, 185, 129, 0.15)"},
                        {"range": [30, 65], "color": "rgba(245, 158, 11, 0.15)"},
                        {"range": [65, 100],"color": "rgba(239, 68, 68, 0.15)"},
                    ],
                    "threshold": {
                        "line": {"color": score_color, "width": 3},
                        "thickness": 0.85,
                        "value": score_result.score,
                    },
                },
            )
        )
        apply_soc_plotly_layout(gauge_fig, height=295)
        st.plotly_chart(gauge_fig, use_container_width=True)
        st.caption(f"**{score_result.explanation}**  \n*{score_result.disclaimer}*")

    with col_proto:
        proto_df = df["protocol"].value_counts().reset_index()
        proto_df.columns = ["Protocol", "Count"]
        pie_fig = px.pie(
            proto_df,
            names="Protocol",
            values="Count",
            hole=0.5,
            color_discrete_sequence=["#00D4FF", "#3B82F6", "#10B981", "#F59E0B", "#8B5CF6", "#EC4899"],
        )
        pie_fig.update_traces(textposition="inside", textinfo="percent+label", textfont_size=11)
        apply_soc_plotly_layout(pie_fig, title="Protocol Distribution", height=330)
        st.plotly_chart(pie_fig, use_container_width=True)

    # ── Traffic Over Time + Direction Breakdown ────────────────────────────────
    col_time, col_dir = st.columns([1.5, 0.9])

    with col_time:
        ts_df = df.copy()
        ts_df["dt"] = pd.to_datetime(ts_df["timestamp"], unit="s")
        ts_grouped = (
            ts_df.set_index("dt")
            .resample("2s")
            .agg(packets=("packet_number", "count"), bytes=("size", "sum"))
            .reset_index()
        )
        time_fig = go.Figure()
        time_fig.add_trace(
            go.Scatter(
                x=ts_grouped["dt"],
                y=ts_grouped["packets"],
                mode="lines+markers",
                name="Packets / 2s",
                line=dict(color="#00D4FF", width=2.5),
                fill="tozeroy",
                fillcolor="rgba(0, 212, 255, 0.1)",
                marker=dict(size=4),
            )
        )
        apply_soc_plotly_layout(time_fig, title="Network Traffic Over Time (Packets / 2s bucket)", height=325)
        st.plotly_chart(time_fig, use_container_width=True)

    with col_dir:
        dir_df = df["direction"].value_counts().reset_index()
        dir_df.columns = ["Direction", "Packets"]
        dir_fig = px.bar(
            dir_df,
            x="Direction",
            y="Packets",
            color="Direction",
            color_discrete_map={
                "Outgoing": "#3B82F6",
                "Incoming": "#00D4FF",
                "Internal": "#10B981",
                "External": "#F59E0B",
            },
            text="Packets",
        )
        dir_fig.update_traces(textfont_size=11, textposition="outside")
        dir_fig.update_layout(showlegend=False)
        apply_soc_plotly_layout(dir_fig, title="Incoming vs. Outgoing Traffic", height=325)
        st.plotly_chart(dir_fig, use_container_width=True)

    # ── Top Talkers + Top Ports ────────────────────────────────────────────────
    c_src, c_dst, c_port = st.columns(3)

    with c_src:
        src_df = df["src_ip"].value_counts().head(8).reset_index()
        src_df.columns = ["Source IP", "Packets"]
        src_df = src_df.iloc[::-1]
        src_fig = px.bar(
            src_df, x="Packets", y="Source IP", orientation="h",
            color_discrete_sequence=["#00D4FF"],
            text="Packets",
        )
        src_fig.update_traces(textfont_size=10)
        apply_soc_plotly_layout(src_fig, title="Top Source IP Addresses", height=330)
        st.plotly_chart(src_fig, use_container_width=True)

    with c_dst:
        dst_df = df["dst_ip"].value_counts().head(8).reset_index()
        dst_df.columns = ["Destination IP", "Packets"]
        dst_df = dst_df.iloc[::-1]
        dst_fig = px.bar(
            dst_df, x="Packets", y="Destination IP", orientation="h",
            color_discrete_sequence=["#3B82F6"],
            text="Packets",
        )
        dst_fig.update_traces(textfont_size=10)
        apply_soc_plotly_layout(dst_fig, title="Top Destination IP Addresses", height=330)
        st.plotly_chart(dst_fig, use_container_width=True)

    with c_port:
        port_series = df["dst_port"].dropna().astype(int)
        if not port_series.empty:
            port_df = port_series.value_counts().head(8).reset_index()
            port_df.columns = ["Port", "Hits"]
            port_df["Port"] = port_df["Port"].astype(str)
            port_fig = px.bar(
                port_df, x="Port", y="Hits",
                color_discrete_sequence=["#10B981"],
                text="Hits",
            )
            port_fig.update_traces(textfont_size=10)
            apply_soc_plotly_layout(port_fig, title="Most Accessed Destination Ports", height=330)
            st.plotly_chart(port_fig, use_container_width=True)
        else:
            st.info("No TCP/UDP port data available in the current dataset.")
