"""Threat Detection & NetSentry Threat Score page."""

from __future__ import annotations

from typing import Callable, List

import pandas as pd
import plotly.express as px
import streamlit as st

from config.settings import DetectionConfig
from core.packet_analyzer import PacketRecord
from core.threat_detector import ThreatAlert
from core.threat_scoring import ThreatScoreResult
from dashboard.styles import apply_soc_plotly_layout, render_kpi_card, render_page_header, severity_badge_html


def render_threat_detection(
    packets: List[PacketRecord],
    alerts: List[ThreatAlert],
    score_result: ThreatScoreResult,
    config: DetectionConfig,
    on_update_config: Callable[[DetectionConfig], None],
) -> None:
    """Render heuristic detection rules, threshold tuners, Threat Score breakdown, and alerts."""
    render_page_header(
        "Threat Detection Engine",
        "Configurable rule-based heuristic analysis. Results are indicators for analyst review — not proof of compromise.",
        badge_text="HEURISTIC ENGINE",
        badge_variant="cyan",
    )

    st.info(
        "**Heuristic Disclaimer:** NetSentry detections are threshold-based rules designed to surface anomalous "
        "patterns for SOC triage. They are **behavioral indicators**, not confirmed proof of an attack or compromise. "
        "Always validate findings against additional context before escalating."
    )

    # ── Threat Score Summary Row ─────────────────────────────────────────────────
    s1, s2, s3, s4 = st.columns(4)
    risk_color = "#EF4444" if score_result.risk_level == "High" else (
        "#F59E0B" if score_result.risk_level == "Medium" else "#10B981"
    )
    with s1:
        render_kpi_card("NetSentry Threat Score", f"{score_result.score} / 100", f"{score_result.risk_level} Risk Tier", risk_color)
    with s2:
        render_kpi_card("Total Alerts", f"{len(alerts)}", "Deduplicated heuristic findings")
    with s3:
        high_c = sum(1 for a in alerts if a.severity == "High")
        render_kpi_card("High Severity", f"{high_c}", "Immediate triage recommended", "#EF4444" if high_c else "#10B981")
    with s4:
        med_c = sum(1 for a in alerts if a.severity == "Medium")
        render_kpi_card("Medium Severity", f"{med_c}", "Review context & baselines", "#F59E0B" if med_c else "#10B981")

    # ── Rule Contributions & Threshold Tuning ───────────────────────────────────
    left_col, right_col = st.columns([1.2, 1.0])

    with left_col:
        st.subheader("📊 Threat Score Rule Breakdown")
        st.caption("Each triggered rule contributes points toward the overall Threat Score (0–100).")
        if score_result.contributions:
            contrib_df = pd.DataFrame(
                [
                    {
                        "Detection Rule": c.rule_name,
                        "Alerts Triggered": c.alert_count,
                        "Score Contribution": c.points,
                        "Max Severity": c.max_severity,
                    }
                    for c in score_result.contributions
                ]
            )
            fig = px.bar(
                contrib_df,
                x="Score Contribution",
                y="Detection Rule",
                orientation="h",
                color="Max Severity",
                color_discrete_map={"High": "#EF4444", "Medium": "#F59E0B", "Low": "#10B981"},
            )
            apply_soc_plotly_layout(fig, title="Score Points Contributed by Rule", height=270)
            st.plotly_chart(fig, use_container_width=True)
            st.dataframe(contrib_df, use_container_width=True, hide_index=True)
        else:
            st.success(
                "✅ **Score: 0 / 100 — Low Risk.** No heuristic rules triggered on the current traffic dataset. "
                "The network appears normal based on configured thresholds."
            )

    with right_col:
        st.subheader("⚙️ Heuristic Rule Thresholds")
        st.caption("Adjust detection sensitivity and click **Apply** to re-evaluate the active dataset.")
        with st.form("threshold_form"):
            c_a, c_b = st.columns(2)
            with c_a:
                ps_ports = st.number_input("Port Scan: Unique Ports", 3, 100, config.port_scan_unique_ports)
                syn_thr = st.number_input("SYN Flood: Packet Threshold", 5, 500, config.syn_flood_packet_threshold)
                burst_mult = st.number_input("Traffic Burst: Multiplier (x)", 1.5, 20.0, float(config.traffic_burst_multiplier), step=0.5)
                sus_hits = st.number_input("Suspicious Ports: Min Hits", 1, 50, config.suspicious_ports_min_hits)
                icmp_thr = st.number_input("ICMP Spike: Packet Threshold", 5, 500, config.icmp_flood_threshold)
            with c_b:
                ps_win = st.number_input("Port Scan: Window (sec)", 5, 300, config.port_scan_window_seconds)
                syn_win = st.number_input("SYN Flood: Window (sec)", 2, 120, config.syn_flood_window_seconds)
                burst_min = st.number_input("Traffic Burst: Min Packets", 10, 500, config.traffic_burst_min_packets)
                burst_bkt = st.number_input("Traffic Burst: Bucket (sec)", 1, 60, config.traffic_burst_bucket_seconds)
                icmp_win = st.number_input("ICMP Spike: Window (sec)", 2, 120, config.icmp_flood_window_seconds)

            submitted = st.form_submit_button("Apply Thresholds & Re-Analyze", type="primary", use_container_width=True)
            if submitted:
                new_cfg = DetectionConfig(
                    port_scan_unique_ports=int(ps_ports),
                    port_scan_window_seconds=int(ps_win),
                    syn_flood_packet_threshold=int(syn_thr),
                    syn_flood_window_seconds=int(syn_win),
                    traffic_burst_multiplier=float(burst_mult),
                    traffic_burst_min_packets=int(burst_min),
                    traffic_burst_bucket_seconds=int(burst_bkt),
                    suspicious_ports_min_hits=int(sus_hits),
                    icmp_flood_threshold=int(icmp_thr),
                    icmp_flood_window_seconds=int(icmp_win),
                )
                on_update_config(new_cfg)
                st.success("Thresholds updated — traffic re-evaluated.")
                st.rerun()

    # ── Active Alerts ────────────────────────────────────────────────────────────
    st.markdown("---")
    st.subheader(f"🚨 Active Session Alerts ({len(alerts)})")
    st.caption(
        "Alerts are listed below, grouped by severity. **High** severity findings are expanded by default. "
        "Each alert includes a recommended investigation checklist."
    )

    if not alerts:
        st.info(
            "✅ **No alerts detected** with the current detection thresholds. "
            "Try loading a richer traffic dataset or lowering thresholds to surface more indicators."
        )
        return

    for alert in alerts:
        expander_title = f"[{alert.severity.upper()}] {alert.alert_id} — {alert.alert_type}  |  {alert.source_ip} → {alert.destination_ip}"
        with st.expander(expander_title, expanded=(alert.severity == "High")):
            st.markdown(severity_badge_html(alert.severity), unsafe_allow_html=True)
            st.markdown(
                f"**Timestamp:** `{alert.timestamp_str}`  |  "
                f"**Source IP:** `{alert.source_ip}`  |  "
                f"**Destination:** `{alert.destination_ip}`"
            )
            st.markdown(f"**Detection Reason:** {alert.reason}")
            st.markdown("**Recommended Investigation Steps:**")
            st.text(alert.recommended_steps)
