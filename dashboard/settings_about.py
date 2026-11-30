"""Settings, Safety Policy, and About page for NetSentry."""

from __future__ import annotations

from typing import Callable

import streamlit as st

from config.settings import DetectionConfig, MAX_IN_MEMORY_PACKETS, MAX_PCAP_FILE_SIZE_MB, MAX_PCAP_PACKETS, SUSPICIOUS_PORTS
from dashboard.styles import render_page_header


def render_settings_about(
    config: DetectionConfig,
    on_reset_config: Callable[[], None],
) -> None:
    """Render safety/privacy guarantees, resource limits, thresholds, and architecture guide."""
    render_page_header(
        "Settings & About NetSentry",
        "Privacy safeguards, authorized-use guidelines, resource limits, and heuristic reference.",
        badge_text="ETHICAL & SAFE DESIGN",
        badge_variant="green",
    )

    c1, c2 = st.columns(2)
    with c1:
        st.markdown(
            """
            <div class="ns-panel">
                <div class="ns-kpi-label">Safety, Ethics & Privacy Policy</div>
                <ul>
                    <li><b>Authorized Monitoring Only:</b> Only capture traffic on networks and interfaces you own or have explicit written permission to monitor.</li>
                    <li><b>Zero Payload Collection:</b> Raw application payloads, HTTP bodies, passwords, cookies, and session tokens are never stored or displayed.</li>
                    <li><b>No TLS Decryption:</b> Encrypted HTTPS/TLS traffic is analyzed strictly via IP/TCP headers and DNS metadata.</li>
                    <li><b>Passive Observation Only:</b> No packet injection, ARP spoofing, MITM interception, or security-control bypass features exist in NetSentry.</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with c2:
        st.markdown(
            f"""
            <div class="ns-panel">
                <div class="ns-kpi-label">Lightweight Laptop Resource Guardrails</div>
                <ul>
                    <li><b>Live Memory Cap:</b> Bounded ring buffer of <code>{MAX_IN_MEMORY_PACKETS:,}</code> packet metadata records.</li>
                    <li><b>PCAP Upload Limit:</b> Maximum <code>{MAX_PCAP_FILE_SIZE_MB} MB</code> and <code>{MAX_PCAP_PACKETS:,}</code> packets per file.</li>
                    <li><b>Local Storage:</b> Lightweight SQLite database (<code>data/netsentry.db</code>) for alerts and session history.</li>
                    <li><b>Privilege-Free Sample Mode:</b> Realistic pre-loaded telemetry for evaluation without admin/root or Npcap.</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.subheader("Current Detection Engine Thresholds")
    t1, t2 = st.columns([3, 1])
    with t1:
        st.json(
            {
                "port_scan_unique_ports": config.port_scan_unique_ports,
                "port_scan_window_seconds": config.port_scan_window_seconds,
                "syn_flood_packet_threshold": config.syn_flood_packet_threshold,
                "syn_flood_window_seconds": config.syn_flood_window_seconds,
                "traffic_burst_multiplier": config.traffic_burst_multiplier,
                "traffic_burst_min_packets": config.traffic_burst_min_packets,
                "traffic_burst_bucket_seconds": config.traffic_burst_bucket_seconds,
                "suspicious_ports_min_hits": config.suspicious_ports_min_hits,
                "icmp_flood_threshold": config.icmp_flood_threshold,
                "icmp_flood_window_seconds": config.icmp_flood_window_seconds,
            }
        )
    with t2:
        if st.button("Reset to Default Thresholds", use_container_width=True):
            on_reset_config()
            st.success("Detection thresholds restored to defaults.")
            st.rerun()

    with st.expander("Monitored Suspicious / Sensitive Ports Reference"):
        port_rows = [{"Port": port, "Description": desc} for port, desc in sorted(SUSPICIOUS_PORTS.items())]
        st.dataframe(port_rows, use_container_width=True, hide_index=True)

    st.markdown("---")
    st.markdown(
        """
        ### About NetSentry
        **NetSentry – Intelligent Network Traffic Analyzer** is an educational SOC telemetry and packet analysis
        platform built with **Python, Scapy, Streamlit, Plotly, Pandas, SQLite, fpdf2, and Pytest**.
        It demonstrates safe packet metadata parsing, sliding-window heuristic threat detection, risk scoring,
        offline PCAP triage, and automated PDF reporting.
        """
    )
