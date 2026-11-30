"""Packet Explorer — searchable, filterable packet table with Detailed Packet Inspector."""

from __future__ import annotations

from typing import List, Optional

import streamlit as st

from core.filters import PacketFilterCriteria, filter_packets
from core.packet_analyzer import PacketRecord
from core.pcap_handler import export_packets_csv, packets_to_dataframe
from dashboard.styles import render_page_header
from utils.helpers import format_bytes


def _parse_optional_int(raw: str) -> Optional[int]:
    val = raw.strip()
    if not val:
        return None
    try:
        return int(val)
    except ValueError:
        return None


def _clear_filters(max_pkt_size: int) -> None:
    """Reset all Packet Explorer filter keys in session state before widgets render."""
    defaults = {
        "flt_search": "",
        "flt_ip_version": "All",
        "flt_src_ip": "",
        "flt_dst_ip": "",
        "flt_proto": "All",
        "flt_src_port": "",
        "flt_dst_port": "",
        "flt_min_size": 0,
        "flt_max_size": max_pkt_size,
    }
    for key, val in defaults.items():
        st.session_state[key] = val


def render_packet_explorer(packets: List[PacketRecord]) -> None:
    """Render searchable, filterable packet table and safe metadata packet inspector."""
    render_page_header(
        "Packet Explorer",
        "Search, filter, and inspect individual packet metadata. Payload inspection is disabled — only headers and protocol indicators are shown.",
        badge_text="METADATA INSPECTOR",
        badge_variant="cyan",
    )

    if not packets:
        st.warning(
            "**No packets available.** Start a live capture, load sample traffic, or import a PCAP file to begin exploring."
        )
        return

    # Initialize filter defaults in session state so Clear Filters works cleanly
    max_pkt_size = max(1500, int(max(p.size for p in packets)))
    filter_defaults = {
        "flt_search": "",
        "flt_ip_version": "All",
        "flt_src_ip": "",
        "flt_dst_ip": "",
        "flt_proto": "All",
        "flt_src_port": "",
        "flt_dst_port": "",
        "flt_min_size": 0,
        "flt_max_size": int(max(p.size for p in packets)),
    }
    for key, default_val in filter_defaults.items():
        if key not in st.session_state:
            st.session_state[key] = default_val

    if st.session_state["flt_max_size"] < st.session_state["flt_min_size"]:
        st.session_state["flt_max_size"] = max_pkt_size

    # ── Filter Bar ──────────────────────────────────────────────────────────────
    with st.container():
        top_c1, top_c2, top_c3 = st.columns([3.0, 1.2, 0.9])
        with top_c1:
            search_query = st.text_input(
                "🔍 Search Packets",
                key="flt_search",
                placeholder="Search by IP, domain, protocol, TCP flags, or summary…",
            )
        with top_c2:
            ip_version_choice = st.selectbox(
                "IP Version",
                options=["All", "IPv4 Only", "IPv6 Only"],
                key="flt_ip_version",
            )
        with top_c3:
            st.write("")
            st.write("")
            st.button(
                "Clear Filters",
                use_container_width=True,
                on_click=_clear_filters,
                args=(max_pkt_size,),
            )

        f1, f2, f3, f4, f5 = st.columns(5)
        with f1:
            src_ip = st.text_input("Source IP", key="flt_src_ip", placeholder="e.g. 192.168.1")
        with f2:
            dst_ip = st.text_input("Destination IP", key="flt_dst_ip", placeholder="e.g. 140.82")
        with f3:
            proto_options = ["All", "TCP", "UDP", "DNS", "ICMP", "ARP", "ICMPv6", "Other"]
            protocol = st.selectbox("Protocol", options=proto_options, key="flt_proto")
        with f4:
            src_port_str = st.text_input("Source Port", key="flt_src_port", placeholder="Any")
        with f5:
            dst_port_str = st.text_input("Destination Port", key="flt_dst_port", placeholder="e.g. 443")

        min_ts = float(min(p.timestamp for p in packets))
        max_ts = float(max(p.timestamp for p in packets))
        s1, s2, s3 = st.columns([1, 1, 2])
        with s1:
            min_size = st.number_input("Min Size (bytes)", min_value=0, max_value=max_pkt_size, key="flt_min_size")
        with s2:
            max_size = st.number_input("Max Size (bytes)", min_value=0, max_value=max(65535, max_pkt_size), key="flt_max_size")
        with s3:
            if max_ts > min_ts:
                time_window = st.slider(
                    "Relative Time Window (seconds from session start)",
                    min_value=0.0,
                    max_value=round(max_ts - min_ts + 0.1, 1),
                    value=(0.0, round(max_ts - min_ts + 0.1, 1)),
                    step=0.5,
                )
                start_time = min_ts + time_window[0]
                end_time = min_ts + time_window[1]
            else:
                start_time, end_time = None, None

    ip_ver_map = {"All": "All", "IPv4 Only": "IPv4", "IPv6 Only": "IPv6"}
    criteria = PacketFilterCriteria(
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        ip_version=ip_ver_map.get(ip_version_choice, "All"),
        src_port=_parse_optional_int(src_port_str),
        dst_port=_parse_optional_int(dst_port_str),
        min_size=int(min_size),
        max_size=int(max_size),
        start_time=start_time,
        end_time=end_time,
        search_query=search_query,
    )
    filtered = filter_packets(packets, criteria)

    stat_col, exp_col = st.columns([3, 1])
    with stat_col:
        st.caption(f"Showing **{len(filtered):,}** of **{len(packets):,}** packets.")
    with exp_col:
        st.download_button(
            "⬇ Export Filtered CSV",
            data=export_packets_csv(filtered),
            file_name="netsentry_filtered_packets.csv",
            mime="text/csv",
            use_container_width=True,
            disabled=len(filtered) == 0,
        )

    if not filtered:
        st.info("No packets match the active filters. Click **Clear Filters** to reset.")
        return

    df = packets_to_dataframe(filtered)
    display_cols = [
        "packet_number",
        "timestamp_str",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "size",
        "tcp_flags",
        "dns_query",
        "direction",
    ]
    st.dataframe(df[display_cols], use_container_width=True, hide_index=True, height=340)

    # ── Detailed Packet Inspector ────────────────────────────────────────────────
    st.markdown("---")
    st.subheader("🔬 Detailed Packet Inspector")
    st.caption("Select any packet to view its full header metadata. Payloads, credentials, and encrypted TLS content are never collected.")

    pkt_numbers = [p.packet_number for p in filtered]
    selected_num = st.selectbox("Select Packet # to Inspect", options=pkt_numbers, index=0)
    pkt_map = {p.packet_number: p for p in filtered}
    selected = pkt_map.get(selected_num)

    if selected:
        c1, c2, c3 = st.columns(3)

        with c1:
            st.markdown(
                f"""
                <div class="ns-panel">
                    <div class="ns-kpi-label">Network &amp; Timing</div>
                    <p><b>Packet #:</b> <span class="ns-mono">{selected.packet_number}</span></p>
                    <p><b>Timestamp:</b> <span class="ns-mono">{selected.timestamp_str}</span></p>
                    <p><b>IP Version:</b> {selected.ip_version or 'N/A (L2 / ARP)'}</p>
                    <p><b>TTL / Hop Limit:</b> {selected.ttl if selected.ttl is not None else 'N/A'}</p>
                    <p><b>Direction:</b> {selected.direction}</p>
                </div>
                """,
                unsafe_allow_html=True,
            )

        with c2:
            st.markdown(
                f"""
                <div class="ns-panel">
                    <div class="ns-kpi-label">Addressing &amp; Transport</div>
                    <p><b>Source IP:</b> <span class="ns-mono">{selected.src_ip}</span></p>
                    <p><b>Source Port:</b> <span class="ns-mono">{selected.src_port if selected.src_port is not None else 'N/A'}</span></p>
                    <p><b>Destination IP:</b> <span class="ns-mono">{selected.dst_ip}</span></p>
                    <p><b>Destination Port:</b> <span class="ns-mono">{selected.dst_port if selected.dst_port is not None else 'N/A'}</span></p>
                    <p><b>Protocol / Size:</b> {selected.protocol} ({selected.transport_protocol}) — {format_bytes(selected.size)}</p>
                </div>
                """,
                unsafe_allow_html=True,
            )

        with c3:
            flags_display = selected.tcp_flags if selected.tcp_flags else "None / Not Applicable"
            dns_display = selected.dns_query if selected.dns_query else "No DNS Query"
            source_label = "Pre-loaded Sample" if selected.is_simulated else "Live Capture / PCAP Import"
            st.markdown(
                f"""
                <div class="ns-panel">
                    <div class="ns-kpi-label">Protocol Indicators &amp; Privacy</div>
                    <p><b>TCP Flags:</b> <span class="ns-mono">{flags_display}</span></p>
                    <p><b>DNS Query:</b> <span class="ns-mono">{dns_display}</span></p>
                    <p><b>Data Source:</b> {source_label}</p>
                    <p style="color:#8B9BB4; font-size:0.82rem; margin-top:0.6rem;">
                        <b>Privacy Safeguard:</b> Raw payloads, credentials, session tokens, and TLS content are never captured or stored.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
