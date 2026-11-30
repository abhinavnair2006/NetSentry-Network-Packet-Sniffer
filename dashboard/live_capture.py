"""Live Packet Capture page for NetSentry."""

from __future__ import annotations

import time
from typing import Callable, List

import streamlit as st

from core.capture import PacketCaptureEngine, check_capture_capability, list_network_interfaces
from core.demo_generator import generate_demo_traffic
from core.packet_analyzer import PacketRecord
from core.pcap_handler import packets_to_dataframe
from dashboard.styles import render_kpi_card, render_page_header
from utils.helpers import format_duration


def _build_effective_bpf(ip_mode: str, custom_bpf: str) -> str:
    """Combine IP version selection with any user-supplied BPF filter."""
    custom = custom_bpf.strip()
    if ip_mode == "IPv4 Only":
        return f"ip and ({custom})" if custom else "ip"
    if ip_mode == "IPv6 Only":
        return f"ip6 and ({custom})" if custom else "ip6"
    return custom


def render_live_capture(
    engine: PacketCaptureEngine,
    on_load_sample: Callable[[List[PacketRecord]], None],
    on_save_snapshot: Callable[[str], None],
) -> None:
    """Render live interface selection, capture lifecycle controls, and live packet feed."""
    stats = engine.get_stats()
    status = stats["status"]
    badge_map = {
        "running": ("CAPTURE RUNNING", "green"),
        "paused":  ("CAPTURE PAUSED",  "amber"),
        "error":   ("CAPTURE ERROR",   "red"),
        "stopped": ("READY",           "cyan"),
    }
    badge_text, badge_variant = badge_map.get(status, ("READY", "cyan"))

    render_page_header(
        "Live Packet Capture",
        "Capture and inspect network packets on your authorized local interfaces in real time using Scapy.",
        badge_text=badge_text,
        badge_variant=badge_variant,
    )

    # ── Authorization Notice ──────────────────────────────────────────────────
    st.markdown(
        """
        <div style='background:rgba(59,130,246,0.08);border:1px solid rgba(59,130,246,0.25);
                    border-radius:10px;padding:0.85rem 1.1rem;margin-bottom:1rem;'>
            <p style='margin:0;font-size:0.87rem;color:#E6EDF7;'>
                <b style='color:#3B82F6;'>🔒 Authorized Use Policy:</b>
                Only capture traffic on networks and interfaces you own or have explicit authorization to monitor.
                NetSentry records <b>header metadata</b> (IPs, ports, protocols, DNS query names) only —
                raw payloads, credentials, and TLS session keys are <b>never collected or stored</b>.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # ── Capture Environment Check ─────────────────────────────────────────────
    cap_ok, cap_msg = check_capture_capability()
    if cap_ok:
        st.success(f"**Capture Environment Ready:** {cap_msg}")
    else:
        st.warning(f"**Live Capture Notice:** {cap_msg}")

    # ── Interface & Filter Selection ──────────────────────────────────────────
    st.markdown("#### Interface & Filter Configuration")
    interfaces = list_network_interfaces()
    iface_labels = [iface.display_label for iface in interfaces]
    iface_map = {iface.display_label: iface for iface in interfaces}

    ctrl_col1, ctrl_col2, ctrl_col3 = st.columns([1.4, 0.85, 1.0])
    with ctrl_col1:
        selected_label = st.selectbox(
            "**Network Interface**",
            options=iface_labels if iface_labels else ["No interfaces detected"],
            index=0,
            disabled=status == "running" or not iface_labels,
            help="Select the network adapter to capture packets from.",
        )
    with ctrl_col2:
        ip_mode = st.selectbox(
            "**IP Version**",
            options=["Both (IPv4 & IPv6)", "IPv4 Only", "IPv6 Only"],
            index=0,
            key="capture_ip_mode",
            disabled=status == "running",
            help="Filter live capture to IPv4 only, IPv6 only, or both.",
        )
    with ctrl_col3:
        bpf_filter = st.text_input(
            "**BPF Filter** (optional)",
            value=st.session_state.get("bpf_filter", ""),
            disabled=status == "running",
            placeholder="e.g., tcp, udp, port 53",
            help="Berkeley Packet Filter syntax. Combined automatically with IP Version.",
        )
        st.session_state["bpf_filter"] = bpf_filter

    effective_bpf = _build_effective_bpf(ip_mode, bpf_filter)

    # ── Capture Control Buttons ───────────────────────────────────────────────
    st.markdown("#### Capture Controls")
    b1, b2, b3, b4, b5 = st.columns(5)
    selected_iface = iface_map.get(selected_label)

    with b1:
        start_label = "▶  Resume" if status == "paused" else "▶  Start Capture"
        if st.button(start_label, type="primary", use_container_width=True,
                     disabled=status == "running" or selected_iface is None):
            ok, msg = engine.start(selected_iface.scapy_iface, bpf_filter=effective_bpf)
            st.session_state["active_source_mode"] = "Live Capture"
            st.session_state["active_source_name"] = selected_iface.name
            if ok:
                st.success(f"✅ {msg}")
            else:
                st.error(f"❌ {msg}")
            st.rerun()
    with b2:
        if st.button("⏸  Pause", use_container_width=True, disabled=status != "running"):
            ok, msg = engine.pause()
            if ok:
                st.info(f"⏸ {msg}")
            st.rerun()
    with b3:
        if st.button("⏹  Stop", use_container_width=True, disabled=status not in ("running", "paused")):
            ok, msg = engine.stop()
            if ok:
                st.info(f"⏹ {msg}")
            st.rerun()
    with b4:
        if st.button("🗑  Clear Buffer", use_container_width=True, disabled=status == "running"):
            engine.clear()
            st.rerun()
    with b5:
        if st.button("💾  Save Session", use_container_width=True, disabled=stats["in_memory"] == 0):
            on_save_snapshot(selected_iface.name if selected_iface else "Live Interface")
            st.success("✅ Capture snapshot and detected alerts saved to database.")

    if stats["error_message"]:
        st.error(f"**Capture Error:** {stats['error_message']}")

    # ── Live KPI Row ──────────────────────────────────────────────────────────
    st.markdown("---")
    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card("Capture Status", status.upper(), stats["interface"] or "No interface active")
    with k2:
        render_kpi_card("Captured Packets", f"{stats['total_captured']:,}", f"In memory: {stats['in_memory']:,}")
    with k3:
        render_kpi_card("Capture Duration", format_duration(stats["duration_seconds"]), "Elapsed time")
    with k4:
        render_kpi_card("Payload Inspection", "DISABLED", "Header metadata only — secure by design", "#10B981")

    # ── Traffic Generator (Pre-load) ──────────────────────────────────────────
    with st.expander("📋  Pre-load Network Traffic for Analysis", expanded=(stats["in_memory"] == 0)):
        st.markdown(
            """
            **Load a pre-built traffic dataset** for exploring the dashboard without starting a live capture.
            This generates realistic packet metadata including **web browsing**, **DNS lookups**,
            **TCP/UDP sessions**, **ICMP**, and traffic patterns that trigger the threat detection rules.
            """
        )
        d_col1, d_col2, d_col3 = st.columns([1, 1, 1])
        with d_col1:
            include_threats = st.checkbox("Include threat detection patterns", value=True,
                                          help="Generates traffic that triggers port scan, SYN flood, burst, and suspicious port rules.")
        with d_col2:
            pkt_count = st.slider("Baseline packet volume", min_value=40, max_value=300, value=120, step=20)
        with d_col3:
            st.markdown("<div style='margin-top:1.4rem;'></div>", unsafe_allow_html=True)
            if st.button("Load Traffic Dataset", use_container_width=True, type="primary"):
                loaded_pkts = generate_demo_traffic(
                    num_normal=pkt_count,
                    include_port_scan=include_threats,
                    include_syn_flood=include_threats,
                    include_burst=include_threats,
                    include_suspicious_ports=include_threats,
                    include_icmp_spike=include_threats,
                )
                on_load_sample(loaded_pkts)
                st.success(f"✅ Loaded **{len(loaded_pkts):,} packets** — navigate to Overview Dashboard to analyze.")
                st.rerun()

    # ── Live Packet Feed ──────────────────────────────────────────────────────
    feed_c1, feed_c2 = st.columns([1, 3])
    with feed_c1:
        auto_refresh = st.checkbox(
            "Auto-refresh (1s)",
            value=False,
            disabled=status != "running",
            help="Automatically refresh the packet feed while capture is running.",
        )
    with feed_c2:
        if st.button("🔄  Refresh Feed"):
            st.rerun()

    live_packets = engine.get_packets()
    display_packets = live_packets if live_packets else st.session_state.get("active_packets", [])

    if display_packets:
        recent = display_packets[-100:][::-1]
        df = packets_to_dataframe(recent)
        cols = [
            "packet_number", "timestamp_str", "src_ip", "dst_ip",
            "src_port", "dst_port", "protocol", "size",
            "tcp_flags", "dns_query", "direction",
        ]
        st.markdown(f"#### Live Packet Feed  <span style='color:#8B9BB4;font-size:0.85rem;font-weight:400;'>(showing last {min(len(display_packets), 100)} packets)</span>", unsafe_allow_html=True)
        st.dataframe(df[cols], use_container_width=True, hide_index=True, height=380)
    else:
        st.markdown(
            """
            <div style='text-align:center;padding:2.5rem;border:1px dashed #1E2D4A;border-radius:10px;margin-top:1rem;'>
                <div style='font-size:2.5rem;'>📡</div>
                <p style='color:#8B9BB4;margin-top:0.75rem;font-size:0.95rem;'>
                    <b style='color:#E6EDF7;'>No packets in feed yet.</b><br>
                    Click <b style='color:#00D4FF;'>▶ Start Capture</b> to begin live monitoring,
                    or use <b style='color:#00D4FF;'>Load Traffic Dataset</b> above.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    if auto_refresh and status == "running":
        time.sleep(1)
        st.rerun()
