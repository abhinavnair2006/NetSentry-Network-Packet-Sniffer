"""NetSentry – Intelligent Network Traffic Analyzer (Streamlit Entry Point)."""

from __future__ import annotations

from pathlib import Path
from typing import List

import streamlit as st

from config.settings import ASSETS_DIR, DetectionConfig, PAGE_NAMES
from core.capture import PacketCaptureEngine
from core.demo_generator import generate_demo_traffic
from core.packet_analyzer import PacketRecord
from core.threat_detector import ThreatAlert, ThreatDetector
from core.threat_scoring import ThreatScoreResult, calculate_threat_score
from dashboard.alert_center import render_alert_center
from dashboard.live_capture import render_live_capture
from dashboard.overview import render_overview
from dashboard.packet_explorer import render_packet_explorer
from dashboard.pcap_analyzer import render_pcap_analyzer
from dashboard.reports import render_reports
from dashboard.settings_about import render_settings_about
from dashboard.styles import inject_custom_css
from dashboard.threat_detection import render_threat_detection
from database.db_manager import DatabaseManager


st.set_page_config(
    page_title="NetSentry | Intelligent Network Traffic Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Page icon mapping for sidebar navigation
PAGE_ICONS = {
    "Overview Dashboard": "🏠",
    "Live Packet Capture": "📡",
    "Packet Explorer": "🔍",
    "Threat Detection": "⚠️",
    "Alert Center": "🚨",
    "PCAP Analyzer": "📂",
    "Reports": "📄",
    "Settings / About": "⚙️",
}


def _init_session_state() -> None:
    if "db_manager" not in st.session_state:
        st.session_state["db_manager"] = DatabaseManager()
    if "capture_engine" not in st.session_state:
        st.session_state["capture_engine"] = PacketCaptureEngine()
    if "detection_config" not in st.session_state:
        st.session_state["detection_config"] = DetectionConfig()
    if "active_source_mode" not in st.session_state:
        # Boot into pre-loaded traffic so the dashboard is immediately usable
        preload_packets = generate_demo_traffic()
        st.session_state["active_source_mode"] = "Pre-loaded"
        st.session_state["active_source_name"] = "Sample Network Traffic"
        st.session_state["active_packets"] = preload_packets
        st.session_state["session_duration"] = 90.0

        detector = ThreatDetector(st.session_state["detection_config"])
        alerts = detector.analyze(preload_packets)
        score = calculate_threat_score(alerts)
        db: DatabaseManager = st.session_state["db_manager"]
        if not db.get_sessions(limit=1):
            sess_id = db.create_session(
                session_name="Sample Session",
                mode="Pre-loaded",
                interface_or_file="Sample Network Traffic",
                packet_count=len(preload_packets),
                total_bytes=sum(p.size for p in preload_packets),
                threat_score=score.score,
                risk_level=score.risk_level,
                is_simulated=True,
            )
            db.upsert_alerts(alerts, session_id=sess_id)


def _get_active_telemetry() -> tuple[List[PacketRecord], str, str, float]:
    mode = st.session_state.get("active_source_mode", "Pre-loaded")
    engine: PacketCaptureEngine = st.session_state["capture_engine"]

    if mode == "Live Capture":
        stats = engine.get_stats()
        packets = engine.get_packets()
        return packets, "Live Capture", stats["interface"] or st.session_state.get("active_source_name", "Live Interface"), stats["duration_seconds"]
    if mode == "PCAP File":
        packets = st.session_state.get("active_packets", [])
        ts_list = [p.timestamp for p in packets]
        duration = (max(ts_list) - min(ts_list)) if len(ts_list) >= 2 else 0.0
        return packets, "PCAP Analysis", st.session_state.get("active_source_name", "Uploaded PCAP"), duration

    packets = st.session_state.get("active_packets", [])
    return packets, "Pre-loaded", st.session_state.get("active_source_name", "Sample Network Traffic"), st.session_state.get("session_duration", 90.0)


def _load_sample_packets(demo_packets: List[PacketRecord]) -> None:
    engine: PacketCaptureEngine = st.session_state["capture_engine"]
    if engine.status in ("running", "paused"):
        engine.stop()
    st.session_state["active_source_mode"] = "Pre-loaded"
    st.session_state["active_source_name"] = "Sample Network Traffic"
    st.session_state["active_packets"] = demo_packets
    st.session_state["session_duration"] = 90.0

    detector = ThreatDetector(st.session_state["detection_config"])
    alerts = detector.analyze(demo_packets)
    score = calculate_threat_score(alerts)
    db: DatabaseManager = st.session_state["db_manager"]
    sess_id = db.create_session(
        session_name="Sample Traffic Session",
        mode="Pre-loaded",
        interface_or_file="Sample Network Traffic",
        packet_count=len(demo_packets),
        total_bytes=sum(p.size for p in demo_packets),
        threat_score=score.score,
        risk_level=score.risk_level,
        is_simulated=True,
    )
    db.upsert_alerts(alerts, session_id=sess_id)


def _activate_pcap_dataset(packets: List[PacketRecord], filename: str) -> None:
    engine: PacketCaptureEngine = st.session_state["capture_engine"]
    if engine.status in ("running", "paused"):
        engine.stop()
    st.session_state["active_source_mode"] = "PCAP File"
    st.session_state["active_source_name"] = filename
    st.session_state["active_packets"] = packets

    detector = ThreatDetector(st.session_state["detection_config"])
    alerts = detector.analyze(packets)
    score = calculate_threat_score(alerts)
    db: DatabaseManager = st.session_state["db_manager"]
    sess_id = db.create_session(
        session_name=f"PCAP: {filename}",
        mode="PCAP Analysis",
        interface_or_file=filename,
        packet_count=len(packets),
        total_bytes=sum(p.size for p in packets),
        threat_score=score.score,
        risk_level=score.risk_level,
        is_simulated=False,
    )
    db.save_packets(sess_id, packets, max_rows=1000)
    db.upsert_alerts(alerts, session_id=sess_id)


def _save_live_snapshot(iface_name: str) -> None:
    engine: PacketCaptureEngine = st.session_state["capture_engine"]
    packets = engine.get_packets()
    if not packets:
        return
    detector = ThreatDetector(st.session_state["detection_config"])
    alerts = detector.analyze(packets)
    score = calculate_threat_score(alerts)
    db: DatabaseManager = st.session_state["db_manager"]
    sess_id = db.create_session(
        session_name=f"Live Capture ({iface_name})",
        mode="Live Capture",
        interface_or_file=iface_name,
        packet_count=len(packets),
        total_bytes=sum(p.size for p in packets),
        threat_score=score.score,
        risk_level=score.risk_level,
        is_simulated=False,
    )
    db.save_packets(sess_id, packets, max_rows=1000)
    db.upsert_alerts(alerts, session_id=sess_id)


def _render_sidebar(mode_label: str, packets: List[PacketRecord], score_result: ThreatScoreResult) -> str:
    """Render the full professional SOC sidebar and return the selected page name."""
    with st.sidebar:
        # ── Brand Header ──────────────────────────────────────────────────────
        logo_path = Path(ASSETS_DIR) / "netsentry_logo.svg"
        if logo_path.exists():
            col_l, col_t = st.columns([0.28, 0.72])
            with col_l:
                st.image(str(logo_path), width=48)
            with col_t:
                st.markdown(
                    "<div style='padding-top:4px'>"
                    "<span style='font-size:1.2rem;font-weight:700;color:#E6EDF7;letter-spacing:-0.02em;'>NetSentry</span><br>"
                    "<span style='font-size:0.72rem;color:#8B9BB4;text-transform:uppercase;letter-spacing:0.08em;'>SOC Network Analyzer</span>"
                    "</div>",
                    unsafe_allow_html=True,
                )
        else:
            st.markdown(
                "<div style='padding:0.6rem 0'>"
                "<span style='font-size:1.25rem;font-weight:700;color:#E6EDF7;'>🛡️ NetSentry</span><br>"
                "<span style='font-size:0.72rem;color:#8B9BB4;text-transform:uppercase;letter-spacing:0.08em;'>SOC Network Analyzer</span>"
                "</div>",
                unsafe_allow_html=True,
            )

        st.markdown("<hr style='border-color:#1E2D4A;margin:0.6rem 0 0.8rem;'>", unsafe_allow_html=True)

        # ── Navigation ────────────────────────────────────────────────────────
        st.markdown(
            "<span style='font-size:0.7rem;font-weight:700;text-transform:uppercase;"
            "letter-spacing:0.1em;color:#8B9BB4;'>Navigation</span>",
            unsafe_allow_html=True,
        )

        # Group pages for logical visual separation
        nav_groups = {
            "MONITORING": ["Overview Dashboard", "Live Packet Capture"],
            "ANALYSIS": ["Packet Explorer", "Threat Detection", "Alert Center"],
            "FORENSICS": ["PCAP Analyzer", "Reports"],
            "SYSTEM": ["Settings / About"],
        }

        selected_page = st.session_state.get("selected_page", "Overview Dashboard")

        for group_name, group_pages in nav_groups.items():
            st.markdown(
                f"<div style='font-size:0.63rem;font-weight:700;text-transform:uppercase;"
                f"letter-spacing:0.12em;color:#3B82F6;margin:0.7rem 0 0.3rem;'>{group_name}</div>",
                unsafe_allow_html=True,
            )
            for page in group_pages:
                icon = PAGE_ICONS.get(page, "▸")
                is_active = (selected_page == page)
                btn_style = (
                    "background:rgba(0,212,255,0.12);border:1px solid rgba(0,212,255,0.3);"
                    "color:#00D4FF;font-weight:700;" if is_active
                    else "background:transparent;border:1px solid transparent;color:#8B9BB4;"
                )
                if st.sidebar.button(
                    f"{icon}  {page}",
                    key=f"nav_{page}",
                    use_container_width=True,
                ):
                    st.session_state["selected_page"] = page
                    selected_page = page
                    st.rerun()

        st.markdown("<hr style='border-color:#1E2D4A;margin:0.8rem 0;'>", unsafe_allow_html=True)

        # ── Session Status Panel ──────────────────────────────────────────────
        st.markdown(
            "<span style='font-size:0.7rem;font-weight:700;text-transform:uppercase;"
            "letter-spacing:0.1em;color:#8B9BB4;'>Session Status</span>",
            unsafe_allow_html=True,
        )

        # Mode indicator dot
        mode_color = "#10B981" if mode_label == "Live Capture" else ("#00D4FF" if mode_label == "PCAP Analysis" else "#F59E0B")
        mode_dot = f"<span style='display:inline-block;width:8px;height:8px;border-radius:50%;background:{mode_color};margin-right:6px;'></span>"
        st.markdown(
            f"<div style='margin:0.5rem 0 0.3rem;'>{mode_dot}"
            f"<span style='font-size:0.8rem;color:#E6EDF7;font-weight:600;'>{mode_label}</span></div>",
            unsafe_allow_html=True,
        )
        st.markdown(
            f"<div style='font-size:0.78rem;color:#8B9BB4;margin-bottom:0.2rem;'>"
            f"📦 <b style='color:#E6EDF7;'>{len(packets):,}</b> packets loaded</div>",
            unsafe_allow_html=True,
        )

        # Threat score mini-badge
        score_color = "#EF4444" if score_result.risk_level == "High" else ("#F59E0B" if score_result.risk_level == "Medium" else "#10B981")
        st.markdown(
            f"<div style='margin:0.3rem 0 0.6rem;font-size:0.78rem;color:#8B9BB4;'>"
            f"🎯 Threat Score: <b style='color:{score_color};font-size:0.9rem;'>"
            f"{score_result.score}/100</b> "
            f"<span style='color:{score_color};font-size:0.72rem;font-weight:700;'>"
            f"({score_result.risk_level} Risk)</span></div>",
            unsafe_allow_html=True,
        )

        # Quick action buttons
        st.markdown(
            "<div style='font-size:0.63rem;font-weight:700;text-transform:uppercase;"
            "letter-spacing:0.12em;color:#3B82F6;margin:0.4rem 0 0.3rem;'>Quick Actions</div>",
            unsafe_allow_html=True,
        )
        if st.button("🔄  Reload Sample Traffic", use_container_width=True):
            _load_sample_packets(generate_demo_traffic())
            st.rerun()

        if mode_label != "Live Capture":
            if st.button("📡  Start Live Capture", use_container_width=True):
                st.session_state["active_source_mode"] = "Live Capture"
                st.session_state["active_source_name"] = "Live Interface"
                st.session_state["selected_page"] = "Live Packet Capture"
                st.rerun()

        st.markdown("<hr style='border-color:#1E2D4A;margin:0.8rem 0 0.5rem;'>", unsafe_allow_html=True)

        # ── Footer notice ─────────────────────────────────────────────────────
        st.markdown(
            "<div style='font-size:0.68rem;color:#4A5568;line-height:1.5;'>"
            "🔒 <b style='color:#6B7280;'>Ethical Use Only.</b> Monitor only authorized "
            "network interfaces. Payload inspection & TLS decryption are disabled."
            "</div>",
            unsafe_allow_html=True,
        )

    return selected_page


def main() -> None:
    inject_custom_css()
    _init_session_state()

    db: DatabaseManager = st.session_state["db_manager"]
    engine: PacketCaptureEngine = st.session_state["capture_engine"]
    config: DetectionConfig = st.session_state["detection_config"]

    packets, mode_label, source_name, duration_seconds = _get_active_telemetry()
    detector = ThreatDetector(config=config)
    alerts: List[ThreatAlert] = detector.analyze(packets)
    score_result: ThreatScoreResult = calculate_threat_score(alerts)

    selected_page = _render_sidebar(mode_label, packets, score_result)

    # Route to Selected Page
    if selected_page == "Overview Dashboard":
        render_overview(packets, alerts, score_result, mode_label)
    elif selected_page == "Live Packet Capture":
        render_live_capture(engine, on_load_sample=_load_sample_packets, on_save_snapshot=_save_live_snapshot)
    elif selected_page == "Packet Explorer":
        render_packet_explorer(packets)
    elif selected_page == "Threat Detection":
        def _update_cfg(new_cfg: DetectionConfig) -> None:
            st.session_state["detection_config"] = new_cfg
            new_alerts = ThreatDetector(new_cfg).analyze(packets)
            db.upsert_alerts(new_alerts)
        render_threat_detection(packets, alerts, score_result, config, on_update_config=_update_cfg)
    elif selected_page == "Alert Center":
        render_alert_center(db)
    elif selected_page == "PCAP Analyzer":
        render_pcap_analyzer(config, on_activate_pcap=_activate_pcap_dataset)
    elif selected_page == "Reports":
        render_reports(packets, alerts, score_result, source_name, mode_label, duration_seconds)
    elif selected_page == "Settings / About":
        def _reset_cfg() -> None:
            st.session_state["detection_config"] = DetectionConfig()
        render_settings_about(config, on_reset_config=_reset_cfg)


if __name__ == "__main__":
    main()
