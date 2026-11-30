"""Alert Center — SQLite-backed alert management and analyst review workflow."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from dashboard.styles import render_kpi_card, render_page_header, severity_badge_html
from database.db_manager import DatabaseManager
from utils.helpers import format_bytes


def render_alert_center(db: DatabaseManager) -> None:
    """Render persistent alert management, severity filtering, IP search, and review tracking."""
    render_page_header(
        "Alert Center",
        "Manage, investigate, and track review status for all security alerts stored in the NetSentry database.",
        badge_text="SQLITE PERSISTENCE",
        badge_variant="cyan",
    )

    all_alerts = db.get_alerts()
    unreviewed_count = sum(1 for a in all_alerts if not a["reviewed"])
    high_count = sum(1 for a in all_alerts if a["severity"] == "High")
    reviewed_count = sum(1 for a in all_alerts if a["reviewed"])

    # ── Summary KPI Row ──────────────────────────────────────────────────────────
    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card("Stored Alerts", f"{len(all_alerts)}", "Total in alert database")
    with k2:
        render_kpi_card("Unreviewed", f"{unreviewed_count}", "Pending analyst triage", "#F59E0B" if unreviewed_count else "#10B981")
    with k3:
        render_kpi_card("High Severity", f"{high_count}", "Priority findings", "#EF4444" if high_count else "#10B981")
    with k4:
        render_kpi_card("Reviewed", f"{reviewed_count}", "Triaged by analyst", "#10B981")

    # ── Filter Bar ───────────────────────────────────────────────────────────────
    f1, f2, f3, f4 = st.columns([1.2, 1.8, 1.2, 1.0])
    with f1:
        sev_filter = st.selectbox("Filter by Severity", ["All", "High", "Medium", "Low"])
    with f2:
        ip_search = st.text_input("Search by IP Address", placeholder="e.g. 198.51.100.44 or 192.168")
    with f3:
        rev_filter = st.selectbox("Review Status", ["All", "Unreviewed", "Reviewed"])
    with f4:
        st.write("")
        st.write("")
        if st.button("🗑 Clear All Alerts", use_container_width=True, disabled=len(all_alerts) == 0):
            db.clear_alerts()
            st.success("Cleared all stored alerts from the database.")
            st.rerun()

    filtered_alerts = db.get_alerts(severity=sev_filter, ip_query=ip_search, reviewed_filter=rev_filter)

    # ── Alert Summary Table ──────────────────────────────────────────────────────
    if not filtered_alerts:
        st.info("No alerts match the current filter criteria.")
    else:
        summary_df = pd.DataFrame(
            [
                {
                    "Alert ID": a["alert_id"],
                    "Timestamp": a["timestamp_str"],
                    "Type": a["alert_type"],
                    "Severity": a["severity"],
                    "Source IP": a["source_ip"],
                    "Destination IP": a["destination_ip"],
                    "Status": "✅ Reviewed" if a["reviewed"] else "🔴 Unreviewed",
                }
                for a in filtered_alerts
            ]
        )
        st.dataframe(summary_df, use_container_width=True, hide_index=True, height=240)

        # ── Alert Triage Detail Cards ────────────────────────────────────────────
        st.markdown("---")
        st.subheader("🔍 Alert Triage & Investigation Steps")
        st.caption(
            "Expand each alert for a full analysis. Add analyst notes and mark alerts as reviewed "
            "to maintain a complete triage audit trail."
        )

        for alert in filtered_alerts:
            status_icon = "✅" if alert["reviewed"] else "🔴"
            status_label = "REVIEWED" if alert["reviewed"] else "OPEN"
            title = (
                f"{status_icon} [{alert['severity'].upper()}] {alert['alert_id']} — "
                f"{alert['alert_type']} | {alert['source_ip']} → {alert['destination_ip']} | {status_label}"
            )
            with st.expander(title, expanded=False):
                st.markdown(severity_badge_html(alert["severity"]), unsafe_allow_html=True)
                st.markdown(
                    f"**Timestamp:** `{alert['timestamp_str']}`  |  "
                    f"**Source IP:** `{alert['source_ip']}`  |  "
                    f"**Destination:** `{alert['destination_ip']}`"
                )
                st.markdown(f"**Detection Reason:** {alert['reason']}")
                st.markdown("**Recommended Investigation Steps:**")
                st.text(alert["recommended_steps"])

                note_val = st.text_input(
                    "Analyst Notes",
                    value=alert.get("notes") or "",
                    key=f"note_{alert['alert_id']}",
                    placeholder="Add triage conclusion, ticket reference, or false-positive justification…",
                )
                b_col1, b_col2, b_col3 = st.columns([1.2, 1.2, 2.6])
                with b_col1:
                    if not alert["reviewed"]:
                        if st.button("Mark Reviewed", key=f"rev_{alert['alert_id']}", type="primary", use_container_width=True):
                            db.set_alert_reviewed(alert["alert_id"], reviewed=True, notes=note_val)
                            st.rerun()
                    else:
                        if st.button("Reopen Alert", key=f"reopen_{alert['alert_id']}", use_container_width=True):
                            db.set_alert_reviewed(alert["alert_id"], reviewed=False, notes=note_val)
                            st.rerun()
                with b_col2:
                    if st.button("Delete Alert", key=f"del_{alert['alert_id']}", use_container_width=True):
                        db.delete_alert(alert["alert_id"])
                        st.rerun()

    # ── Session History ──────────────────────────────────────────────────────────
    st.markdown("---")
    st.subheader("📋 Analysis Session History")
    st.caption("Past capture and analysis sessions recorded in the NetSentry database.")
    sessions = db.get_sessions(limit=15)
    if sessions:
        sess_df = pd.DataFrame(
            [
                {
                    "ID": s["id"],
                    "Session Name": s["session_name"],
                    "Mode": s["mode"],
                    "Source": s["interface_or_file"],
                    "Packets": s["packet_count"],
                    "Data": format_bytes(s["total_bytes"]),
                    "Threat Score": f"{s['threat_score']}/100 ({s['risk_level']})",
                    "Recorded At": s["started_at"],
                }
                for s in sessions
            ]
        )
        st.dataframe(sess_df, use_container_width=True, hide_index=True)
    else:
        st.caption("No saved sessions recorded yet. Run a capture or load a PCAP file to populate session history.")
