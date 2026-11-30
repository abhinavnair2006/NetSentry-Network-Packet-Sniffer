"""Unit tests for SQLite DatabaseManager."""

from pathlib import Path

from core.packet_analyzer import PacketRecord
from core.threat_detector import ThreatAlert
from database.db_manager import DatabaseManager


def test_sqlite_sessions_packets_and_alert_review_workflow(tmp_path: Path) -> None:
    db = DatabaseManager(db_path=tmp_path / "test_netsentry.db")
    sess_id = db.create_session(
        session_name="Unit Test Session",
        mode="Demo Mode",
        interface_or_file="Synthetic",
        packet_count=2,
        total_bytes=200,
        threat_score=35,
        risk_level="Medium",
        is_simulated=True,
    )
    assert sess_id > 0

    pkts = [
        PacketRecord(1, 100.0, "2026-01-01 00:00:00", "192.168.1.10", "8.8.8.8", 50000, 53, "DNS", "UDP", 80, "", "example.com (A)", True, "Outgoing", 64, 4, "DNS", True),
    ]
    saved = db.save_packets(sess_id, pkts)
    assert saved == 1

    alert = ThreatAlert(
        alert_id="ALT-TEST0001",
        timestamp=100.0,
        timestamp_str="2026-01-01 00:00:00",
        source_ip="198.51.100.44",
        destination_ip="192.168.1.25",
        alert_type="Port Scan",
        severity="High",
        reason="Test scan",
        recommended_steps="Check firewall",
        rule_key="port_scan",
        is_simulated=True,
    )
    db.upsert_alerts([alert], session_id=sess_id)

    fetched = db.get_alerts(severity="High", ip_query="198.51.100.44")
    assert len(fetched) == 1
    assert fetched[0]["reviewed"] == 0

    db.set_alert_reviewed("ALT-TEST0001", reviewed=True, notes="Authorized lab scan")
    reviewed_list = db.get_alerts(reviewed_filter="Reviewed")
    assert len(reviewed_list) == 1
    assert reviewed_list[0]["notes"] == "Authorized lab scan"

    # Re-upserting same alert ID must preserve reviewed state
    db.upsert_alerts([alert], session_id=sess_id)
    assert db.get_alerts(reviewed_filter="Reviewed")[0]["reviewed"] == 1
