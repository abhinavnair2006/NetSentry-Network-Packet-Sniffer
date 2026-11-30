"""Unit tests for NetSentry Threat Score calculation."""

from core.threat_detector import ThreatAlert
from core.threat_scoring import calculate_threat_score


def _alert(aid: str, rule_key: str, severity: str, sim: bool = False) -> ThreatAlert:
    return ThreatAlert(
        alert_id=aid,
        timestamp=1000.0,
        timestamp_str="2026-01-01 00:00:00",
        source_ip="198.51.100.1",
        destination_ip="192.168.1.25",
        alert_type=rule_key,
        severity=severity,
        reason="Test reason",
        recommended_steps="Test steps",
        rule_key=rule_key,
        is_simulated=sim,
    )


def test_zero_alerts_yields_low_zero_score() -> None:
    res = calculate_threat_score([])
    assert res.score == 0
    assert res.risk_level == "Low"
    assert "NOT a confirmed probability" in res.disclaimer


def test_score_tiers_and_capping() -> None:
    med = calculate_threat_score([_alert("A1", "port_scan", "High")])
    assert med.score == 30
    assert med.risk_level == "Medium"

    high = calculate_threat_score([
        _alert("A1", "port_scan", "High"),
        _alert("A2", "syn_flood", "High"),
        _alert("A3", "suspicious_port", "High"),
        _alert("A4", "traffic_burst", "High"),
        _alert("A5", "unusual_icmp", "High"),
    ])
    assert 65 <= high.score <= 100
    assert high.risk_level == "High"
    assert len(high.contributions) == 5
