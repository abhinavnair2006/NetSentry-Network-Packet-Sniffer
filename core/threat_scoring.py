"""NetSentry Threat Score calculation and explainability module."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Sequence

from core.threat_detector import ThreatAlert

SEVERITY_POINTS: Dict[str, int] = {
    "Low": 8,
    "Medium": 18,
    "High": 30,
}

RULE_LABELS: Dict[str, str] = {
    "port_scan": "Port Scanning Indicators",
    "syn_flood": "SYN Flood Indicators",
    "traffic_burst": "Traffic Burst Anomalies",
    "suspicious_port": "Suspicious / Sensitive Port Hits",
    "unusual_icmp": "Unusual ICMP Activity",
}

RULE_CAP_POINTS: Dict[str, int] = {
    "port_scan": 35,
    "syn_flood": 35,
    "traffic_burst": 20,
    "suspicious_port": 25,
    "unusual_icmp": 20,
}


@dataclass
class RuleContribution:
    """Breakdown of how a single heuristic rule impacted the NetSentry Threat Score."""

    rule_key: str
    rule_name: str
    alert_count: int
    points: int
    max_severity: str


@dataclass
class ThreatScoreResult:
    """Complete NetSentry Threat Score output with risk tier and explanation."""

    score: int
    risk_level: str  # Low | Medium | High
    explanation: str
    disclaimer: str
    contributions: List[RuleContribution] = field(default_factory=list)
    is_simulated: bool = False


def calculate_threat_score(alerts: Sequence[ThreatAlert]) -> ThreatScoreResult:
    """Compute the NetSentry Threat Score (0-100) from generated heuristic alerts.

    The score summarizes observed suspicious indicators and is explicitly not a
    confirmed probability of compromise.
    """
    disclaimer = (
        "NetSentry Threat Score (0-100) is a heuristic triage index derived from rule-based traffic "
        "indicators. It highlights patterns worth investigating and is NOT a confirmed probability of compromise."
    )

    if not alerts:
        return ThreatScoreResult(
            score=0,
            risk_level="Low",
            explanation="No heuristic threat rules were triggered in the analyzed traffic.",
            disclaimer=disclaimer,
            contributions=[],
            is_simulated=False,
        )

    grouped: Dict[str, List[ThreatAlert]] = {}
    for alert in alerts:
        grouped.setdefault(alert.rule_key, []).append(alert)

    severity_rank = {"Low": 1, "Medium": 2, "High": 3}
    contributions: List[RuleContribution] = []
    total_points = 0

    for rule_key, rule_alerts in grouped.items():
        raw_pts = sum(SEVERITY_POINTS.get(a.severity, 10) for a in rule_alerts)
        cap = RULE_CAP_POINTS.get(rule_key, 25)
        capped_pts = min(raw_pts, cap)
        total_points += capped_pts
        max_sev = max(rule_alerts, key=lambda a: severity_rank.get(a.severity, 0)).severity
        contributions.append(
            RuleContribution(
                rule_key=rule_key,
                rule_name=RULE_LABELS.get(rule_key, rule_key.replace("_", " ").title()),
                alert_count=len(rule_alerts),
                points=capped_pts,
                max_severity=max_sev,
            )
        )

    contributions.sort(key=lambda c: c.points, reverse=True)
    score = min(100, max(0, total_points))

    if score >= 65:
        risk_level = "High"
    elif score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    top_reasons = ", ".join(f"{c.rule_name} (+{c.points})" for c in contributions[:3])
    is_sim = any(a.is_simulated for a in alerts)
    sim_prefix = "[SIMULATED TRAFFIC] " if is_sim else ""
    explanation = (
        f"{sim_prefix}Score {score}/100 ({risk_level} Risk) driven by {len(alerts)} heuristic alert(s): "
        f"{top_reasons}."
    )

    return ThreatScoreResult(
        score=score,
        risk_level=risk_level,
        explanation=explanation,
        disclaimer=disclaimer,
        contributions=contributions,
        is_simulated=is_sim,
    )
