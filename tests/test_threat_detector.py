"""Unit tests for the 5-rule heuristic ThreatDetector engine."""

from config.settings import DetectionConfig
from core.packet_analyzer import PacketRecord
from core.threat_detector import ThreatDetector


def _pkt(
    num: int,
    ts: float,
    src: str = "192.168.1.10",
    dst: str = "192.168.1.25",
    sport: int | None = 50000,
    dport: int | None = 443,
    proto: str = "TCP",
    transport: str = "TCP",
    flags: str = "ACK",
) -> PacketRecord:
    return PacketRecord(
        packet_number=num,
        timestamp=ts,
        timestamp_str="2026-01-01 00:00:00",
        src_ip=src,
        dst_ip=dst,
        src_port=sport,
        dst_port=dport,
        protocol=proto,
        transport_protocol=transport,
        size=64,
        tcp_flags=flags,
    )


def test_clean_traffic_produces_no_alerts() -> None:
    pkts = [_pkt(i, 1000.0 + i * 2.0, dport=443, flags="PSH-ACK") for i in range(1, 15)]
    alerts = ThreatDetector().analyze(pkts)
    assert alerts == []


def test_port_scan_detection() -> None:
    cfg = DetectionConfig(port_scan_unique_ports=8, port_scan_window_seconds=20)
    pkts = [_pkt(i, 1000.0 + i * 0.5, src="198.51.100.44", dport=100 + i, flags="SYN") for i in range(10)]
    alerts = ThreatDetector(cfg).analyze(pkts)
    assert any(a.rule_key == "port_scan" and a.source_ip == "198.51.100.44" for a in alerts)


def test_syn_flood_detection() -> None:
    cfg = DetectionConfig(syn_flood_packet_threshold=15, syn_flood_window_seconds=10)
    pkts = [_pkt(i, 2000.0 + i * 0.1, src="203.0.113.77", dst="192.168.1.25", sport=40000 + i, dport=443, flags="SYN") for i in range(20)]
    alerts = ThreatDetector(cfg).analyze(pkts)
    assert any(a.rule_key == "syn_flood" and a.destination_ip == "192.168.1.25" for a in alerts)


def test_traffic_burst_detection() -> None:
    cfg = DetectionConfig(traffic_burst_bucket_seconds=5, traffic_burst_min_packets=20, traffic_burst_multiplier=2.5)
    pkts = []
    # Baseline buckets: 2 packets each
    for b in range(4):
        pkts.append(_pkt(len(pkts) + 1, 3000.0 + b * 5.0 + 0.1))
        pkts.append(_pkt(len(pkts) + 1, 3000.0 + b * 5.0 + 0.5))
    # Burst bucket: 25 packets
    for i in range(25):
        pkts.append(_pkt(len(pkts) + 1, 3025.0 + i * 0.05))
    alerts = ThreatDetector(cfg).analyze(pkts)
    assert any(a.rule_key == "traffic_burst" for a in alerts)


def test_suspicious_port_and_icmp_detection() -> None:
    cfg = DetectionConfig(suspicious_ports_min_hits=3, icmp_flood_threshold=10, icmp_flood_window_seconds=10)
    pkts = [_pkt(i, 4000.0 + i * 0.5, dport=4444, flags="PSH-ACK") for i in range(4)]
    pkts.extend(
        _pkt(100 + i, 4010.0 + i * 0.2, src="198.51.100.88", dst="192.168.1.25", sport=None, dport=None, proto="ICMP", transport="ICMP", flags="")
        for i in range(12)
    )
    alerts = ThreatDetector(cfg).analyze(pkts)
    keys = {a.rule_key for a in alerts}
    assert "suspicious_port" in keys
    assert "unusual_icmp" in keys
