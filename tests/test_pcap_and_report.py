"""Unit tests for PCAP ingestion, CSV export, and PDF report generation."""

from pathlib import Path

from core.demo_generator import generate_demo_traffic
from core.pcap_handler import export_packets_csv, parse_pcap_bytes, parse_pcap_file
from core.threat_detector import ThreatDetector
from core.threat_scoring import calculate_threat_score
from sample_data.generate_samples import create_sample_pcap
from utils.report_generator import generate_pdf_report


def test_pcap_creation_parsing_and_csv_export(tmp_path: Path) -> None:
    pcap_path = create_sample_pcap(tmp_path / "sample.pcap")
    packets, msg = parse_pcap_file(pcap_path)
    assert len(packets) >= 40
    assert "Loaded" in msg

    csv_bytes = export_packets_csv(packets)
    csv_text = csv_bytes.decode("utf-8")
    assert "packet_number,timestamp_str,src_ip,dst_ip" in csv_text


def test_pcap_size_limit_enforced() -> None:
    oversized = b"0" * (2 * 1024 * 1024)
    packets, msg = parse_pcap_bytes(oversized, "big.pcap", max_size_mb=1)
    assert packets == []
    assert "exceeding" in msg


def test_pdf_report_generation() -> None:
    packets = generate_demo_traffic(num_normal=60, seed=42)
    alerts = ThreatDetector().analyze(packets)
    score = calculate_threat_score(alerts)
    pdf_bytes = generate_pdf_report(
        packets=packets,
        alerts=alerts,
        score_result=score,
        session_source="Demo Verification",
        capture_mode="Demo Mode",
        duration_seconds=90.0,
    )
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 5000
