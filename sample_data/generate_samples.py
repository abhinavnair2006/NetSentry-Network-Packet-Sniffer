"""Generate a sample .pcap file for NetSentry PCAP Analyzer testing and demos."""

from __future__ import annotations

import time
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap


def create_sample_pcap(output_path: Path) -> Path:
    """Create a realistic, safe sample PCAP with normal + simulated suspicious indicators."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    base_ts = time.time() - 60.0
    packets = []

    def append_pkt(pkt, offset: float) -> None:
        pkt.time = base_ts + offset
        packets.append(pkt)

    # Normal DNS queries
    for idx, domain in enumerate(["github.com", "docs.python.org", "pypi.org", "cloudflare.com"]):
        pkt = Ether() / IP(src="192.168.1.25", dst="192.168.1.1") / UDP(sport=51000 + idx, dport=53) / DNS(rd=1, qd=DNSQR(qname=domain))
        append_pkt(pkt, idx * 1.2)

    # Normal HTTPS traffic
    for idx in range(25):
        pkt = Ether() / IP(src="192.168.1.25", dst="140.82.121.4") / TCP(sport=52000 + (idx % 4), dport=443, flags="PA") / (b"X" * 120)
        append_pkt(pkt, 5.0 + idx * 0.6)

    # Simulated Port Scan (15 distinct ports)
    for idx, dport in enumerate([21, 22, 23, 25, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 5900, 8080]):
        pkt = Ether() / IP(src="198.51.100.44", dst="192.168.1.25") / TCP(sport=42000 + idx, dport=dport, flags="S")
        append_pkt(pkt, 22.0 + idx * 0.2)

    # Simulated Suspicious port hits (4444)
    for idx in range(5):
        pkt = Ether() / IP(src="192.168.1.105", dst="198.51.100.99") / TCP(sport=54000 + idx, dport=4444, flags="PA")
        append_pkt(pkt, 30.0 + idx * 0.4)

    # Simulated ICMP activity
    for idx in range(8):
        pkt = Ether() / IP(src="192.168.1.25", dst="8.8.8.8") / ICMP(type=8, code=0)
        append_pkt(pkt, 36.0 + idx * 0.3)

    wrpcap(str(output_path), packets)
    return output_path


if __name__ == "__main__":
    target = Path(__file__).resolve().parent / "sample_network_traffic.pcap"
    created = create_sample_pcap(target)
    print(f"Generated sample PCAP at: {created}")
