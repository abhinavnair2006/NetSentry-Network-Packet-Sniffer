"""Synthetic network traffic generator for NetSentry Demo Mode.

Generates realistic, clearly labeled simulated PacketRecord metadata without
requiring administrator/root privileges or live packet capture drivers.
"""

from __future__ import annotations

import random
import time
from typing import List

from core.packet_analyzer import PacketRecord
from utils.helpers import timestamp_to_iso

LOCAL_WORKSTATIONS = ["192.168.1.25", "192.168.1.34", "192.168.1.105"]
DNS_RESOLVER = "192.168.1.1"
EXTERNAL_WEB_IPS = [
    "140.82.121.4",   # github.com
    "104.16.132.229", # cloudflare
    "151.101.1.69",   # fastly
    "172.217.16.142", # google
    "52.94.236.248",  # aws
]
DOMAINS = [
    "github.com",
    "api.github.com",
    "docs.python.org",
    "pypi.org",
    "cdn.jsdelivr.net",
    "status.cloudflare.com",
    "updates.ubuntu.com",
]


def generate_demo_traffic(
    num_normal: int = 120,
    include_port_scan: bool = True,
    include_syn_flood: bool = True,
    include_burst: bool = True,
    include_suspicious_ports: bool = True,
    include_icmp_spike: bool = True,
    seed: int | None = None,
) -> List[PacketRecord]:
    """Generate a realistic batch of simulated network traffic metadata."""
    rng = random.Random(seed)
    base_ts = time.time() - 90.0
    records: List[PacketRecord] = []
    pkt_num = 1

    def add_pkt(
        ts: float,
        src_ip: str,
        dst_ip: str,
        src_port: int | None,
        dst_port: int | None,
        protocol: str,
        transport: str,
        size: int,
        tcp_flags: str = "",
        dns_query: str = "",
        direction: str = "Outgoing",
    ) -> None:
        nonlocal pkt_num
        has_dns = protocol == "DNS"
        port_part = f":{src_port} -> {dst_ip}:{dst_port}" if src_port is not None and dst_port is not None else f" -> {dst_ip}"
        flag_part = f" [{tcp_flags}]" if tcp_flags else ""
        dns_part = f" | {dns_query}" if dns_query else ""
        records.append(
            PacketRecord(
                packet_number=pkt_num,
                timestamp=ts,
                timestamp_str=timestamp_to_iso(ts),
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                transport_protocol=transport,
                size=size,
                tcp_flags=tcp_flags,
                dns_query=dns_query,
                has_dns=has_dns,
                direction=direction,
                ttl=rng.choice([64, 128, 55]),
                ip_version=4,
                summary=f"{protocol} {src_ip}{port_part}{flag_part}{dns_part}",
                is_simulated=True,
            )
        )
        pkt_num += 1

    # 1. Normal browsing, DNS queries, and standard ICMP pings
    for i in range(num_normal):
        ts = base_ts + (i / max(1, num_normal)) * 85.0 + rng.uniform(0.0, 0.3)
        host = rng.choice(LOCAL_WORKSTATIONS)
        choice = rng.random()
        if choice < 0.22:
            domain = rng.choice(DOMAINS)
            sport = rng.randint(49152, 65000)
            add_pkt(ts, host, DNS_RESOLVER, sport, 53, "DNS", "UDP", rng.randint(68, 110), dns_query=f"{domain} (A)", direction="Internal")
            add_pkt(ts + 0.02, DNS_RESOLVER, host, 53, sport, "DNS", "UDP", rng.randint(90, 180), dns_query=f"{domain} (A)", direction="Internal")
        elif choice < 0.78:
            ext = rng.choice(EXTERNAL_WEB_IPS)
            sport = rng.randint(49152, 65000)
            dport = rng.choice([443, 443, 443, 80])
            flags = rng.choice(["ACK", "PSH-ACK", "SYN", "SYN-ACK", "FIN-ACK"])
            if flags == "SYN-ACK":
                add_pkt(ts, ext, host, dport, sport, "TCP", "TCP", rng.randint(60, 74), tcp_flags="SYN-ACK", direction="Incoming")
            else:
                add_pkt(ts, host, ext, sport, dport, "TCP", "TCP", rng.randint(66, 1420), tcp_flags=flags, direction="Outgoing")
        elif choice < 0.93:
            ext = rng.choice(EXTERNAL_WEB_IPS)
            sport = rng.randint(49152, 65000)
            add_pkt(ts, host, ext, sport, 443, "UDP", "UDP", rng.randint(120, 1280), direction="Outgoing")
        else:
            add_pkt(ts, host, "8.8.8.8", None, None, "ICMP", "ICMP", 74, direction="Outgoing")
            add_pkt(ts + 0.03, "8.8.8.8", host, None, None, "ICMP", "ICMP", 74, direction="Incoming")

    # 2. Simulated Port Scan (single external IP probing 18 destination ports)
    if include_port_scan:
        scan_ts = base_ts + 45.0
        scanner_ip = "198.51.100.44"
        target_ip = "192.168.1.25"
        scan_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 5432, 5900, 8080, 8443]
        for idx, dport in enumerate(scan_ports):
            add_pkt(
                scan_ts + idx * 0.25,
                scanner_ip,
                target_ip,
                41000 + idx,
                dport,
                "TCP",
                "TCP",
                60,
                tcp_flags="SYN",
                direction="Incoming",
            )

    # 3. Simulated SYN Flood indicator
    if include_syn_flood:
        syn_ts = base_ts + 58.0
        attacker = "203.0.113.77"
        victim = "192.168.1.25"
        for idx in range(48):
            add_pkt(
                syn_ts + idx * 0.08,
                attacker,
                victim,
                30000 + idx,
                443,
                "TCP",
                "TCP",
                60,
                tcp_flags="SYN",
                direction="Incoming",
            )

    # 4. Simulated Traffic Burst
    if include_burst:
        burst_ts = base_ts + 70.0
        for idx in range(55):
            add_pkt(
                burst_ts + idx * 0.04,
                "192.168.1.34",
                "52.94.236.248",
                55100 + (idx % 5),
                443,
                "TCP",
                "TCP",
                rng.randint(900, 1480),
                tcp_flags="PSH-ACK",
                direction="Outgoing",
            )

    # 5. Simulated Suspicious Ports (Telnet/SMB/4444)
    if include_suspicious_ports:
        sus_ts = base_ts + 64.0
        for idx in range(5):
            add_pkt(
                sus_ts + idx * 0.5,
                "192.168.1.105",
                "198.51.100.99",
                51200 + idx,
                4444,
                "TCP",
                "TCP",
                128,
                tcp_flags="PSH-ACK",
                direction="Outgoing",
            )
        for idx in range(4):
            add_pkt(
                sus_ts + 3.0 + idx * 0.4,
                "203.0.113.19",
                "192.168.1.25",
                49200 + idx,
                3389,
                "TCP",
                "TCP",
                74,
                tcp_flags="SYN",
                direction="Incoming",
            )

    # 6. Simulated Unusual ICMP Spike
    if include_icmp_spike:
        icmp_ts = base_ts + 78.0
        for idx in range(30):
            add_pkt(
                icmp_ts + idx * 0.12,
                "198.51.100.88",
                f"192.168.1.{10 + (idx % 20)}",
                None,
                None,
                "ICMP",
                "ICMP",
                64,
                direction="Incoming",
            )

    # Sort chronologically and renumber packets sequentially
    records.sort(key=lambda r: r.timestamp)
    for i, rec in enumerate(records, start=1):
        rec.packet_number = i

    return records
