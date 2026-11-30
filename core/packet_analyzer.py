"""Safe packet metadata extraction and protocol identification using Scapy."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, Iterable, Optional

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP

from utils.helpers import classify_traffic_direction, sanitize_text, timestamp_to_iso

TCP_FLAG_NAMES = (
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
)

DNS_QTYPE_MAP = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
}


@dataclass
class PacketRecord:
    """Normalized, privacy-safe metadata representation of a network packet."""

    packet_number: int
    timestamp: float
    timestamp_str: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    transport_protocol: str
    size: int
    tcp_flags: str = ""
    dns_query: str = ""
    has_dns: bool = False
    direction: str = "Internal"
    ttl: Optional[int] = None
    ip_version: Optional[int] = None
    summary: str = ""
    is_simulated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Return a plain dictionary representation suitable for DataFrames/SQLite."""
        return asdict(self)


def decode_tcp_flags(flags_value: Any) -> str:
    """Convert Scapy TCP flags integer or FlagValue into a readable string."""
    if flags_value is None:
        return ""
    try:
        numeric = int(flags_value)
    except (TypeError, ValueError):
        return sanitize_text(flags_value, max_len=32)

    names = [name for bit, name in TCP_FLAG_NAMES if numeric & bit]
    return "-".join(names)


def extract_dns_query(packet: Any) -> str:
    """Extract only the DNS query domain name and record type (no payload)."""
    if not packet.haslayer(DNS):
        return ""
    dns_layer = packet.getlayer(DNS)
    if dns_layer is None:
        return ""

    # Only read query question name/type; ignore arbitrary TXT/resource payloads
    qd = packet.getlayer(DNSQR) if packet.haslayer(DNSQR) else getattr(dns_layer, "qd", None)
    if qd is not None and getattr(qd, "qname", None):
        raw_qname = qd.qname
        if isinstance(raw_qname, bytes):
            qname = raw_qname.decode("utf-8", errors="replace").rstrip(".")
        else:
            qname = str(raw_qname).rstrip(".")
        qtype = DNS_QTYPE_MAP.get(int(getattr(qd, "qtype", 0) or 0), str(getattr(qd, "qtype", "")))
        clean_name = sanitize_text(qname, max_len=120)
        return f"{clean_name} ({qtype})" if qtype else clean_name
    return "DNS Response" if getattr(dns_layer, "qr", 0) == 1 else "DNS Query"


def analyze_scapy_packet(
    packet: Any,
    packet_number: int,
    local_ips: Optional[Iterable[str]] = None,
    is_simulated: bool = False,
) -> Optional[PacketRecord]:
    """Extract safe, header-only metadata from a Scapy packet.

    Never reads Raw payloads, HTTP bodies, credentials, tokens, or TLS keys.
    Returns None for unsupported non-IP/ARP frames or malformed packets.
    """
    if packet is None:
        return None

    try:
        ts = float(getattr(packet, "time", None) or time.time())
    except (TypeError, ValueError):
        ts = time.time()

    try:
        size = int(len(packet))
    except Exception:
        size = 0

    src_ip = ""
    dst_ip = ""
    ttl: Optional[int] = None
    ip_version: Optional[int] = None

    if packet.haslayer(IP):
        ip_layer = packet.getlayer(IP)
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        ttl = int(getattr(ip_layer, "ttl", 0))
        ip_version = 4
    elif packet.haslayer(IPv6):
        ip6_layer = packet.getlayer(IPv6)
        src_ip = str(ip6_layer.src)
        dst_ip = str(ip6_layer.dst)
        ttl = int(getattr(ip6_layer, "hlim", 0))
        ip_version = 6
    elif packet.haslayer(ARP):
        arp_layer = packet.getlayer(ARP)
        src_ip = str(getattr(arp_layer, "psrc", "0.0.0.0"))
        dst_ip = str(getattr(arp_layer, "pdst", "0.0.0.0"))
    else:
        return None

    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags = ""
    transport_protocol = "Other"
    protocol = "Other"

    if packet.haslayer(TCP):
        tcp_layer = packet.getlayer(TCP)
        src_port = int(tcp_layer.sport)
        dst_port = int(tcp_layer.dport)
        tcp_flags = decode_tcp_flags(tcp_layer.flags)
        transport_protocol = "TCP"
        protocol = "TCP"
    elif packet.haslayer(UDP):
        udp_layer = packet.getlayer(UDP)
        src_port = int(udp_layer.sport)
        dst_port = int(udp_layer.dport)
        transport_protocol = "UDP"
        protocol = "UDP"
    elif packet.haslayer(ICMP):
        transport_protocol = "ICMP"
        protocol = "ICMP"
    elif packet.haslayer(ARP):
        transport_protocol = "ARP"
        protocol = "ARP"
    elif ip_version == 6:
        nh = int(getattr(packet.getlayer(IPv6), "nh", -1))
        if nh == 58:
            transport_protocol = "ICMP"
            protocol = "ICMPv6"

    dns_query = extract_dns_query(packet)
    has_dns = bool(dns_query) or (src_port == 53 or dst_port == 53)
    if has_dns and protocol in ("UDP", "TCP"):
        protocol = "DNS"
        if not dns_query:
            dns_query = "DNS Traffic (Port 53)"

    direction = classify_traffic_direction(src_ip, dst_ip, local_ips=local_ips)

    port_part = f":{src_port} -> {dst_ip}:{dst_port}" if src_port is not None and dst_port is not None else f" -> {dst_ip}"
    flag_part = f" [{tcp_flags}]" if tcp_flags else ""
    dns_part = f" | {dns_query}" if dns_query else ""
    summary = sanitize_text(f"{protocol} {src_ip}{port_part}{flag_part}{dns_part}", max_len=180)

    return PacketRecord(
        packet_number=packet_number,
        timestamp=ts,
        timestamp_str=timestamp_to_iso(ts),
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        transport_protocol=transport_protocol,
        size=size,
        tcp_flags=tcp_flags,
        dns_query=dns_query,
        has_dns=has_dns,
        direction=direction,
        ttl=ttl,
        ip_version=ip_version,
        summary=summary,
        is_simulated=is_simulated,
    )
