"""Traffic filtering engine for NetSentry Packet Explorer."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Sequence

from core.packet_analyzer import PacketRecord


@dataclass
class PacketFilterCriteria:
    """Criteria for filtering captured or imported PacketRecord objects."""

    src_ip: str = ""
    dst_ip: str = ""
    protocol: str = "All"
    ip_version: str = "All"
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    min_size: Optional[int] = None
    max_size: Optional[int] = None
    start_time: Optional[float] = None
    end_time: Optional[float] = None
    search_query: str = ""


def filter_packets(
    packets: Sequence[PacketRecord],
    criteria: PacketFilterCriteria,
) -> List[PacketRecord]:
    """Return packets matching all non-empty filter criteria."""
    src_ip_q = criteria.src_ip.strip().lower()
    dst_ip_q = criteria.dst_ip.strip().lower()
    proto_q = criteria.protocol.strip().upper() if criteria.protocol else "ALL"
    ip_ver_q = criteria.ip_version.strip().upper() if criteria.ip_version else "ALL"
    search_q = criteria.search_query.strip().lower()

    results: List[PacketRecord] = []
    for pkt in packets:
        if src_ip_q and src_ip_q not in pkt.src_ip.lower():
            continue
        if dst_ip_q and dst_ip_q not in pkt.dst_ip.lower():
            continue
        if ip_ver_q == "IPV4" and pkt.ip_version != 4:
            continue
        if ip_ver_q == "IPV6" and pkt.ip_version != 6:
            continue
        if proto_q and proto_q != "ALL":
            if pkt.protocol.upper() != proto_q and pkt.transport_protocol.upper() != proto_q:
                continue
        if criteria.src_port is not None and pkt.src_port != criteria.src_port:
            continue
        if criteria.dst_port is not None and pkt.dst_port != criteria.dst_port:
            continue
        if criteria.min_size is not None and pkt.size < criteria.min_size:
            continue
        if criteria.max_size is not None and pkt.size > criteria.max_size:
            continue
        if criteria.start_time is not None and pkt.timestamp < criteria.start_time:
            continue
        if criteria.end_time is not None and pkt.timestamp > criteria.end_time:
            continue
        if search_q:
            haystack = " ".join(
                [
                    str(pkt.packet_number),
                    pkt.src_ip,
                    pkt.dst_ip,
                    str(pkt.src_port or ""),
                    str(pkt.dst_port or ""),
                    pkt.protocol,
                    pkt.tcp_flags,
                    pkt.dns_query,
                    pkt.summary,
                    pkt.direction,
                ]
            ).lower()
            if search_q not in haystack:
                continue
        results.append(pkt)
    return results
