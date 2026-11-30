"""Unit tests for multi-criteria packet filtering."""

from core.filters import PacketFilterCriteria, filter_packets
from core.packet_analyzer import PacketRecord


def _sample_records() -> list[PacketRecord]:
    return [
        PacketRecord(1, 100.0, "2026-01-01 00:01:40", "192.168.1.10", "140.82.121.4", 51000, 443, "TCP", "TCP", 512, "PSH-ACK", "", False, "Outgoing", 64, 4, "TCP 192.168.1.10 -> 140.82.121.4:443"),
        PacketRecord(2, 105.0, "2026-01-01 00:01:45", "192.168.1.10", "192.168.1.1", 52000, 53, "DNS", "UDP", 88, "", "github.com (A)", True, "Internal", 64, 4, "DNS github.com"),
        PacketRecord(3, 110.0, "2026-01-01 00:01:50", "198.51.100.44", "192.168.1.25", 41000, 22, "TCP", "TCP", 60, "SYN", "", False, "Incoming", 55, 4, "TCP SYN ssh"),
        PacketRecord(4, 120.0, "2026-01-01 00:02:00", "192.168.1.25", "8.8.8.8", None, None, "ICMP", "ICMP", 74, "", "", False, "Outgoing", 64, 4, "ICMP echo"),
    ]


def test_filter_by_protocol_and_ip() -> None:
    pkts = _sample_records()
    res = filter_packets(pkts, PacketFilterCriteria(protocol="DNS"))
    assert len(res) == 1
    assert res[0].packet_number == 2

    res_ip = filter_packets(pkts, PacketFilterCriteria(src_ip="198.51.100"))
    assert len(res_ip) == 1
    assert res_ip[0].dst_port == 22


def test_filter_by_ports_size_time_and_search() -> None:
    pkts = _sample_records()
    assert len(filter_packets(pkts, PacketFilterCriteria(dst_port=443))) == 1
    assert len(filter_packets(pkts, PacketFilterCriteria(min_size=100, max_size=600))) == 1
    assert len(filter_packets(pkts, PacketFilterCriteria(start_time=104.0, end_time=112.0))) == 2
    assert len(filter_packets(pkts, PacketFilterCriteria(search_query="github.com"))) == 1


def test_filter_by_ip_version() -> None:
    pkts = _sample_records() + [
        PacketRecord(5, 130.0, "2026-01-01 00:02:10", "2402:3a80::1", "2001:4860::8888", 50000, 443, "TCP", "TCP", 120, "ACK", "", False, "Outgoing", 64, 6, "TCP IPv6"),
    ]
    assert len(filter_packets(pkts, PacketFilterCriteria(ip_version="IPv4"))) == 4
    assert len(filter_packets(pkts, PacketFilterCriteria(ip_version="IPv6"))) == 1
    assert len(filter_packets(pkts, PacketFilterCriteria(ip_version="All"))) == 5
