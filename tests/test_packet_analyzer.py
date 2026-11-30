"""Unit tests for packet parsing and privacy-safe metadata extraction."""

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

from core.packet_analyzer import analyze_scapy_packet, decode_tcp_flags


def test_tcp_packet_extraction_and_privacy() -> None:
    pkt = (
        Ether()
        / IP(src="192.168.1.25", dst="140.82.121.4", ttl=64)
        / TCP(sport=54321, dport=443, flags="SA")
        / b"Authorization: Bearer super_secret_token_12345"
    )
    record = analyze_scapy_packet(pkt, packet_number=1, local_ips={"192.168.1.25"})
    assert record is not None
    assert record.packet_number == 1
    assert record.src_ip == "192.168.1.25"
    assert record.dst_ip == "140.82.121.4"
    assert record.src_port == 54321
    assert record.dst_port == 443
    assert record.protocol == "TCP"
    assert record.transport_protocol == "TCP"
    assert record.tcp_flags == "SYN-ACK"
    assert record.direction == "Outgoing"
    # Privacy check: secret payload must never appear in metadata or summary
    assert "super_secret_token" not in record.summary
    assert "Bearer" not in record.summary


def test_dns_packet_extraction() -> None:
    pkt = (
        Ether()
        / IP(src="192.168.1.25", dst="192.168.1.1")
        / UDP(sport=55000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="docs.python.org"))
    )
    record = analyze_scapy_packet(pkt, packet_number=2, local_ips={"192.168.1.25"})
    assert record is not None
    assert record.protocol == "DNS"
    assert record.transport_protocol == "UDP"
    assert record.has_dns is True
    assert "docs.python.org" in record.dns_query


def test_icmp_and_arp_extraction() -> None:
    icmp_pkt = Ether() / IP(src="8.8.8.8", dst="192.168.1.25") / ICMP()
    rec_icmp = analyze_scapy_packet(icmp_pkt, packet_number=3, local_ips={"192.168.1.25"})
    assert rec_icmp is not None
    assert rec_icmp.protocol == "ICMP"
    assert rec_icmp.direction == "Incoming"

    arp_pkt = Ether() / ARP(psrc="192.168.1.1", pdst="192.168.1.25")
    rec_arp = analyze_scapy_packet(arp_pkt, packet_number=4, local_ips={"192.168.1.25"})
    assert rec_arp is not None
    assert rec_arp.protocol == "ARP"
    assert rec_arp.src_ip == "192.168.1.1"


def test_decode_tcp_flags_variants() -> None:
    assert decode_tcp_flags(0x02) == "SYN"
    assert decode_tcp_flags(0x18) == "PSH-ACK"
    assert decode_tcp_flags(None) == ""
