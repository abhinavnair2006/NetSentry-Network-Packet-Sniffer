"""Safe offline PCAP/PCAPNG file ingestion and CSV metadata export."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import List, Tuple

import pandas as pd
from scapy.utils import PcapNgReader, PcapReader

from config.settings import MAX_PCAP_FILE_SIZE_MB, MAX_PCAP_PACKETS
from core.packet_analyzer import PacketRecord, analyze_scapy_packet
from utils.helpers import get_local_host_ips


def parse_pcap_bytes(
    file_bytes: bytes,
    filename: str,
    max_size_mb: int = MAX_PCAP_FILE_SIZE_MB,
    max_packets: int = MAX_PCAP_PACKETS,
) -> Tuple[List[PacketRecord], str]:
    """Safely parse uploaded .pcap or .pcapng bytes within resource limits."""
    ext = Path(filename).suffix.lower()
    if ext not in (".pcap", ".pcapng"):
        return [], f"Unsupported file format '{ext}'. Please upload a .pcap or .pcapng file."

    size_mb = len(file_bytes) / (1024 * 1024)
    if size_mb > max_size_mb:
        return [], (
            f"File '{filename}' is {size_mb:.1f} MB, exceeding the safe {max_size_mb} MB limit "
            "designed for responsive analysis on standard laptops."
        )

    if len(file_bytes) == 0:
        return [], "Uploaded file is empty."

    local_ips = get_local_host_ips()
    records: List[PacketRecord] = []
    truncated = False

    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=ext) as tmp:
            tmp.write(file_bytes)
            tmp_path = tmp.name

        reader_cls = PcapNgReader if ext == ".pcapng" else PcapReader
        pkt_num = 0
        with reader_cls(tmp_path) as reader:
            for pkt in reader:
                pkt_num += 1
                if pkt_num > max_packets:
                    truncated = True
                    break
                rec = analyze_scapy_packet(pkt, packet_number=len(records) + 1, local_ips=local_ips, is_simulated=False)
                if rec is not None:
                    records.append(rec)
    except Exception as exc:
        return [], f"Failed to parse PCAP file '{filename}': {exc}"
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    if not records:
        return [], f"No supported IP/ARP packets were found inside '{filename}'."

    status_msg = f"Loaded {len(records)} packet(s) from '{filename}'."
    if truncated:
        status_msg += f" Stopped at the safe cap of {max_packets} packets."
    return records, status_msg


def parse_pcap_file(
    file_path: str | Path,
    max_size_mb: int = MAX_PCAP_FILE_SIZE_MB,
    max_packets: int = MAX_PCAP_PACKETS,
) -> Tuple[List[PacketRecord], str]:
    """Read a local .pcap or .pcapng file from disk safely."""
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        return [], f"File not found: {file_path}"
    return parse_pcap_bytes(path.read_bytes(), path.name, max_size_mb=max_size_mb, max_packets=max_packets)


def packets_to_dataframe(packets: List[PacketRecord]) -> pd.DataFrame:
    """Convert PacketRecord items into a structured Pandas DataFrame."""
    if not packets:
        return pd.DataFrame(
            columns=[
                "packet_number",
                "timestamp",
                "timestamp_str",
                "src_ip",
                "dst_ip",
                "src_port",
                "dst_port",
                "protocol",
                "transport_protocol",
                "size",
                "tcp_flags",
                "dns_query",
                "has_dns",
                "direction",
                "ttl",
                "ip_version",
                "summary",
                "is_simulated",
            ]
        )
    return pd.DataFrame([p.to_dict() for p in packets])


def export_packets_csv(packets: List[PacketRecord]) -> bytes:
    """Export safe packet metadata fields (never payloads) as UTF-8 CSV bytes."""
    df = packets_to_dataframe(packets)
    export_cols = [
        "packet_number",
        "timestamp_str",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "size",
        "tcp_flags",
        "dns_query",
        "direction",
        "is_simulated",
    ]
    available = [c for c in export_cols if c in df.columns]
    return df[available].to_csv(index=False).encode("utf-8")
