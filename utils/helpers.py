"""Shared formatting, IP classification, and validation helpers for NetSentry."""

from __future__ import annotations

import ipaddress
import socket
from datetime import datetime, timezone
from typing import Iterable, Set

import psutil


def format_bytes(num_bytes: int | float) -> str:
    """Convert a byte count into a human-readable string (B, KB, MB, GB)."""
    value = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return f"{int(value)} B" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} TB"


def format_duration(seconds: float) -> str:
    """Format duration in seconds as HH:MM:SS or MM:SS."""
    total = max(0, int(seconds))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


def timestamp_to_iso(ts: float) -> str:
    """Convert a UNIX epoch timestamp to local ISO-like readable time."""
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def now_utc_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def is_valid_ip(ip_str: str) -> bool:
    """Return True if ip_str is a valid IPv4 or IPv6 address."""
    if not ip_str:
        return False
    try:
        ipaddress.ip_address(ip_str.strip())
        return True
    except ValueError:
        return False


def is_private_ip(ip_str: str) -> bool:
    """Return True if ip_str is a private, loopback, or link-local IP."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def get_local_host_ips() -> Set[str]:
    """Collect IPv4/IPv6 addresses assigned to local network interfaces."""
    ips: Set[str] = {"127.0.0.1", "::1"}
    try:
        for addrs in psutil.net_if_addrs().values():
            for addr in addrs:
                if addr.family in (socket.AF_INET, socket.AF_INET6):
                    clean = addr.address.split("%")[0]
                    ips.add(clean)
    except Exception:
        pass
    return ips


def classify_traffic_direction(
    src_ip: str,
    dst_ip: str,
    local_ips: Iterable[str] | None = None,
) -> str:
    """Classify a packet as Outgoing, Incoming, Internal, or External.

    Uses local interface IPs when available, falling back to RFC1918 private
    address heuristics so Demo Mode and offline PCAPs classify cleanly.
    """
    local_set = set(local_ips) if local_ips is not None else set()
    src_local = src_ip in local_set if local_set else is_private_ip(src_ip)
    dst_local = dst_ip in local_set if local_set else is_private_ip(dst_ip)

    if src_local and not dst_local:
        return "Outgoing"
    if not src_local and dst_local:
        return "Incoming"
    if src_local and dst_local:
        return "Internal"
    return "External"


def sanitize_text(value: object, max_len: int = 200) -> str:
    """Strip control characters and truncate text for safe display and storage."""
    text = str(value or "")
    cleaned = "".join(ch if ch.isprintable() else " " for ch in text).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned
