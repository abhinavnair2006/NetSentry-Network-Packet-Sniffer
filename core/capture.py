"""Live network packet capture engine using Scapy with graceful error handling."""

from __future__ import annotations

import os
import platform
import socket
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, List, Optional, Set, Tuple

import psutil

from config.settings import MAX_IN_MEMORY_PACKETS
from core.packet_analyzer import PacketRecord, analyze_scapy_packet
from utils.helpers import get_local_host_ips


@dataclass
class NetworkInterface:
    """Represents a detectable host network interface."""

    name: str
    scapy_iface: str
    description: str = ""
    ips: List[str] = field(default_factory=list)
    is_up: bool = True

    @property
    def display_label(self) -> str:
        ip_text = ", ".join(self.ips[:2]) if self.ips else "No IP"
        state = "UP" if self.is_up else "DOWN"
        return f"{self.name} ({ip_text}) [{state}]"


def list_network_interfaces() -> List[NetworkInterface]:
    """Detect available network interfaces with friendly names, IPs, and status."""
    interfaces: List[NetworkInterface] = []
    stats = {}
    addrs = {}
    try:
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
    except Exception:
        pass

    scapy_ifaces = {}
    try:
        from scapy.all import conf

        for key, iface_obj in conf.ifaces.items():
            iface_name = getattr(iface_obj, "name", str(key))
            scapy_ifaces[iface_name] = iface_obj
    except Exception:
        pass

    seen_names: Set[str] = set()
    for name, addr_list in addrs.items():
        ips = [
            addr.address.split("%")[0]
            for addr in addr_list
            if addr.family in (socket.AF_INET, socket.AF_INET6)
        ]
        is_up = bool(stats.get(name).isup) if name in stats else True
        scapy_obj = scapy_ifaces.get(name)
        desc = getattr(scapy_obj, "description", "") if scapy_obj else ""
        scapy_target = getattr(scapy_obj, "network_name", name) if scapy_obj else name
        interfaces.append(
            NetworkInterface(
                name=name,
                scapy_iface=scapy_target,
                description=desc or name,
                ips=ips,
                is_up=is_up,
            )
        )
        seen_names.add(name)

    for name, scapy_obj in scapy_ifaces.items():
        if name not in seen_names:
            desc = getattr(scapy_obj, "description", name)
            ip_val = getattr(scapy_obj, "ip", "")
            interfaces.append(
                NetworkInterface(
                    name=name,
                    scapy_iface=getattr(scapy_obj, "network_name", name),
                    description=desc,
                    ips=[ip_val] if ip_val else [],
                    is_up=True,
                )
            )

    interfaces.sort(key=lambda i: (not i.is_up, not bool(i.ips), i.name.lower()))
    return interfaces


def check_capture_capability() -> Tuple[bool, str]:
    """Check if live packet capture is likely supported on this system."""
    system_name = platform.system()
    try:
        from scapy.all import conf

        if system_name == "Windows":
            if not getattr(conf, "use_pcap", False):
                return (
                    False,
                    "Npcap driver was not detected by Scapy. Install Npcap (with WinPcap API-compatible mode) "
                    "or use Demo Mode without administrator privileges.",
                )
            npcap_dir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap")
            if not os.path.isdir(npcap_dir):
                return (
                    False,
                    "Npcap is not installed in System32\\Npcap. Install Npcap for live capture or switch to Demo Mode.",
                )
            return True, "Npcap detected. Run terminal as Administrator if capture permissions are denied."

        if hasattr(os, "geteuid") and os.geteuid() != 0:
            return (
                False,
                "Live capture on Linux/macOS usually requires root privileges or CAP_NET_RAW on Python. "
                "You can still use Demo Mode or PCAP Analyzer without elevated privileges.",
            )
        return True, "Live packet capture capability appears available."
    except Exception as exc:
        return False, f"Capture capability check failed: {exc}"


class PacketCaptureEngine:
    """Thread-safe Scapy AsyncSniffer controller with Start/Pause/Stop lifecycle."""

    def __init__(self, max_packets: int = MAX_IN_MEMORY_PACKETS) -> None:
        self._lock = threading.Lock()
        self._packets: Deque[PacketRecord] = deque(maxlen=max_packets)
        self._max_packets = max_packets
        self._sniffer = None
        self._status = "stopped"  # stopped | running | paused | error
        self._interface = ""
        self._error_message = ""
        self._start_time: Optional[float] = None
        self._accumulated_duration: float = 0.0
        self._packet_counter: int = 0
        self._local_ips: Set[str] = get_local_host_ips()

    @property
    def status(self) -> str:
        with self._lock:
            return self._status

    def start(self, interface: str, bpf_filter: str = "") -> Tuple[bool, str]:
        """Start or resume live capture on the selected interface."""
        with self._lock:
            if self._status == "running":
                return True, f"Capture already running on {self._interface}."
            if self._status == "paused" and interface == self._interface and self._sniffer is not None:
                self._status = "running"
                self._start_time = time.time()
                self._error_message = ""
                return True, f"Capture resumed on {self._interface}."

            if not interface:
                self._status = "error"
                self._error_message = "No network interface selected."
                return False, self._error_message

            self._stop_sniffer_unlocked()
            self._interface = interface
            self._error_message = ""
            self._local_ips = get_local_host_ips()

            try:
                from scapy.all import AsyncSniffer

                kwargs = {
                    "iface": interface,
                    "prn": self._handle_packet,
                    "store": False,
                }
                if bpf_filter and bpf_filter.strip():
                    kwargs["filter"] = bpf_filter.strip()

                sniffer = AsyncSniffer(**kwargs)
                sniffer.start()
                self._sniffer = sniffer
                self._status = "running"
                self._start_time = time.time()
                return True, f"Live capture started on {interface}."
            except PermissionError:
                self._status = "error"
                self._error_message = (
                    "Permission denied while opening the network interface. "
                    "Run NetSentry with Administrator/root privileges, or use Demo Mode."
                )
                return False, self._error_message
            except Exception as exc:
                self._status = "error"
                self._error_message = (
                    f"Unable to start capture on '{interface}': {exc}. "
                    "Verify Npcap is installed and the interface is available, or switch to Demo Mode."
                )
                return False, self._error_message

    def pause(self) -> Tuple[bool, str]:
        """Pause packet ingestion while keeping captured packets and duration."""
        with self._lock:
            if self._status != "running":
                return False, "Capture is not currently running."
            if self._start_time is not None:
                self._accumulated_duration += max(0.0, time.time() - self._start_time)
                self._start_time = None
            self._status = "paused"
            return True, "Capture paused."

    def stop(self) -> Tuple[bool, str]:
        """Stop the active Scapy sniffer cleanly."""
        with self._lock:
            if self._status == "running" and self._start_time is not None:
                self._accumulated_duration += max(0.0, time.time() - self._start_time)
                self._start_time = None
            self._stop_sniffer_unlocked()
            self._status = "stopped"
            return True, "Capture stopped."

    def clear(self) -> None:
        """Reset captured packets and counters."""
        with self._lock:
            self._packets.clear()
            self._packet_counter = 0
            self._accumulated_duration = 0.0
            self._error_message = ""
            if self._status == "running":
                self._start_time = time.time()
            else:
                self._start_time = None

    def _stop_sniffer_unlocked(self) -> None:
        if self._sniffer is not None:
            try:
                if getattr(self._sniffer, "running", False):
                    self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None

    def _handle_packet(self, packet: object) -> None:
        with self._lock:
            if self._status != "running":
                return
            next_num = self._packet_counter + 1
            record = analyze_scapy_packet(
                packet,
                packet_number=next_num,
                local_ips=self._local_ips,
                is_simulated=False,
            )
            if record is None:
                return
            self._packet_counter = next_num
            self._packets.append(record)

    def get_packets(self) -> List[PacketRecord]:
        """Return a snapshot list of captured PacketRecord objects."""
        with self._lock:
            return list(self._packets)

    def get_stats(self) -> dict:
        """Return current capture engine status, counts, and duration."""
        with self._lock:
            duration = self._accumulated_duration
            if self._status == "running" and self._start_time is not None:
                duration += max(0.0, time.time() - self._start_time)
            return {
                "status": self._status,
                "interface": self._interface,
                "total_captured": self._packet_counter,
                "in_memory": len(self._packets),
                "max_packets": self._max_packets,
                "duration_seconds": duration,
                "error_message": self._error_message,
            }
