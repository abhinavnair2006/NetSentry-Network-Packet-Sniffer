"""Central configuration, heuristic thresholds, and safety settings for NetSentry."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "netsentry.db"
SAMPLE_DATA_DIR = BASE_DIR / "sample_data"
ASSETS_DIR = BASE_DIR / "assets"

# Safety & Privacy defaults (strictly enforced by default)
CAPTURE_PAYLOAD_BY_DEFAULT: bool = False
ALLOW_TLS_DECRYPTION: bool = False
MAX_IN_MEMORY_PACKETS: int = 10000
MAX_PCAP_FILE_SIZE_MB: int = 25
MAX_PCAP_PACKETS: int = 25000

# Commonly abused or sensitive administrative/legacy ports for heuristic flagging
SUSPICIOUS_PORTS: Dict[int, str] = {
    21: "FTP (cleartext file transfer)",
    22: "SSH (remote shell / brute-force target)",
    23: "Telnet (unencrypted remote terminal)",
    25: "SMTP (mail relay / spam vector)",
    69: "TFTP (unauthenticated file transfer)",
    135: "MSRPC (Windows RPC endpoint mapper)",
    137: "NetBIOS-NS (legacy Windows name service)",
    139: "NetBIOS-SSN (legacy SMB)",
    445: "SMB (file sharing / lateral movement target)",
    1433: "MSSQL (database port)",
    1521: "Oracle DB (database port)",
    3306: "MySQL (database port)",
    3389: "RDP (Remote Desktop / brute-force target)",
    4444: "Metasploit default listener port",
    5432: "PostgreSQL (database port)",
    5900: "VNC (remote desktop)",
    6379: "Redis (often misconfigured unauthenticated DB)",
    6667: "IRC (legacy C2 channel)",
    8080: "HTTP-Alt / Proxy",
    31337: "Back Orifice / historical backdoor port",
}


@dataclass
class DetectionConfig:
    """Configurable thresholds for NetSentry's heuristic detection engine."""

    # Rule 1: Port Scanning
    port_scan_unique_ports: int = 12
    port_scan_window_seconds: int = 30

    # Rule 2: SYN Flood Indicators
    syn_flood_packet_threshold: int = 40
    syn_flood_window_seconds: int = 10

    # Rule 3: Traffic Bursts
    traffic_burst_multiplier: float = 3.0
    traffic_burst_min_packets: int = 35
    traffic_burst_bucket_seconds: int = 5

    # Rule 4: Suspicious Ports
    suspicious_ports_min_hits: int = 3
    suspicious_ports: Dict[int, str] = field(default_factory=lambda: dict(SUSPICIOUS_PORTS))

    # Rule 5: Unusual ICMP Activity
    icmp_flood_threshold: int = 25
    icmp_flood_window_seconds: int = 10


# SOC Theme Palette
THEME_COLORS: Dict[str, str] = {
    "bg_primary": "#070B14",
    "bg_secondary": "#0D1321",
    "bg_card": "#111A2E",
    "border": "#1E2D4A",
    "text_primary": "#E6EDF7",
    "text_muted": "#8B9BB4",
    "accent_cyan": "#00D4FF",
    "accent_blue": "#3B82F6",
    "severity_low": "#10B981",
    "severity_medium": "#F59E0B",
    "severity_high": "#EF4444",
}

PAGE_NAMES: List[str] = [
    "Overview Dashboard",
    "Live Packet Capture",
    "Packet Explorer",
    "Threat Detection",
    "Alert Center",
    "PCAP Analyzer",
    "Reports",
    "Settings / About",
]
