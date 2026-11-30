# NetSentry – Intelligent Network Traffic Analyzer

![NetSentry Logo](assets/netsentry_logo.svg)

**NetSentry** is a lightweight, privacy-conscious, educational Security Operations Center (SOC) network traffic analyzer built with **Python, Scapy, Streamlit, Plotly, Pandas, SQLite, and fpdf2**. Designed to run smoothly on standard Windows or Linux laptops, NetSentry provides real-time packet metadata capture, offline `.pcap`/`.pcapng` forensics, heuristic threat detection, the **NetSentry Threat Score**, SQLite alert management, and automated PDF reporting.

---

## Key Features

- **Live Network Packet Capture (`Scapy`):**
  - Detects host network interfaces (friendly names, IPv4/IPv6 addresses, UP/DOWN status).
  - Start, Pause/Resume, Stop, and Clear live capture controls with optional BPF filtering.
  - Graceful handling of missing drivers (Npcap) or insufficient permissions.
- **Privacy-First Packet Inspection:**
  - Extracts header metadata only: packet number, timestamp, source/destination IP & port, protocol, packet size, TCP flags, and DNS query domain/type.
  - **Raw payloads, credentials, cookies, and session tokens are never collected. TLS decryption is never attempted.**
- **SOC-Inspired Real-Time Dashboard (`Streamlit` + `Plotly`):**
  - 8 dark-themed analytical pages: *Overview Dashboard, Live Packet Capture, Packet Explorer, Threat Detection, Alert Center, PCAP Analyzer, Reports,* and *Settings / About*.
  - Interactive charts for Protocol Distribution, Traffic Over Time, Top Source/Destination IPs, Top Ports, and Incoming vs. Outgoing Traffic.
- **Heuristic Threat Detection Engine (5 Rules):**
  1. **Port Scanning:** Single source probing multiple distinct destination ports within a sliding window.
  2. **SYN Flood Indicators:** Elevated TCP SYN-only packet rates targeting a destination.
  3. **Traffic Bursts:** Sudden packet volume spikes exceeding baseline median traffic.
  4. **Suspicious Ports:** Activity on commonly abused or sensitive ports (e.g., 23, 445, 3389, 4444, 31337).
  5. **Unusual ICMP Activity:** Elevated ICMP packet rates indicating ping sweeps or ICMP floods.
- **NetSentry Threat Score (0–100):**
  - Translates triggered heuristic rules into a transparent 0–100 triage score (`Low`, `Medium`, `High`) with rule-by-rule contribution explanations.
- **PCAP / PCAPNG Analyzer & CSV Export:**
  - Upload offline `.pcap`/`.pcapng` files (with safe 25 MB / 25,000-packet caps) or load the built-in sample capture.
- **Alert Center (`SQLite`):**
  - Persistent alert history with severity filtering, IP search, analyst notes, and review tracking.
- **PDF Security Reports (`fpdf2` + `Matplotlib`):**
  - Generates downloadable PDF reports containing session stats, embedded charts, Threat Score explanation, triggered alerts, and remediation steps.
- **Privilege-Free Demo Mode:**
  - Generates realistic synthetic network metadata (normal browsing, DNS, TCP/UDP, ICMP, plus clearly labeled simulated threat indicators) so the entire application works without admin/root privileges.

---

## Technologies Used

| Component | Technology | Purpose |
| :--- | :--- | :--- |
| Core Language | Python 3.10+ | Application logic and modular architecture |
| Packet Engine | Scapy | Live capture (`AsyncSniffer`), PCAP parsing, header decoding |
| Web UI | Streamlit | Multi-page dark SOC dashboard |
| Visualizations | Plotly & Matplotlib | Interactive web charts & embedded PDF report figures |
| Data Processing | Pandas | Aggregation, time-series resampling, CSV export |
| Persistence | SQLite (`sqlite3`) | Local storage of sessions, metadata snapshots, and alerts |
| PDF Reporting | fpdf2 | Executive PDF security report compilation |
| Testing | Pytest | Unit tests and Streamlit AppTest smoke verification |

---

## Architecture Diagram

```text
+-------------------------------------------------------------------------+
|                       NetSentry Streamlit UI (app.py)                   |
|  Overview | Live Capture | Explorer | Threat Detection | Alerts | PCAP  |
+----+---------------------------+---------------------------+------------+
     |                           |                           |
     v                           v                           v
+------------------+   +-------------------+   +--------------------------+
| Capture & PCAP   |   | Demo Generator    |   | Filters & Explorer       |
| - capture.py     |   | - demo_generator  |   | - filters.py             |
| - pcap_handler   |   |   (Synthetic)     |   | - packet_analyzer.py     |
+--------+---------+   +---------+---------+   +-------------+------------+
         |                       |                           |
         +-----------------------+---------------------------+
                                 |
                                 v
                +---------------------------------+
                |  Normalized PacketRecord Stream |
                |  (Safe Header Metadata Only)    |
                +----------------+----------------+
                                 |
              +------------------+------------------+
              v                                     v
+-------------------------------+     +-----------------------------------+
| Heuristic Threat Engine       |     | Persistence & Reporting           |
| - threat_detector.py (5 rules)|     | - db_manager.py (SQLite)          |
| - threat_scoring.py (0-100)   |     | - report_generator.py (PDF + PNG) |
+-------------------------------+     +-----------------------------------+
```

---

## Project Structure

```text
Basic Network Sniffer-p1/
├── app.py                        # Streamlit entry point & navigation
├── requirements.txt              # Python dependencies
├── README.md                     # Documentation
├── .streamlit/config.toml        # Dark SOC theme configuration
├── assets/
│   └── netsentry_logo.svg        # Custom NetSentry emblem
├── config/
│   └── settings.py               # Thresholds, suspicious ports, safety limits
├── core/
│   ├── capture.py                # Scapy AsyncSniffer & interface detection
│   ├── packet_analyzer.py        # Privacy-safe packet metadata extraction
│   ├── threat_detector.py        # 5-rule heuristic threat detection engine
│   ├── threat_scoring.py         # NetSentry Threat Score (0-100)
│   ├── filters.py                # Multi-criteria packet filtering
│   ├── pcap_handler.py           # Safe PCAP/PCAPNG loader & CSV export
│   └── demo_generator.py         # Privilege-free synthetic telemetry
├── database/
│   └── db_manager.py             # SQLite persistence for sessions & alerts
├── dashboard/
│   ├── styles.py                 # SOC CSS, KPI cards, Plotly dark theme
│   ├── overview.py               # Page 1: Overview Dashboard
│   ├── live_capture.py           # Page 2: Live Packet Capture
│   ├── packet_explorer.py        # Page 3: Packet Explorer & Inspector
│   ├── threat_detection.py       # Page 4: Threat Detection & Score
│   ├── alert_center.py           # Page 5: Alert Center (SQLite)
│   ├── pcap_analyzer.py          # Page 6: PCAP Analyzer
│   ├── reports.py                # Page 7: PDF & CSV Reports
│   └── settings_about.py         # Page 8: Settings / About
├── utils/
│   ├── helpers.py                # Formatting, IP helpers, direction logic
│   └── report_generator.py       # PDF generator with embedded charts
├── sample_data/
│   ├── generate_samples.py       # Sample PCAP builder script
│   └── sample_network_traffic.pcap
└── tests/                        # Pytest unit & dashboard smoke tests
```

---

## Installation & Setup

### 1. Clone or Open the Project
```bash
cd "Basic Network Sniffer-p1"
```

### 2. Create a Virtual Environment (Recommended)
```bash
python -m venv .venv
```

Activate it:
- **Windows (PowerShell):** `.\.venv\Scripts\Activate.ps1`
- **Windows (CMD):** `.venv\Scripts\activate.bat`
- **Linux/macOS:** `source .venv/bin/activate`

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Windows Live Capture Setup (Npcap)
To capture live packets on Windows (Demo Mode and PCAP Analyzer work without this):
1. Download **Npcap** from https://npcap.com/
2. Run the installer and enable **"Install Npcap in WinPcap API-compatible Mode"**.
3. Launch your terminal **as Administrator** when running live captures.

### 5. Linux Live Capture Setup
On Linux, raw socket capture requires `root` or `CAP_NET_RAW` capability:
```bash
# Option A: Run with sudo (preserving virtualenv python)
sudo $(which streamlit) run app.py

# Option B: Grant capabilities to python binary (advanced)
sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))
```

---

## Running the Application

Start NetSentry with Streamlit:
```bash
streamlit run app.py
```

Generate a fresh sample PCAP file (optional, one is already included):
```bash
python sample_data/generate_samples.py
```

Run the automated test suite:
```bash
pytest -v
```

---

## Using Demo Mode

NetSentry boots cleanly in **Demo Mode** so anyone (including recruiters or viva examiners) can test every dashboard feature immediately without administrator privileges or Npcap:
1. Open the app (`streamlit run app.py`) — Demo Mode loads realistic baseline traffic plus clearly labeled `[SIMULATED]` indicators.
2. Use the sidebar button **"Regenerate Demo Traffic"** or visit **Live Packet Capture -> Demo Mode** to customize packet volume and toggle simulated threat indicators on/off.
3. All simulated packets and alerts carry explicit `[SIMULATED]` labels and are never presented as real attacks.

---

## Detection Rules & Limitations

| Rule | Heuristic Logic | Known Limitations / False Positives |
| :--- | :--- | :--- |
| **Port Scan** | Counts unique destination ports contacted by one source IP within a sliding time window. | Vulnerability scanners, service discovery tools, or P2P apps can also touch many ports. |
| **SYN Flood Indicator** | Counts TCP packets with only the `SYN` flag set toward a destination IP in a short window. | High-concurrency web clients or retry storms during an outage may trigger elevated SYN counts. |
| **Traffic Burst** | Compares short-bucket packet counts against the session's median bucket baseline. | Legitimate OS updates, cloud backups, or streaming downloads create sudden bursts. |
| **Suspicious Ports** | Flags repeated hits on commonly abused or sensitive ports (e.g., 23, 445, 3389, 4444). | Authorized remote administration (SSH/RDP) or local DB development uses some listed ports. |
| **Unusual ICMP Activity** | Counts ICMP packets per source within a sliding window. | Routine network troubleshooting (`ping -t`, `traceroute`, monitoring probes) generates ICMP spikes. |

> **Important:** All NetSentry detections and the **NetSentry Threat Score (0–100)** are heuristic indicators meant for triage and education — they are **not** deterministic proof of an attack or compromise.

---

## Screenshots (Portfolio Placeholders)

- `[Screenshot 1: Overview Dashboard with KPI Cards, Threat Score Gauge & Plotly Charts]`
- `[Screenshot 2: Live Packet Capture & Interface Selector]`
- `[Screenshot 3: Packet Explorer & Safe Metadata Inspector]`
- `[Screenshot 4: Threat Detection Engine & Rule Contributions]`
- `[Screenshot 5: Alert Center with SQLite Review Tracking]`
- `[Screenshot 6: PCAP Analyzer & PDF Security Report]`

---

## Safety & Ethics Notice

NetSentry is strictly an educational passive monitoring and analysis tool:
- Monitor only networks and interfaces you own or have explicit authorization to inspect.
- NetSentry contains **no** packet injection, ARP spoofing, MITM interception, credential harvesting, or TLS decryption functionality.

## Future Improvements

- Optional GeoIP/ASN enrichment for external public IP addresses (offline MaxMind DB).
- Baseline learning profile per host to reduce false positives on Traffic Burst alerts.
- Export alerts in STIX/JSON format for SIEM integration.
