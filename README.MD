# PYShield 🛡️

**PYShield** is a Python-based network security monitoring and intrusion detection system (IDS).

It captures live network traffic using **Scapy**, analyzes packets for suspicious behavior, generates security events, maps detections to **MITRE ATT&CK**, and displays the current security state through a terminal-based dashboard built with **Rich**.

The project is being developed as a hands-on cybersecurity and Python learning project.

---

## Features

### 🔎 Network Monitoring

PYShield captures live network packets and maintains statistics such as:

* Total packets captured
* Unique source IP addresses
* Traffic rates
* Recent security events

Packet capture is performed using **Scapy** and **Npcap** on Windows.

### 🚨 Detection Engine

PYShield currently contains the following detections:

* `HIGH_TRAFFIC`
* `PORT_SCAN`
* `SYN_SCAN`
* `ACK_SCAN`
* `FIN_SCAN`
* `NULL_SCAN`
* `XMAS_SCAN`
* `ARP_SPOOF`
* `DNS_FLOOD`

The detector analyzes network traffic and generates an event when a detection threshold is reached.

### 🧠 MITRE ATT&CK Mapping

Security events can be mapped to MITRE ATT&CK information including:

* Tactic
* Technique
* Technique name

This allows detected activity to be displayed in a more familiar SOC/security-analysis format.

### ⚙️ Response Engine

The response engine determines what PYShield should do after a detection.

Depending on the configured rule, an event can result in:

* `MONITOR`
* `ALERT`
* `BLOCK`

Automatic blocking can be enabled or disabled through configuration.

### 🔥 Windows Firewall Integration

When automatic blocking is enabled, PYShield can use the Windows firewall to block detected source IP addresses.

The TUI tracks:

* Firewall status
* Number of blocked IPs
* Last firewall action

### 📋 Event Logging

Security events are recorded in multiple formats.

#### Human-readable log

```text
logs/pyshield_events.log
```

Example:

```text
2026-08-09 01:00:00 | PORT_SCAN | Source IP: 192.168.1.50 | Severity: MEDIUM | MITRE: T1046
```

#### JSON log

```text
logs/pyshield_events.json
```

The JSON format contains structured information that can be useful for future SIEM integration.

Example structure:

```json
{
    "time": "01:00:00",
    "type": "PORT_SCAN",
    "category": "RECON",
    "severity": "MEDIUM",
    "source_ip": "192.168.1.50",
    "metric": 25,
    "mitre": {
        "tactic": "Discovery",
        "technique": "T1046",
        "name": "Network Service Scanning"
    },
    "response": "ALERT"
}
```

---

## Terminal Security Dashboard

PYShield includes a live terminal user interface built with **Rich**.

The dashboard displays:

* Packet statistics
* Unique IP statistics
* Threat level
* Last security action
* Live traffic rates
* Recent security events
* Event details
* Detection statistics
* Firewall status
* Blocked IP count

Example dashboard layout:

```text
┌──────────────────── PYShield Status ────────────────────┐
│ Packets Captured: 1250                                   │
│ Unique IPs: 18                                           │
└──────────────────────────────────────────────────────────┘

┌──────────── THREAT MONITOR ────────────┐
│ Threat Level: MEDIUM                   │
│                                        │
│ Last Action:                           │
│ RECON: PORT_SCAN                       │
│ MITRE T1046 - Network Service Scanning │
└────────────────────────────────────────┘

┌──────────────────── RECENT EVENTS ───────────────────────┐
│ Time     Event       IP              Metric              │
│ 01:02    PORT_SCAN   192.168.1.50    25                 │
│ 01:03    SYN_SCAN    192.168.1.50    15                 │
└──────────────────────────────────────────────────────────┘
```

---

## Architecture

PYShield is separated into several components.

```text
                    ┌─────────────────┐
                    │     Scapy       │
                    │ Packet Capture  │
                    └────────┬────────┘
                             │
                             ▼
                    ┌─────────────────┐
                    │   detector.py   │
                    │ Detection Engine│
                    └────────┬────────┘
                             │
                       Security Event
                             │
                             ▼
                    ┌─────────────────┐
                    │    rules.py     │
                    │ Rules + MITRE   │
                    └────────┬────────┘
                             │
                             ▼
                    ┌─────────────────┐
                    │  response.py    │
                    │ Response Engine │
                    └───────┬─┬───────┘
                            │ │
                ┌───────────┘ └───────────┐
                ▼                         ▼
        ┌──────────────┐          ┌──────────────┐
        │   logger.py  │          │   Firewall   │
        │ Logs + JSON  │          │   Response   │
        └──────┬───────┘          └──────────────┘
               │
               ▼
        ┌──────────────┐
        │    tui.py    │
        │ Rich Dashboard│
        └──────────────┘
```

---

## Project Structure

```text
PYShield/
│
├── detector.py
├── response.py
├── rules.py
├── logger.py
├── tui.py
│
├── main.py
│
├── FIREWALL.py
├── config.py
│
├── events.py
├── detection_state.py
├── firewall_state.py
├── system_state.py
├── traffic_state.py
│
├── logs/
│   ├── pyshield_events.log
│   └── pyshield_events.json
│
└── README.md
```

---

## Detection Pipeline

The basic PYShield workflow is:

```text
Network Traffic
      │
      ▼
Packet Capture
      │
      ▼
Packet Analysis
      │
      ▼
Detection Rule
      │
      ▼
Security Event
      │
      ├──────────────► TUI
      │
      ├──────────────► JSON Log
      │
      ├──────────────► Human Log
      │
      ▼
Response Engine
      │
      ├── MONITOR
      ├── ALERT
      └── BLOCK
```

---

## Requirements

PYShield currently uses:

* Python
* Scapy
* Npcap
* Rich
* Windows

Install the Python dependencies with:

```bash
pip install scapy rich
```

Npcap is required for packet capture on Windows.

---

## Running PYShield

Because PYShield performs live packet capture and can interact with the Windows firewall, it may require elevated permissions.

Run the main program:

```bash
python main.py
```

The program will begin monitoring network traffic and update the terminal dashboard as packets and security events are processed.

---

## Configuration

Detection thresholds and response settings are controlled through the project's configuration.

For example:

```python
PORT_SCAN_THRESHOLD = 10
SYN_SCAN_THRESHOLD = 10
ACK_SCAN_THRESHOLD = 10
FIN_SCAN_THRESHOLD = 10
NULL_SCAN_THRESHOLD = 10
XMAS_SCAN_THRESHOLD = 10
```

Automatic firewall blocking can also be enabled or disabled:

```python
AUTO_BLOCK = False
```

It is recommended to develop and test with automatic blocking disabled.

---

## Security Event Format

PYShield uses a consistent event dictionary between the detector, response engine, logger, and TUI.

Example:

```python
event = {
    "type": "PORT_SCAN",
    "source_ip": "192.168.1.50",
    "metric": 25
}
```

The response and logging systems add additional information such as:

* Timestamp
* Severity
* Category
* MITRE ATT&CK mapping
* Response action

Keeping this event structure consistent is important because multiple parts of PYShield depend on it.

---

## Current Detection Goals

### High Traffic

Detects unusually high packet rates from a source IP.

### Port Scan

Tracks unique destination ports contacted by a source IP.

### SYN Scan

Tracks TCP SYN packets targeting multiple destination ports.

### ACK Scan

Tracks TCP ACK packets targeting multiple destination ports.

### FIN Scan

Detects TCP FIN-based scanning behavior.

### NULL Scan

Detects TCP packets with no TCP flags set.

### XMAS Scan

Detects TCP packets with FIN, PSH, and URG flags set.

### ARP Spoofing

Tracks IP-to-MAC mappings and detects when an IP address is associated with a different MAC address.

### DNS Flood

Tracks DNS queries from a source IP and detects unusually high DNS query volumes.

---

## MITRE ATT&CK

PYShield uses MITRE ATT&CK mappings to provide additional context for security detections.

The project currently focuses on mapping network reconnaissance and related activity to appropriate ATT&CK techniques.

This allows the TUI and JSON logs to provide information such as:

```text
MITRE T1046 - Network Service Scanning
```

---

## Development Goals

Future development may include:

* Additional network detections
* Improved traffic analysis
* Better DNS analysis
* More accurate scan detection
* Expanded MITRE ATT&CK mappings
* Improved TUI event investigation
* Historical traffic statistics
* More Windows firewall controls
* Unit tests
* Configuration files
* PCAP analysis mode
* SIEM integration
* Alert prioritization
* Improved event correlation

---

## Development Philosophy

PYShield is intentionally being developed incrementally.

The goal is not to immediately build a massive IDS, but to understand how each part of a security monitoring system works.

Development priorities are:

1. Keep packet capture stable.
2. Keep event dictionaries consistent.
3. Keep the TUI live.
4. Keep logging functional.
5. Keep detection statistics accurate.
6. Add tests before major architectural changes.

Large architectural changes should only be made when they are necessary.

---

## Disclaimer

PYShield is a learning and defensive security project.

Only use PYShield on networks and systems that you own or have explicit authorization to monitor.

Packet capture and automatic firewall blocking can affect system and network behavior. Test carefully in an environment where you have permission to perform security monitoring.

---

## Author

**Jamison Cruz**

PYShield is being developed as a hands-on project for learning:

* Python
* Network programming
* Packet analysis
* Intrusion detection
* Cybersecurity
* Security event processing
* MITRE ATT&CK
* Terminal interfaces
* Windows firewall automation
