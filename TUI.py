# tui.py
# PYShield terminal user interface
from rich import box
from rich.console import Group
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from detection_state import detections
from events import events
from firewall_state import firewall_status
from system_state import status
from traffic_state import traffic_rates


BLACK = "#05070D"
MIDNIGHT = "#0B1320"
SLATE = "#243042"
TEAL = "#2B5E63"
VIOLET = "#554766"
AMBER = "#F6C453"
IVORY = "#F2E9D8"
RED = "#D34747"
MUTED = "#94A3B8"


def _field(label, value, value_style=IVORY):
    """Build a compact label/value pair for the Deco status panels."""
    field = Text()
    field.append(f"{label}: ", style=f"bold {MUTED}")
    field.append(str(value), style=f"bold {value_style}")
    return field


def _panel(content, title, border_style):
    return Panel(
        content,
        title=Text(title, style=f"bold {IVORY}"),
        title_align="center",
        border_style=border_style,
        box=box.DOUBLE,
        padding=(1, 2),
        style=f"on {MIDNIGHT}",
    )


def _threat_style(threat_level):
    styles = {
        "LOW": TEAL,
        "MEDIUM": AMBER,
        "HIGH": RED,
        "CRITICAL": RED,
    }
    return styles.get(str(threat_level).upper(), IVORY)


def _severity_style(severity):
    styles = {
        "LOW": TEAL,
        "MEDIUM": AMBER,
        "HIGH": RED,
        "CRITICAL": RED,
    }
    return styles.get(str(severity).upper(), IVORY)


def _event_metric(event):
    return event.get("metric", event.get("Value", event.get("rate", 0)))


def create_dashboard(total_packets, unique_ips):
    # Capture each shared collection before rendering while the detector thread
    # continues to update live state.
    detection_items = list(detections.copy().items())
    traffic_items = list(traffic_rates.copy().items())
    recent_events = events[-10:]

    detection_table = Table(
        title="DETECTION SUMMARY",
        title_style=f"bold {IVORY}",
        box=box.DOUBLE,
        border_style=VIOLET,
        header_style=f"bold {AMBER}",
        style=f"on {MIDNIGHT}",
        expand=True,
    )
    detection_table.add_column("Detection", style=IVORY)
    detection_table.add_column("Count", justify="right", style=AMBER)

    for name, count in detection_items:
        detection_table.add_row(name, str(count))

    traffic_table = Table(
        title="LIVE TRAFFIC",
        title_style=f"bold {IVORY}",
        box=box.DOUBLE,
        border_style=TEAL,
        header_style=f"bold {AMBER}",
        style=f"on {MIDNIGHT}",
        expand=True,
    )
    traffic_table.add_column("SOURCE IP", style=IVORY)
    traffic_table.add_column("RATE", justify="right", style=AMBER)

    for ip, data in traffic_items:
        traffic_table.add_row(ip, f"{data.get('rate', 0):.2f} PPS")

    event_table = Table(
        title="RECENT EVENTS",
        title_style=f"bold {IVORY}",
        box=box.DOUBLE,
        border_style=VIOLET,
        header_style=f"bold {AMBER}",
        style=f"on {MIDNIGHT}",
        expand=True,
    )
    event_table.add_column("Time", style=MUTED, no_wrap=True)
    event_table.add_column("Event", style=IVORY)
    event_table.add_column("IP", style=IVORY)
    event_table.add_column("Metric", justify="right", style=AMBER)

    for event in recent_events:
        severity_style = _severity_style(event.get("severity", "UNKNOWN"))
        event_table.add_row(
            event.get("time", "--"),
            Text(event.get("type", "UNKNOWN"), style=f"bold {severity_style}"),
            event.get("source_ip", event.get("ip", "UNKNOWN")),
            f"{_event_metric(event):.2f}",
        )

    status_panel = _panel(
        Group(
            _field("Packets Captured", f"{total_packets:,}", AMBER),
            _field("Unique IPs", f"{unique_ips:,}", IVORY),
        ),
        "PYShield Status",
        TEAL,
    )

    threat_level = status["threat_level"]
    threat_panel = _panel(
        Group(
            _field("Threat Level", threat_level, _threat_style(threat_level)),
            _field("Last Action", status["last_action"], IVORY),
        ),
        "THREAT MONITOR",
        RED,
    )

    firewall_panel = _panel(
        Group(
            _field("Firewall Status", "ACTIVE", TEAL),
            _field("Blocked IPs", len(firewall_status["blocked_ips"]), AMBER),
            _field("Last Action", firewall_status["last_action"], IVORY),
        ),
        "FIREWALL",
        VIOLET,
    )

    if recent_events:
        latest_event = recent_events[-1]
        mitre = latest_event.get("mitre", {})
        event_details_content = Group(
            _field("Event", latest_event.get("type", "UNKNOWN"), AMBER),
            _field("Source", latest_event.get("source_ip", "UNKNOWN")),
            _field("Severity", latest_event.get("severity", "UNKNOWN"), _severity_style(latest_event.get("severity", "UNKNOWN"))),
            _field("Category", latest_event.get("category", "UNKNOWN")),
            _field("Metric", _event_metric(latest_event), AMBER),
            _field("MITRE", mitre.get("technique", "Unknown")),
            _field("Technique", mitre.get("name", "Unknown")),
            _field("Response", latest_event.get("response", "NONE")),
        )
    else:
        event_details_content = Text("No security events detected.", style=MUTED)

    event_details = _panel(event_details_content, "EVENT DETAILS", AMBER)

    layout = Layout(name="dashboard")
    layout.split(
        Layout(name="top", size=7),
        Layout(name="traffic", size=7),
        Layout(name="events", size=12),
        Layout(name="bottom", size=14),
    )
    layout["top"].split_row(Layout(name="status"), Layout(name="threat"))
    layout["events"].split_row(Layout(name="recent_events"), Layout(name="event_details"))
    layout["bottom"].split_row(Layout(name="firewall"), Layout(name="detections"))

    layout["status"].update(status_panel)
    layout["threat"].update(threat_panel)
    layout["traffic"].update(traffic_table)
    layout["recent_events"].update(event_table)
    layout["event_details"].update(event_details)
    layout["firewall"].update(firewall_panel)
    layout["detections"].update(detection_table)

    return layout
