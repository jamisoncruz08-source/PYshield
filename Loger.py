# logger.py
# PYShield Logger
# Saves events for TUI, logs, and SIEM JSON


from datetime import datetime
from pathlib import Path
import json
from events import events
from rules import EVENT_RULES
from detection_state import detections

LOG_FOLDER = Path(__file__).parent / "logs"

LOG_FILE = LOG_FOLDER / "pyshield_events.log"

JSON_FILE = LOG_FOLDER / "pyshield_events.json"



def log_event(event):
    event_type = event["type"]
    ip = event.get("source_ip", "UNKNOWN")
    rate = event.get("metric", 0)

    LOG_FOLDER.mkdir(exist_ok=True)
    timestamp = datetime.now()
    # Get rule information
    rule = EVENT_RULES.get(event_type)
    if rule:
        category = rule["category"]
        severity = rule["severity"]
        action = rule["action"]
        mitre = rule["mitre"]

    else:
        category = "UNKNOWN"
        severity = "LOW"
        action = "NONE"
        mitre = {
            "tactic": "Unknown",
            "technique": "Unknown",
            "name": "Unknown"
        }

    # Human readable log
    event_message = (
        f"{timestamp} | "
        f"{event_type} | "
        f"Source IP: {ip} | "
        f"Severity: {severity} | "
        f"MITRE: {mitre['technique']}\n"
    )
    # Event for TUI + JSON
    logged_event = {
        "time": timestamp.strftime("%H:%M:%S"),

        "type": event_type,

        "category": category,

        "severity": severity,

        "source_ip": ip,

        "Value": rate,

        "mitre": {

            "tactic": mitre["tactic"],

            "technique": mitre["technique"],

            "name": mitre["name"]

        },

        "response": action
    }

    # Send to TUI
    events.append(logged_event)

    if event_type in detections: detections[event_type] += 1

    # Append readable log
    with open(LOG_FILE, "a") as log_file: log_file.write(event_message)

    # SIEM JSON
    with open(JSON_FILE, "w") as json_file:json.dump(events,json_file,indent=4)