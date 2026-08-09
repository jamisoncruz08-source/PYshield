# response.py
# PYShield response engine

from datetime import datetime
from FIREWALL import block_ip_windows
from Loger import log_event
from config import AUTO_BLOCK
from rules import EVENT_RULES
from system_state import status
from firewall_state import firewall_status


def handle_event(event):
    # Make sure the detector sent a valid event
    if not isinstance(event, dict):
        print("[ERROR] Bad event:", event)
        return

    print(f"[EVENT] {event}")

    # Add timestamp
    event["time"] = datetime.now().strftime("%H:%M:%S")

    # Get event information
    event_type = event.get("type")
    ip = event.get("source_ip", "UNKNOWN")
    metric = event.get("metric", 0)

    # Find the rule for this event
    rule = EVENT_RULES.get(event_type)

    if not rule:
        status["last_action"] = "Unknown event"
        return

    # Get rule information
    severity = rule["severity"]
    category = rule["category"]
    action = rule["action"]
    mitre = rule["mitre"]
    # -------------------------------------------------
    # Update SOC dashboard
    # -------------------------------------------------
    status["threat_level"] = severity

    status["last_action"] = (
        f"{category}: {event_type}\n"
        f"MITRE {mitre['technique']} - {mitre['name']}"
    )

    # -------------------------------------------------
    # Log event
    # -------------------------------------------------
    log_event(event)
    # -------------------------------------------------
    # Response actions
    # -------------------------------------------------

    if action == "BLOCK":

        if AUTO_BLOCK:

            block_ip_windows(ip)

            firewall_status["blocked_ips"].add(ip)

            firewall_status["last_action"] = (
                f"Blocked {ip}"
            )

        else:

            firewall_status["last_action"] = (
                f"Block recommended for {ip}"
            )

    elif action == "ALERT":

        status["last_action"] = (
            f"Alert generated for {ip}"
        )

    elif action == "MONITOR":

        status["last_action"] = (
            f"Monitoring {ip}"
        )

