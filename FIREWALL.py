# firewall.py
# Windows Firewall functions for PYshield

import ctypes
import ipaddress
import subprocess
from firewall_state import firewall_status
from config import BLOCK_PRIVATE_IPS


def is_admin() -> bool:
    """
    Return True if running with Administrator privileges.
    """
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def should_block_ip(ip:str) -> bool:
    """Determine whether an IP address is safe to block."""

    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False

    if addr.is_loopback:
        return False

    if addr.is_multicast:
        return False

    if addr.is_reserved:
        return False

    if addr.is_private and not BLOCK_PRIVATE_IPS:
        return False

    return True


def block_ip_windows(ip: str) -> bool:
    """Create a Windows Firewall rule that blocks an IP."""

    rule_name = f"PYShield Block {ip}"

    command = (
        f'New-NetFirewallRule '
        f'-DisplayName "{rule_name}" '
        f'-Direction Inbound '
        f'-RemoteAddress "{ip}" '
        f'-Action Block'
    )

    result = subprocess.run(
        ["powershell", "-Command", command],
        capture_output=True,
        text=True
    )

    if result.returncode == 0:

        firewall_status["blocked_ips"].append(ip)

        firewall_status["last_action"] = (
            f"Blocked {ip}"
        )

        print(f"[+] Blocked {ip}")
        return True
    if result.returncode == 0:

        if ip in firewall_status["blocked_ips"]:
            firewall_status["blocked_ips"].remove(ip)

        firewall_status["last_action"] = (
            f"Unblocked {ip}"
        )

        print(f"[+] Unblocked {ip}")
        return True
    else:
        print(f"[-] Failed to block {ip}")
        print(result.stderr)
        return False


def unblock_ip_windows(ip: str) -> bool:
    """
    Remove a Windows Firewall rule created by PYShield.
    """

    rule_name = f"PYShield Block {ip}"

    command = (
        f'Remove-NetFirewallRule '
        f'-DisplayName "{rule_name}"'
    )

    result = subprocess.run(
        ["powershell", "-Command", command],
        capture_output=True,
        text=True
    )

    if result.returncode == 0:
        print(f"[+] Unblocked {ip}")
        return True
    else:
        print(f"[-] Failed to Unblock {ip}")
        print(result.stderr)
        return False


def list_blocked_rules() -> list[str]:
    """
       Return all firewall rules created by PYShield.
       """

    command = (
        "Get-NetFirewallRule "
        "-DisplayName 'PYShield Block *' "
        "| Select-Object DisplayName"
    )

    result = subprocess.run(
        [
            "powershell",
            "-Command",
            command
        ],
        capture_output=True,
        text=True
    )

    return result.stdout


def remove_all_pyshield_rules() -> bool:
    """
    Remove every firewall rule created by PYShield.
    """

    command = (
        "Remove-NetFirewallRule "
        "-DisplayName 'PYShield Block *'"
    )

    result = subprocess.run(
        [
            "powershell",
            "-Command",
            command
        ],
        capture_output=True,
        text=True
    )

    if result.returncode == 0:

        firewall_status["blocked_ips"].clear()

        firewall_status["last_action"] = (
            "Removed all PYShield rules"
        )

        print(
            "[+] Removed all PYShield firewall rules"
        )

        return True

    else:
        print(result.stderr)
        return False
