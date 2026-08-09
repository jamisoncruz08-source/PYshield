import io
import unittest

from rich.console import Console
from scapy.all import ARP

import TUI
from Detector import Detector
from detection_state import detections
from events import events
from traffic_state import traffic_rates


class CopyOnlyDict(dict):
    """Fails on direct iteration to verify the dashboard uses a snapshot."""

    def items(self):
        raise AssertionError("dashboard iterated shared state directly")


class LiveDashboardTests(unittest.TestCase):
    def setUp(self):
        self.original_detections = TUI.detections
        self.original_traffic_rates = TUI.traffic_rates
        self.original_events = TUI.events
        events.clear()
        detections.clear()
        traffic_rates.clear()

    def tearDown(self):
        TUI.detections = self.original_detections
        TUI.traffic_rates = self.original_traffic_rates
        TUI.events = self.original_events

    def test_dashboard_uses_snapshots_and_displays_logged_value(self):
        TUI.detections = CopyOnlyDict({"ARP_SPOOF": 1})
        TUI.traffic_rates = CopyOnlyDict({"192.0.2.1": {"rate": 12.5}})
        TUI.events = [{"type": "ARP_SPOOF", "source_ip": "192.0.2.1", "Value": 1}]

        dashboard = TUI.create_dashboard(total_packets=2, unique_ips=1)
        traffic_table = dashboard["traffic"].renderable
        event_table = dashboard["recent_events"].renderable
        event_details = dashboard["event_details"].renderable

        self.assertEqual(str(traffic_table.columns[1]._cells[0]), "12.50 PPS")
        self.assertEqual(str(event_table.columns[3]._cells[0]), "1.00")

        console = Console(file=io.StringIO(), record=True, width=80)
        console.print(event_details)
        self.assertIn("Metric: 1", console.export_text())

    def test_dashboard_keeps_all_live_sections_after_restyling(self):
        dashboard = TUI.create_dashboard(total_packets=0, unique_ips=0)

        for section in (
            "status",
            "threat",
            "traffic",
            "recent_events",
            "event_details",
            "firewall",
            "detections",
        ):
            self.assertIsNotNone(dashboard[section].renderable)

        self.assertEqual(dashboard["traffic"].renderable.title, "LIVE TRAFFIC")
        self.assertEqual(dashboard["recent_events"].renderable.title, "RECENT EVENTS")


class ArpSpoofTests(unittest.TestCase):
    def test_packet_callback_alerts_when_an_arp_ip_changes_mac(self):
        received_events = []
        detector = Detector(threshold=0, window=1, event_callback=received_events.append)

        detector.packet_callback(ARP(psrc="192.0.2.5", hwsrc="00:11:22:33:44:55"))
        detector.packet_callback(ARP(psrc="192.0.2.5", hwsrc="66:77:88:99:aa:bb"))

        self.assertEqual(len(received_events), 1)
        self.assertEqual(received_events[0]["type"], "ARP_SPOOF")
        self.assertEqual(received_events[0]["source_ip"], "192.0.2.5")
        self.assertEqual(received_events[0]["details"]["mac"], "66:77:88:99:aa:bb")


if __name__ == "__main__":
    unittest.main()
