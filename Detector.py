# detector.py
#the core of the project
from collections import defaultdict
import time
from scapy.all import sniff, IP, TCP, ARP, DNS, DNSQR
from traffic_state import traffic_rates
from config import PORT_SCAN_THRESHOLD, SYN_SCAN_THRESHOLD, ACK_SCAN_THRESHOLD, FIN_SCAN_THRESHOLD, NULL_SCAN_THRESHOLD, \
    XMAS_SCAN_THRESHOLD

class Detector:
    #Inititaliztion
    def __init__(self, threshold: int, window: int, event_callback=None):
        """Initialize the detector."""
        self.event_callback = event_callback
        self.threshold = threshold
        self.window = window

        self.packet_count = defaultdict(int)
        self.start_time = time.time()

        self.total_packets = 0
        self.unique_ips = set()
        self.port_history = defaultdict(set)
        self.port_scan_alerted = set()
        self.syn_history = defaultdict(set)
        self.syn_alerted = set()
        self.ack_history = defaultdict(set)
        self.ack_alerted = set()
        self.fin_history = defaultdict(set)
        self.fin_alreted = set()
        self.null_history = defaultdict(set)
        self.null_altreted = set()
        self.xmas_history = defaultdict(set)
        self.xmas_alreted = set()
        self.arp_table = {}
        self.arp_alerted = set()
        self.dns_history = defaultdict(list)
        self.dns_alerted = set()
    def start(self):
        """Start monitoring network traffic."""

        sniff(
            iface=r"\Device\NPF_{B8A8B9D0-E4FF-42BB-B4C3-E3ABD0DA2712}",
            prn=self.packet_callback,
            store=False
        )
    # Packet Processing
    def update_statistics(self, src_ip):
        """Update packet counters."""

        self.total_packets += 1
        self.unique_ips.add(src_ip)
        self.packet_count[src_ip] += 1
    def packet_callback(self, packet):

        try:

            if IP not in packet:
                return

            src_ip = packet[IP].src

            self.update_statistics(src_ip)

            self.analyze_tcp(packet, src_ip)

            self.analyze_arp(packet)

            self.detect_high_traffic()

            self.analyze_dns(packet)


        except Exception as e:

            print("[DETECTOR ERROR]")
            print(e)
    def analyze_tcp(self, packet, src_ip):

        if TCP not in packet:
            return

        flags = packet[TCP].flags

        self.detect_port_scan(packet, src_ip)
        self.detect_syn_scan(packet, src_ip, flags)
        self.detect_ack_scan(packet, src_ip, flags)
        self.detect_fin_scan(packet, src_ip, flags)
        self.detect_null_scan(packet, src_ip, flags)
        self.detect_xmas_scan(packet, src_ip, flags)
    def analyze_dns(self, packet):

        if DNS not in packet:
            return

        if DNSQR not in packet:
            return

        if IP not in packet:
            return

        src_ip = packet[IP].src

        query = packet[DNSQR].qname.decode()

        self.dns_history[src_ip].append(query)
        # Basic DNS query volume detection

        if len(self.dns_history[src_ip]) > 100:

            if src_ip not in self.dns_alerted:

                self.dns_alerted.add(src_ip)

                if self.event_callback:
                    event = {
                        "type": "DNS_FLOOD",
                        "source_ip": src_ip,
                        "metric": len(self.dns_history[src_ip])
                    }

                    self.event_callback(event)
    #Detction Rules
    def detect_high_traffic(self):
        current_time = time.time()
        elapsed_time = current_time - self.start_time
        if elapsed_time >= self.window:

            for ip, count in self.packet_count.items():

                packet_rate = count / elapsed_time

                traffic_rates[ip] = {
                    "rate": packet_rate,
                    "last_seen": time.time()
                }
                """"
                This is the Event system 
                """
                if packet_rate > self.threshold:

                    if self.event_callback:
                        event = {
                            "type": "HIGH_TRAFFIC",
                            "source_ip": ip,
                            "metric": packet_rate
                        }

                        self.event_callback(event)
            self.reset_window()
    def detect_port_scan(self, packet, src_ip):

        if TCP not in packet:
            return

        dst_port = packet[TCP].dport

        self.port_history[src_ip].add(dst_port)

        if len(self.port_history[src_ip]) >= PORT_SCAN_THRESHOLD and src_ip not in self.port_scan_alerted:
            self.port_scan_alerted.add(src_ip)

            if self.event_callback:
                event = {
                    "type": "PORT_SCAN",
                    "source_ip": src_ip,
                    "metric": len(self.port_history[src_ip])
                }

                self.event_callback(event)
    def detect_syn_scan(self, packet, src_ip, flags):

        if flags != "S":
            return

        dst_port = packet[TCP].dport

        self.syn_history[src_ip].add(dst_port)

        if (
                len(self.syn_history[src_ip]) >= SYN_SCAN_THRESHOLD
                and src_ip not in self.syn_alerted
        ):

            self.syn_alerted.add(src_ip)

            self.event_callback(
                {
                    "type": "SYN_SCAN",
                    "source_ip": src_ip,
                    "metric": len(self.syn_history[src_ip])
                }
            )
    def detect_ack_scan(self, packet, src_ip, flags):
        """Detect ACK scans."""
        if flags != "A":
                return

        dst_port = packet[TCP].dport

        self.ack_history[src_ip].add(dst_port)

        if (
                len(self.ack_history[src_ip]) >= ACK_SCAN_THRESHOLD
                and src_ip not in self.ack_alerted
        ):

                self.ack_alerted.add(src_ip)

                self.event_callback(
                    {
                        "type": "ACK_SCAN",
                        "source_ip": src_ip,
                        "metric": len(self.ack_history[src_ip])
                    }
                )
    def detect_fin_scan(self, packet, src_ip, flags):
        """Detect FIN scans."""
        if flags != "F":
            return

        dst_port = packet[TCP].dport

        self.fin_history[src_ip].add(dst_port)

        if (
                len(self.fin_history[src_ip]) >= FIN_SCAN_THRESHOLD
                and src_ip not in self.fin_alreted
        ):

            self.fin_alreted.add(src_ip)

            self.event_callback(
                {
                    "type": "FIN_SCAN",
                    "source_ip": src_ip,
                    "metric": len(self.fin_history[src_ip])
                }
            )
    def detect_null_scan(self, packet, src_ip, flags):
        """Detect NULL scans."""
        if flags != 0:
            return

        dst_port = packet[TCP].dport

        self.null_history[src_ip].add(dst_port)

        if (
                len(self.null_history[src_ip]) >= NULL_SCAN_THRESHOLD
                and src_ip not in self.null_altreted
        ):

            self.null_altreted.add(src_ip)

            self.event_callback(
                {
                    "type": "NULL_SCAN",
                    "source_ip": src_ip,
                    "metric": len(self.null_history[src_ip])
                }
            )
    def detect_xmas_scan(self, packet, src_ip, flags):
        """Detect XMAS scans."""
        if not ("F" in flags and "P" in flags and "U" in flags):
            return

        dst_port = packet[TCP].dport

        self.xmas_history[src_ip].add(dst_port)

        if (
                len(self.xmas_history[src_ip]) >= XMAS_SCAN_THRESHOLD
                and src_ip not in self.xmas_alreted
        ):

            self.xmas_alreted.add(src_ip)

            self.event_callback(
                {
                    "type": "XMAS_SCAN",
                    "source_ip": src_ip,
                    "metric": len(self.xmas_history[src_ip])
                }
            )
    def analyze_arp(self, packet):

        if ARP not in packet:
            return

        ip = packet[ARP].psrc
        mac = packet[ARP].hwsrc

        if ip not in self.arp_table:
            self.arp_table[ip] = mac
            return

        if self.arp_table[ip] != mac:

            if ip not in self.arp_alerted:

                self.arp_alerted.add(ip)

                if self.event_callback:
                    event = {
                        "type": "ARP_SPOOF",
                        "source_ip": ip,
                        "metric": 1,
                        "details": {
                            "mac": mac
                        }
                    }

                    self.event_callback(event)
    #Utilites
    def reset_window(self):
        self.packet_count.clear()
        self.port_history.clear()

        self.syn_history.clear()
        self.syn_alerted.clear()

        self.ack_history.clear()
        self.ack_alerted.clear()

        self.fin_history.clear()
        self.fin_alreted.clear()

        self.null_history.clear()
        self.null_altreted.clear()

        self.xmas_history.clear()
        self.xmas_alreted.clear()

        self.start_time = time.time()

    def get_stats(self):
        """
        Return live detector statistics.
        """
        return {
            "total_packets": self.total_packets,
            "unique_ips": len(self.unique_ips),
        }
