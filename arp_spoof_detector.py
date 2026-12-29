#!/usr/bin/env python3
"""
ARP Spoof Detector
-------------------
Watches ARP traffic on the network and alerts when it sees the same IP address being claimed by two different MAC addresses, the classic signature of an ARP spoofing / MITM attack.

"""

import argparse
from datetime import datetime
from scapy.all import ARP, sniff

# Keeps track of the last known MAC address for each IP we've seen
ip_to_mac = {}


def log(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] {message}")


def process_packet(packet):
    # We only care about ARP "is-at" replies (op=2), which is what
    # arpspoof uses to lie about IP-to-MAC mappings.
    if not packet.haslayer(ARP) or packet[ARP].op != 2:
        return

    sender_ip = packet[ARP].psrc
    sender_mac = packet[ARP].hwsrc

    known_mac = ip_to_mac.get(sender_ip)

    if known_mac is None:
        # First time seeing this IP — just record it
        ip_to_mac[sender_ip] = sender_mac
        log(f"Learned mapping: {sender_ip} -> {sender_mac}")
        return

    if known_mac != sender_mac:
        # The same IP is now claiming a different MAC address.
        # This is the core ARP spoofing signature.
        log("!" * 60)
        log("POSSIBLE ARP SPOOFING DETECTED")
        log(f"  IP address:        {sender_ip}")
        log(f"  Previously at MAC:  {known_mac}")
        log(f"  Now claiming MAC:   {sender_mac}")
        log("!" * 60)

        # Update to the new mapping so we don't spam the same alert
        # every single packet, but still catch further changes.
        ip_to_mac[sender_ip] = sender_mac


def main():
    parser = argparse.ArgumentParser(description="Simple ARP spoof detector")
    parser.add_argument(
        "-i", "--interface",
        default=None,
        help="Network interface to listen on (e.g. eth0). "
             "If omitted, Scapy picks the default interface."
    )
    args = parser.parse_args()

    log("Starting ARP spoof detector... (Ctrl+C to stop)")
    if args.interface:
        log(f"Listening on interface: {args.interface}")

    sniff(
        filter="arp",
        prn=process_packet,
        store=False,
        iface=args.interface
    )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log("Stopped.")
