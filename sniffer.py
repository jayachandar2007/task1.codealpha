import argparse
from datetime import datetime, timezone

from scapy.all import ICMP, ICMPv6EchoRequest, ICMPv6EchoReply, IP, IPv6, TCP, UDP, sniff


def describe(packet):
    if IP in packet:
        network = packet[IP]
        protocol_number = network.proto
    elif IPv6 in packet:
        network = packet[IPv6]
        protocol_number = network.nh
    else:
        return

    if TCP in packet:
        transport = packet[TCP]
        protocol = "TCP"
        detail = f"{transport.sport} -> {transport.dport}"
    elif UDP in packet:
        transport = packet[UDP]
        protocol = "UDP"
        detail = f"{transport.sport} -> {transport.dport}"
    elif ICMP in packet or ICMPv6EchoRequest in packet or ICMPv6EchoReply in packet:
        transport = None
        protocol = "ICMP"
        detail = ""
    else:
        transport = None
        detail = ""
        protocol = f"IP protocol {protocol_number}"

    payload_size = len(bytes(transport.payload)) if transport else 0
    timestamp = datetime.fromtimestamp(
        float(packet.time), tz=timezone.utc
    ).isoformat(timespec="milliseconds")

    print(
        f"{timestamp} {protocol:>15} "
        f"{network.src} -> {network.dst} "
        f"{detail} payload={payload_size}B"
    )


def main():
    parser = argparse.ArgumentParser(description="Display IP packet metadata.")
    parser.add_argument("--iface", required=True, help="Interface to capture on")
    parser.add_argument("--count", type=int, default=50, help="Packets to capture (default: 50)")
    args = parser.parse_args()

    if args.count < 1:
        parser.error("--count must be at least 1")

    sniff(
        iface=args.iface,
        filter="ip or ip6",
        prn=describe,
        store=False,
        count=args.count,
    )


if __name__ == "__main__":
    main()
