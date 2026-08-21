from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, conf
import argparse
from datetime import datetime
from collections import Counter
from functools import partial
import ipaddress


stats = {
    "total_packets": 0,
    "protocols": Counter(),
    "services": Counter(),
    "directions": Counter(),
    "destinations": Counter()
}


def get_local_network_info():
    interface, local_ip, gateway = conf.route.route("0.0.0.0")
    return interface, local_ip


def get_timestamp():
    return datetime.now().strftime("%H:%M:%S")


def initialize_csv(filename):
    header = [
        "timestamp",
        "direction",
        "protocol",
        "service",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "info"
    ]

    with open(filename, mode="w", encoding="utf-8") as file:
        file.write(", ".join(header) + "\n\n")


def write_packet_to_csv(filename, packet_data):
    row = [str(item) for item in packet_data]

    with open(filename, mode="a", encoding="utf-8") as file:
        file.write(", ".join(row) + "\n")


def log_packet(message, csv_data, output_file):
    print(message)
    write_packet_to_csv(output_file, csv_data)


def get_protocol_name(packet):
    if packet.haslayer(TCP):
        return "TCP"

    if packet.haslayer(UDP):
        return "UDP"

    if packet.haslayer(ICMP):
        return "ICMP"

    return "OTHER"


def get_ports(packet):
    if packet.haslayer(TCP):
        return packet[TCP].sport, packet[TCP].dport

    if packet.haslayer(UDP):
        return packet[UDP].sport, packet[UDP].dport

    return "", ""


def get_service_name(packet):
    if packet.haslayer(DNS):
        return "DNS"

    src_port, dst_port = get_ports(packet)

    if packet.haslayer(TCP):
        if 443 in (src_port, dst_port):
            return "HTTPS"

        if 80 in (src_port, dst_port):
            return "HTTP"

    if packet.haslayer(UDP):
        if 53 in (src_port, dst_port):
            return "DNS"

    return "UNKNOWN"


def get_direction(src_ip, dst_ip, local_ip):
    if src_ip == local_ip:
        return "OUT"

    if dst_ip == local_ip:
        return "IN"

    return "OTHER"


def get_packet_info(packet, protocol):
    if packet.haslayer(DNS):
        if packet[DNS].qr == 0:
            return "Query"

        return "Response"

    if protocol == "ICMP":
        return "ICMP"

    if protocol == "OTHER":
        return f"IP protocol {packet[IP].proto}"

    return protocol


def packet_matches_filters(
    packet,
    src_ip,
    dst_ip,
    protocol,
    service,
    args
):
    if args.host:
        if args.host not in (src_ip, dst_ip):
            return False

    if args.protocol:
        if protocol.upper() != args.protocol.upper():
            return False

    if args.service:
        if service.upper() != args.service.upper():
            return False

    if args.port:
        src_port, dst_port = get_ports(packet)

        if args.port not in (src_port, dst_port):
            return False

    return True


def update_stats(protocol, service, direction, dst_ip):
    stats["total_packets"] += 1
    stats["protocols"][protocol] += 1
    stats["services"][service] += 1
    stats["directions"][direction] += 1
    stats["destinations"][dst_ip] += 1


def is_broadcast(ip):
    return ip == "255.255.255.255" or ip.endswith(".255")


def print_summary():
    print("\nCapture summary")
    print("---------------")
    print(f"Total packets: {stats['total_packets']}")

    print("\nPackets by protocol:")
    for protocol, count in stats["protocols"].most_common():
        print(f"- {protocol}: {count}")

    print("\nPackets by service:")
    for service, count in stats["services"].most_common():
        print(f"- {service}: {count}")

    print("\nPackets by direction:")
    for direction, count in stats["directions"].most_common():
        print(f"- {direction}: {count}")

    internal_destinations = Counter()
    external_destinations = Counter()
    multicast_broadcast_destinations = Counter()

    for ip, count in stats["destinations"].items():
        try:
            ip_obj = ipaddress.ip_address(ip)

            if ip_obj.is_multicast or is_broadcast(ip):
                multicast_broadcast_destinations[ip] += count

            elif ip_obj.is_private:
                internal_destinations[ip] += count

            else:
                external_destinations[ip] += count

        except ValueError:
            continue

    print("\nTop internal destinations:")
    if internal_destinations:
        for ip, count in internal_destinations.most_common(5):
            print(f"- {ip}: {count} packets")
    else:
        print("- None")

    print("\nTop external destinations:")
    if external_destinations:
        for ip, count in external_destinations.most_common(5):
            print(f"- {ip}: {count} packets")
    else:
        print("- None")

    print("\nTop multicast/broadcast destinations:")
    if multicast_broadcast_destinations:
        for ip, count in multicast_broadcast_destinations.most_common(5):
            print(f"- {ip}: {count} packets")
    else:
        print("- None")


def handle_packet(packet, local_ip, args, output_file):
    if not packet.haslayer(IP):
        return

    timestamp = get_timestamp()

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst

    protocol = get_protocol_name(packet)
    service = get_service_name(packet)
    direction = get_direction(src_ip, dst_ip, local_ip)

    if not packet_matches_filters(
        packet,
        src_ip,
        dst_ip,
        protocol,
        service,
        args
    ):
        return

    src_port, dst_port = get_ports(packet)
    info = get_packet_info(packet, protocol)

    update_stats(
        protocol,
        service,
        direction,
        dst_ip
    )

    message = (
        f"[{timestamp}]"
        f"[{direction}]"
        f"[{protocol}]"
        f"[{service}] "
        f"{src_ip} -> {dst_ip}"
    )

    if src_port != "":
        message += f" | {src_port} -> {dst_port}"

    if info in ("Query", "Response"):
        message += f" | {info}"

    elif protocol == "OTHER":
        message += f" | {info}"

    csv_data = [
        timestamp,
        direction,
        protocol,
        service,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        info
    ]

    log_packet(
        message,
        csv_data,
        output_file
    )


def main():
    parser = argparse.ArgumentParser(
        description="Simple Network Packet Sniffer"
    )

    parser.add_argument(
        "--protocol",
        help="Filter by protocol (TCP, UDP, ICMP)"
    )

    parser.add_argument(
        "--service",
        help="Filter by service (DNS, HTTP, HTTPS, UNKNOWN)"
    )

    parser.add_argument(
        "--host",
        help="Filter by source or destination IP address"
    )

    parser.add_argument(
        "--port",
        type=int,
        help="Filter by TCP/UDP source or destination port"
    )

    parser.add_argument(
        "--count",
        type=int,
        default=100,
        help="Number of packets to capture (default: 100)"
    )

    parser.add_argument(
        "--output",
        default="traffic_log.csv",
        help="CSV output filename (default: traffic_log.csv)"
    )

    args = parser.parse_args()

    interface, local_ip = get_local_network_info()

    initialize_csv(args.output)

    print("Starting packet capture...")
    print(f"Interface detected: {interface}")
    print(f"Local IP detected: {local_ip}")
    print(f"Packets to capture: {args.count}")
    print(f"Output file: {args.output}")

    if args.protocol:
        print(f"Protocol filter: {args.protocol}")

    if args.service:
        print(f"Service filter: {args.service}")

    if args.host:
        print(f"Host filter: {args.host}")

    if args.port:
        print(f"Port filter: {args.port}")

    print()

    packet_handler = partial(
        handle_packet,
        local_ip=local_ip,
        args=args,
        output_file=args.output
    )

    sniff(
        iface=interface,
        prn=packet_handler,
        count=args.count,
        store=False
    )

    print_summary()


if __name__ == "__main__":
    main()