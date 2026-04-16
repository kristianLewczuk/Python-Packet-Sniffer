from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS


def get_service_name(packet):
    if packet.haslayer(DNS):
        return "DNS"

    if packet.haslayer(TCP):
        tcp_layer = packet[TCP]

        if tcp_layer.sport == 443 or tcp_layer.dport == 443:
            return "HTTPS"
        if tcp_layer.sport == 80 or tcp_layer.dport == 80:
            return "HTTP"

        return "TCP"

    if packet.haslayer(UDP):
        udp_layer = packet[UDP]

        if udp_layer.sport == 53 or udp_layer.dport == 53:
            return "DNS"

        return "UDP"

    if packet.haslayer(ICMP):
        return "ICMP"

    return "OTHER"


def handle_packet(packet):
    if not packet.haslayer(IP):
        return

    ip_layer = packet[IP]
    src_ip = ip_layer.src
    dst_ip = ip_layer.dst

    service = get_service_name(packet)

    if packet.haslayer(DNS):
        dns_layer = packet[DNS]

        if dns_layer.qr == 0:
            print(f"[DNS] {src_ip} -> {dst_ip} | Query")
        else:
            print(f"[DNS] {src_ip} -> {dst_ip} | Response")

    elif packet.haslayer(TCP):
        tcp_layer = packet[TCP]
        src_port = tcp_layer.sport
        dst_port = tcp_layer.dport
        print(f"[{service}] {src_ip} -> {dst_ip} | TCP {src_port} -> {dst_port}")

    elif packet.haslayer(UDP):
        udp_layer = packet[UDP]
        src_port = udp_layer.sport
        dst_port = udp_layer.dport
        print(f"[{service}] {src_ip} -> {dst_ip} | UDP {src_port} -> {dst_port}")

    elif packet.haslayer(ICMP):
        print(f"[ICMP] {src_ip} -> {dst_ip}")

    else:
        proto_number = ip_layer.proto
        print(f"[OTHER] {src_ip} -> {dst_ip} | IP protocol {proto_number}")


if __name__ == "__main__":
    print("Starting packet capture...")
    sniff(prn=handle_packet, count=20, store=False)