# Python Network Packet Sniffer

A command-line network packet sniffer built in Python using Scapy.

The tool captures live network traffic, extracts relevant information from IPv4 packets, identifies transport protocols and common services, classifies traffic direction, logs captured packets to CSV, and generates a summary at the end of each capture.

The project was developed to strengthen my understanding of network traffic analysis, packet parsing, network protocols, and Python-based security tooling.

## Features

- Live packet capture using Scapy
- Automatic network interface and local IPv4 detection
- IPv4 packet analysis
- TCP, UDP, and ICMP protocol identification
- DNS packet detection
- Port-based identification of common services:
  - HTTP
  - HTTPS
  - DNS
- Incoming (`IN`) and outgoing (`OUT`) traffic classification
- Command-line filtering by:
  - protocol
  - service
  - host
  - port
- Configurable packet capture count
- Custom CSV output filename
- Structured CSV logging
- Capture statistics and final summary
- Top internal and external destinations
- Multicast/broadcast destination classification

## Requirements

- Python 3 (tested with Python 3.11.2)
- Scapy

Install the required Python dependency with:

```bash
pip install -r requirements.txt
```

Depending on the operating system, packet capture may require administrator/root privileges.

## Usage

Basic capture:

```bash
python sniffer.py
```

Capture a specific number of packets:

```bash
python sniffer.py --count 500
```

### Filter by protocol

```bash
python sniffer.py --protocol TCP
```

Supported protocols include:

```text
TCP
UDP
ICMP
```

### Filter by service

```bash
python sniffer.py --service HTTPS
```

Supported service classifications include:

```text
HTTP
HTTPS
DNS
UNKNOWN
```

### Filter by host

Filter traffic involving a specific source or destination IPv4 address:

```bash
python sniffer.py --host 192.168.50.25
```

The IP address above is an example and should be replaced with the host you want to monitor.

### Filter by port

```bash
python sniffer.py --port 443
```

The filter checks both source and destination ports.

### Custom output file

```bash
python sniffer.py --output capture.csv
```

### Combining filters

Filters can be combined:

```bash
python sniffer.py --protocol TCP --service HTTPS --port 443 --count 200
```

## Example Output

```text
[12:25:14][OUT][TCP][HTTPS] 192.168.50.25 -> 203.0.113.40 | 61085 -> 443
[12:25:14][IN][TCP][HTTPS] 203.0.113.40 -> 192.168.50.25 | 443 -> 61085
[12:25:15][OUT][UDP][DNS] 192.168.50.25 -> 192.168.50.1 | 61740 -> 53 | Query
[12:25:15][IN][UDP][DNS] 192.168.50.1 -> 192.168.50.25 | 53 -> 61740 | Response
```

All network addresses shown in the examples are illustrative and do not represent actual captured hosts.

## Capture Summary

At the end of each capture, the tool generates statistics about the processed traffic.

Example:

```text
Capture summary
---------------
Total packets: 100

Packets by protocol:
- TCP: 94
- UDP: 6

Packets by service:
- HTTPS: 88
- DNS: 6
- UNKNOWN: 6

Packets by direction:
- OUT: 56
- IN: 44

Top internal destinations:
- 192.168.50.25: 44 packets
- 192.168.50.1: 3 packets

Top external destinations:
- 203.0.113.40: 25 packets
- 198.51.100.25: 18 packets
- 203.0.113.75: 10 packets

Top multicast/broadcast destinations:
- None
```

## CSV Logging

Captured packets are written to a CSV file using the following structure:

```text
timestamp, direction, protocol, service, src_ip, dst_ip, src_port, dst_port, info
```

Example:

```text
12:25:14, OUT, TCP, HTTPS, 192.168.50.25, 203.0.113.40, 61085, 443, TCP
12:25:15, OUT, UDP, DNS, 192.168.50.25, 192.168.50.1, 61740, 53, Query
12:25:15, IN, UDP, DNS, 192.168.50.1, 192.168.50.25, 53, 61740, Response
```

A new output file is initialized when the program starts, preventing traffic from different capture sessions from being unintentionally mixed.

## How It Works

The packet processing pipeline follows these steps:

```text
Packet Capture
      |
      v
IP Packet Validation
      |
      v
Protocol Identification
      |
      v
Service Identification
      |
      v
Traffic Direction
      |
      v
CLI Filters
      |
      v
CSV Logging
      |
      v
Statistics / Summary
```

Scapy handles packet capture and protocol-layer access, while the application performs filtering, classification, logging, and statistical analysis.

## Limitations

This project is intended as an educational network analysis tool and is not a replacement for production tools such as Wireshark, tcpdump, or Zeek.

Current limitations include:

- IPv4-focused packet processing
- Service identification is primarily port-based
- HTTPS classification is inferred from TCP port 443 rather than application-layer TLS inspection
- Only a small set of common services is classified
- Traffic direction is determined relative to the automatically detected local IPv4 address
- Broadcast classification is designed primarily for typical local network environments

## What I Learned

Building this project helped me practice and understand:

- Packet capture and network traffic analysis
- TCP/IP networking
- TCP and UDP ports
- DNS traffic
- Packet parsing with Scapy
- Incoming and outgoing traffic classification
- Command-line interface design with `argparse`
- Structured logging
- Network traffic statistics
- Modular Python code design

## Future Development

A natural next step for this project is moving from passive packet analysis to basic network threat detection.

Possible future work includes:

- Port scan detection
- Abnormal SYN activity detection
- Connection-rate monitoring
- ICMP flood detection
- Suspicious DNS activity detection
- Configurable detection rules
- Severity-based alerts
- Alert logging

These capabilities can form the basis of a separate lightweight Network Intrusion Detection System (NIDS) project.

## Disclaimer

This tool is intended for educational purposes and for analyzing networks and systems you are authorized to monitor.