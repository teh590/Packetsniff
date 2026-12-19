# PacketSniff

Python aur Scapy se bana network packet sniffer.

## Features
- TCP, UDP, ICMP packets capture karta hai
- DNS queries dikhata hai
- BPF filter support
- Capture ko .pcap file mein save karta hai (Wireshark mein khul sakti hai)

## Install
sudo apt install python3-scapy

## Usage
sudo python3 sniffer.py -i eth0
sudo python3 sniffer.py -i eth0 -f "tcp port 80" -c 50

## Options
-i  network interface (default: eth0)
-f  BPF filter
-c  packets ki count (0 = unlimited)
-o  output file (default: capture.pcap)
