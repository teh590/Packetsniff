#!/usr/bin/env python3
import argparse
from scapy.all import sniff, wrpcap, IP, TCP, UDP, ICMP, DNSQR, Raw

packets = []

def process(pkt):
    packets.append(pkt)
    if IP not in pkt:
        return
    src, dst = pkt[IP].src, pkt[IP].dst

    if TCP in pkt:
        proto = f"TCP {pkt[TCP].sport} -> {pkt[TCP].dport}"
    elif UDP in pkt:
        proto = f"UDP {pkt[UDP].sport} -> {pkt[UDP].dport}"
    elif ICMP in pkt:
        proto = "ICMP"
    else:
        proto = f"Proto {pkt[IP].proto}"

    print(f"{src} -> {dst} | {proto} | {len(pkt)} bytes")

    if pkt.haslayer(DNSQR):
        print("   DNS query:", pkt[DNSQR].qname.decode())

    if pkt.haslayer(Raw) and TCP in pkt and pkt[TCP].dport == 80:
        data = pkt[Raw].load[:100]
        print("   HTTP data:", data)

def main():
    p = argparse.ArgumentParser()
    p.add_argument("-i", "--iface", default="eth0")
    p.add_argument("-f", "--filter", default="")
    p.add_argument("-c", "--count", type=int, default=0)
    p.add_argument("-o", "--output", default="capture.pcap")
    a = p.parse_args()

    print(f"[*] Sniffing on {a.iface} (Ctrl+C to stop)")
    try:
        sniff(iface=a.iface, filter=a.filter,
              prn=process, count=a.count, store=False)
    except KeyboardInterrupt:
        pass
    wrpcap(a.output, packets)
    print(f"\n[+] {len(packets)} packets saved to {a.output}")

if __name__ == "__main__":
    main()
