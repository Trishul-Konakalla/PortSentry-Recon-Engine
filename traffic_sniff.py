import sys
import os
import time
from datetime import datetime

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP
except ImportError:
    print("[!] Error: Scapy library not found. Run 'pip install scapy' first.")
    sys.exit()

tracked_ip = None
packet_count = 0
unique_ports = set()

def print_branding_banner():
    line = "+" + "-" * 72 + "+"
    print("\033[95m" + line)
    for text in ("TRAFFIC SNIFF v2.1 - LIVE PACKET VIEW",
                 "Developer  : K. Trishul",
                 "LinkedIn   : https://www.linkedin.com/in/trishul-konakalla-267b90315/"):
        print(f"| {text:<70} |")
    print(line + "\033[0m\n")

def process_packet(packet):
    global tracked_ip, packet_count, unique_ports
    if not packet.haslayer(IP):
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst

    if src_ip != tracked_ip and dst_ip != tracked_ip:
        return

    proto = "UNKNOWN"
    info = ""
    packet_count += 1 

    if packet.haslayer(TCP):
        proto = "TCP"
        sport = packet[TCP].sport
        dport = packet[TCP].dport
        flags = packet[TCP].flags
        unique_ports.add(dport if dst_ip == tracked_ip else sport)
        
        flag_list = []
        if "S" in flags: flag_list.append("SYN")
        if "A" in flags: flag_list.append("ACK")
        if "R" in flags: flag_list.append("RST")
        if "F" in flags: flag_list.append("FIN")
        flag_str = "+".join(flag_list) if flag_list else str(flags)
        
        info = f"{src_ip}:{sport} ──[{flag_str}]──> {dst_ip}:{dport}"

    elif packet.haslayer(UDP):
        proto = "UDP"
        sport = packet[UDP].sport
        dport = packet[UDP].dport
        unique_ports.add(dport if dst_ip == tracked_ip else sport)
        info = f"{src_ip}:{sport} ────> {dst_ip}:{dport}"

    elif packet.haslayer(ICMP):
        proto = "ICMP"
        info = f"{src_ip} ──[PING/ECHO]──> {dst_ip}"
    
    if info:
        timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        print(f"[{timestamp}] [{proto:<4}] {info}")

def print_summary():
    print("\n" + "=" * 58)
    print("SESSION SUMMARY")
    print("=" * 58)
    print(f"Target IP        : {tracked_ip}")
    print(f"Packets captured : {packet_count}")
    print(f"Target ports seen: {sorted(unique_ports)}")
    print("=" * 58 + "\n")

def main():
    global tracked_ip
    print_branding_banner()
    if len(sys.argv) < 2:
        print("Usage: python traffic_sniff.py TARGET_IP")
        return
    tracked_ip = sys.argv[1]
    ready_path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "sniffer_ready.tmp")

    def signal_ready():
        open(ready_path, "w").close()

    print(f"[*] Tracking {tracked_ip} for 35 seconds")
    print(f"{'TIMESTAMP':<15} {'PROTO':<6} NETWORK TRAFFIC PATH")
    print("-" * 75)
    try:
        sniff(filter=f"host {tracked_ip}", prn=process_packet, timeout=35,
              store=False, started_callback=signal_ready)
    except (OSError, RuntimeError) as e:
        print(f"[!] Capture failed: {e}. Check that Npcap is installed.")
    else:
        print_summary()
    input("Press Enter to close...")

if __name__ == "__main__":
    main()
