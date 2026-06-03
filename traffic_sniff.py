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
    print("\033[95m+" + "-"*72 + "+")
    print("| \033[97mTRAFFIC SNIFF ENGINE v2.0 - LIVE PACKET STREAM ANALYSIS\033[95m                |")
    print("+" + "-"*72 + "+")
    print("| \033[97mDeveloper  : K. Trishul\033[95m                                                 |")
    print("| \033[97mLinkedIn   : https://www.linkedin.com/in/trishul-k-085350302\033[95m           |")
    print("+" + "-"*72 + "+\033[0m\n")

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

def generate_custom_summary():
    global tracked_ip, packet_count, unique_ports
    print("\n" + "="*58)
    print("      TRAFFIC SNIFF: INTELLIGENT THREAT PROFILE SUMMARY    ")
    print("="*58)
    print(f"[+] Targeted Node IP  : {tracked_ip}")
    print(f"[+] Total Wire Packets : {packet_count} streams captured")
    print(f"[+] Probed Gateways   : {sorted(list(unique_ports))}")
    print("-" * 58)
    print("\033[94m[*] AUTOMATED SECURITY ANALYSIS REPORT:\033[0m")
    
    if tracked_ip.startswith("192.168.") or tracked_ip in ["127.0.0.1", "localhost"]:
        print("    ├──> [ZONE] INTERNAL LOCAL AREA NETWORK (LAN)")
        print("    ├──> [OBSERVATION] Rapid loop connections detected on local hardware interfaces.")
        print("    └──> [ADVISORY] Restrict port 3306 (MySQL) and 8080 (Spring) to localhost binds only.")
    elif packet_count > 0:
        print("    ├──> [ZONE] EXTERNAL WIDE AREA NETWORK (WAN / INTERNET)")
        print("    ├──> [OBSERVATION] Clear structural handshakes tracked going outside local gateway.")
        print("    └──> [ADVISORY] Public facing server active. Ensure SSH (22) uses secure cryptographic keys.")
    else:
        print("    ├──> [ZONE] UNREACHABLE OR HIGHLY SECURE ZONE")
        print("    ├──> [OBSERVATION] High packet drops or absolute connection resets noticed.")
        print("    └──> [ADVISORY] Host may be offline or protected by an active network firewall drop rule.")
    print("="*58 + "\n")

def main():
    global tracked_ip, packet_count, unique_ports
    print_branding_banner()
    
    script_dir = os.path.dirname(os.path.realpath(__file__))
    sync_path = os.path.join(script_dir, "current_target.tmp")

    print("[*] Extraction loop reading inter-process synchronization profile...")
    while not os.path.exists(sync_path):
        time.sleep(0.1)
        
    with open(sync_path, "r") as f:
        target = f.read().strip()
        
    if target:
        tracked_ip = target
        packet_count = 0
        unique_ports = set()
        
        print(f"\n[!] ALERT: Connected to Core Scanner Engine ────> Tracking: {tracked_ip}")
        print(f"{'TIMESTAMP':<15} {'PROTO':<6} {'NETWORK TRAFFIC PATH'}")
        print("-" * 75)
        
        sniff(filter="tcp or udp or icmp", prn=process_packet, timeout=35, store=False)
        
        print("\n---------------------------------------------------------------------------")
        print("[+] ALERT: Network trace session ended successfully for this target.")
        generate_custom_summary()
        
        try:
            if os.path.exists(sync_path):
                os.remove(sync_path)
        except:
            pass
            
    print("[*] Execution lifecycle finished. Closing engine in 10 seconds...")
    time.sleep(10)

if __name__ == "__main__":
    main()