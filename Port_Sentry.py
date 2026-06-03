import socket
import sys
import os
import subprocess
from datetime import datetime

SERVICES_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    69: "TFTP", 80: "HTTP", 110: "POP3", 123: "NTP", 135: "RPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP-Sub", 993: "IMAPS",
    995: "POP3S", 1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 8080: "HTTP-Alt"
}

VULN_DATABASE = {
    "mysql 5.5": "CVE-2012-2122 (Authentication Bypass Vulnerability)",
    "mysql 5.6": "CVE-2016-6662 (Remote Code Execution Vulnerability)",
    "ssh-1.99": "Protocol 1.x Vulnerability (Man-in-the-Middle Risk)",
    "apache/2.4.7": "CVE-2014-0226 (Apache Reentrant Memory Corruption)",
    "apache/2.4.41": "CVE-2020-1927 (Open Redirect Vulnerability)"
}

TOP_100_PORTS = [
    1, 7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 
    135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 
    544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 
    1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 
    3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5432, 5631, 5666, 5800, 5900, 6000, 
    6001, 6646, 7070, 8000, 8008, 8080, 8443, 8888, 9100, 9999, 32768, 49152, 49153, 
    49154, 49155, 49156, 49157
]

DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 443, 3306, 8080]

def print_branding_banner():
    print("\033[94m+" + "-"*72 + "+")
    print("| \033[97mPORT SENTRY ENGINE v2.5 - ADVANCED NETWORK AUDITING SUITE\033[94m              |")
    print("+" + "-"*72 + "+")
    print("| \033[97mDeveloper  : K. Trishul\033[94m                                                 |")
    print("| \033[97mLinkedIn   : https://www.linkedin.com/in/trishul-konakalla-267b90315/\033[94m           |")
    print("+" + "-"*72 + "+\033[0m\n")

def grab_banner(target_ip, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.0)
        s.connect((target_ip, port))
        if port in [80, 81, 8080, 8000]:
            s.sendall(b"HEAD / HTTP/1.1\r\n\r\n")
        elif port == 3306:
            s.sendall(b"\x07\x00\x00\x00\x0a\x4e\x4f\x54")
        banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
        s.close()
        if banner:
            if "Server:" in banner:
                for line in banner.split("\r\n"):
                    if "Server:" in line:
                        return line.replace("Server:", "").strip()
            return banner.replace('\n', ' ').replace('\r', '')[:40]
    except:
        pass
    return "Unknown Version"

def check_vulnerabilities(version_string):
    if "Unknown" in version_string:
        return "No vulnerabilities explicitly exposed in banner."
    version_lower = version_string.lower()
    found_vulns = []
    for key, vuln in VULN_DATABASE.items():
        if key in version_lower:
            found_vulns.append(vuln)
    if found_vulns:
        return f"\033[91m[CRITICAL] {', '.join(found_vulns)}\033[0m"
    return "No matches found in standard signature database."

def print_help():
    print_branding_banner()
    print("\033[93mENGINE USAGE MANUAL:\033[0m")
    print("  portsentry [TARGET] [FLAG]")
    print("  portsentry --list")
    print("  portsentry -h | --help")
    print("\n\033[93mAvailable FLAGS & PROFILES:\033[0m")
    print(f"  {'--help, -h':<14} Launches this advanced core documentation interface window.")
    print(f"  {'-sS':<14} Standard TCP Connect Port Scan (Queries 10 core default gates).")
    print(f"  {'-V':<14} Active Port Scan paired with Deep Service Version Detection banner hooks.")
    print(f"  {'-A':<14} Aggressive Scan (Combines Version Grabbing + CVE Vulnerability Lookup).")
    print(f"  {'-sT100':<14} Industrial Deep Audit. Probes Top 100 high-risk security gateways.")
    print(f"  {'--list':<14} List Network Assets. Auto-resolves Wi-Fi subnet and maps all active hosts.")
    print("\n\033[93mPRACTICAL DEMO EXAMPLES:\033[0m")
    print("  portsentry --list                    <── Zero input needed! Auto-scans local Wi-Fi")
    print("  portsentry 45.33.32.156 -sT100       <── Run a top 100 audit on external target")
    print("  portsentry scanme.nmap.org -A        <── Vulnerability lookup via domain resolution\n")
    sys.exit()

def get_automated_subnet():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        ip_parts = local_ip.split('.')
        base_subnet = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
        return local_ip, base_subnet
    except Exception:
        return "Unknown", "192.168.1.0/24"

def run_local_discovery(subnet_target):
    try:
        from scapy.all import ARP, Ether, srp
    except ImportError:
        print("[!] Error: Scapy library required for local discovery. Run 'pip install scapy'.")
        sys.exit()

    print(f"[*] Initializing ARP Broadcast Sweep across subnet: {subnet_target}")
    print("[*] Gathering alive hardware signatures down the local wire...\n")
    
    arp_request = ARP(pdst=subnet_target)
    broadcast_frame = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet_payload = broadcast_frame / arp_request

    try:
        answered_list, _ = srp(packet_payload, timeout=3, verbose=False)
    except Exception as e:
        print(f"[!] Network interface driver routing conflict: {e}")
        print("[!] Pro-Tip: Make sure you run this command from an Administrative prompt!")
        sys.exit()

    print(f"{'CONNECTED IP ADDRESS':<25}{'HARDWARE MAC ADDRESS'}")
    print("-" * 55)

    discovered_devices = 0
    for send, receive in answered_list:
        print(f"{receive.psrc:<25}{receive.hwsrc}")
        discovered_devices += 1

    print(f"\n[+] Mapping complete. Found {discovered_devices} active nodes on your Wi-Fi/Router network.")

def spawn_sniffer_terminal():
    script_dir = os.path.dirname(os.path.realpath(__file__))
    ps_payload = f'Start-Process cmd -ArgumentList "/k python traffic_sniff.py" -WorkingDirectory "{script_dir}"'
    try:
        subprocess.Popen(["powershell", "-WindowStyle", "Hidden", "-Command", ps_payload])
    except Exception as e:
        print(f"[\033[91m!\033[0m] Subsystem window linkage failed: {e}")

def main():
    if len(sys.argv) < 2 or sys.argv[1] in ["-h", "--help"]:
        print_help()

    target_input = sys.argv[1].strip()

    if target_input == "--list":
        print_branding_banner()
        local_ip, auto_subnet = get_automated_subnet()
        print(f"[+] Active Host IP Detected : {local_ip}")
        print(f"[+] Automated Subnet Scope  : {auto_subnet}")
        print("-" * 74)
        run_local_discovery(auto_subnet)
        sys.exit()

    if target_input in ["-h", "--help"]:
        print_help()

    flag = sys.argv[2].strip() if len(sys.argv) > 2 else "-sS"
    
    if flag in ["-h", "--help"]:
        print_help()

    if flag == "--list":
        print_branding_banner()
        local_ip, auto_subnet = get_automated_subnet()
        print(f"[+] Active Host IP Detected : {local_ip}")
        print(f"[+] Automated Subnet Scope  : {auto_subnet}")
        print("-" * 74)
        run_local_discovery(auto_subnet)
        sys.exit()

    if flag not in ["-sS", "-V", "-A", "-sT100"]:
        print(f"[!] Invalid flag option '{flag}'. Defaulting to standard scan (-sS).")
        flag = "-sS"

    target_ip = None
    is_ip = False
    if target_input.count('.') == 3:
        parts = [p.strip() for p in target_input.split('.')]
        try:
            if all(part.isdigit() and 0 <= int(part) <= 255 for part in parts):
                is_ip = True
        except ValueError:
            pass

    if is_ip:
        target_ip = target_input
    else:
        try:
            target_ip = socket.gethostbyname(target_input)
        except socket.gaierror:
            print("\n\033[91m[!] Reconnaissance Error: Failed to map or resolve domain target.\033[0m")
            sys.exit()

    try:
        script_dir = os.path.dirname(os.path.realpath(__file__))
        sync_path = os.path.join(script_dir, "current_target.tmp")
        with open(sync_path, "w") as f:
            f.write(target_ip)
    except:
        sys.exit()

    spawn_sniffer_terminal()
    print_branding_banner()
    
    scan_ports = TOP_100_PORTS if flag == "-sT100" else DEFAULT_PORTS
    print(f"[*] Target Domain/IP : {target_input} ({target_ip})")
    print(f"[*] Activated Profile: {flag}")
    print(f"[*] Scanning Scope   : {len(scan_ports)} network gateways\n")
    print(f"{'PORT':<10}{'STATUS':<12}{'SERVICE':<15}{'VERSION / VULNERABILITY ANALYSIS'}")
    print("-" * 85)

    for port in scan_ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.3)
        result = s.connect_ex((target_ip, port))
        s.close()
        service_name = SERVICES_MAP.get(port, "Unknown")

        if result == 0:
            status = "\033[92mOPEN\033[0m"
            if flag == "-sS":
                print(f"{port:<10}{status:<12}{service_name:<15}Scan complete")
            elif flag == "-V":
                version = grab_banner(target_ip, port)
                print(f"{port:<10}{status:<12}{service_name:<15}{version}")
            elif flag in ["-A", "-sT100"]:
                version = grab_banner(target_ip, port)
                vuln_analysis = check_vulnerabilities(version)
                print(f"{port:<10}{status:<12}{service_name:<15}{version}")
                print(f"          └──> \033[93m[VULN]\033[0m {vuln_analysis}")

    print("\n[+] Advanced system analysis completed successfully.")

if __name__ == "__main__":
    main()