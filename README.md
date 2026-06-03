# 🛡️ PortSentry Recon Engine v2.5 & Traffic Sniffer v2.0

An advanced, decoupled network auditing, asynchronous packet stream analysis, and automated local asset discovery suite. Engineered for rapid network reconnaissance, threat vector identification, and live frame monitoring on Windows environments.

Developed by **K. Trishul**.

---

## 🏗️ System Architecture & Command Mechanics

PortSentry utilizes a decoupled, dual-process architecture designed to provide simultaneous port state auditing and real-time network traffic tracking without performance degradation or thread locks.

### 1. Global CLI Integration Routing (`portsentry.cmd`)
To simulate the seamless execution environment of industry-standard security tools like Nmap or Metasploit, the architecture includes a native Windows command routing macro (`portsentry.cmd`). 

When configured within the system's Environment Variables path, this file serves as a global operating system alias shortcut. It intercepts calls to `portsentry` from any terminal directory, captures all appended targets and operational profile flags using the native parameter forwarding wildcard (`%*`), and pipes them directly into the Python interpreter backend seamlessly.

### 2. Asynchronous Dual-Terminal Synchronization
When an active scanning profile (`-sS`, `-V`, `-A`, `-sT100`) is triggered, the core engine dynamically generates an inter-process synchronization file named `current_target.tmp` containing the validated target IP address. 

Simultaneously, the engine utilizes an isolated environment-forking mechanism to invoke PowerShell's process controller, spawning an independent, secondary Command Prompt context dedicated exclusively to running `traffic_sniff.py`. By feeding the script's exact parent folder location natively into the `-WorkingDirectory` parameter, the system avoids nested path escaping bugs entirely. This monitoring module hooks into the network interface adapter using low-level socket routing to track live frames traveling along the wire while the parent window completes its connection sweeps.

### 3. Zero-Input Subnet Discovery Mechanics (`--list`)
The asset mapping suite completely removes the need for manual network interface configuration tracking. When `--list` is invoked:
* The tool instantiates a low-level Datagram Socket (`SOCK_DGRAM`) routed toward an external public DNS node (`8.8.8.8`) to capture the active internal Network Interface Card (NIC) IP address dynamically.
* The system strips the host identifier from the IP string and appends a classless `/24` masking token to dynamically construct the local gateway's Class C subnet scope (e.g., `192.168.1.0/24`).
* The engine passes this dynamic boundary directly into Scapy's high-speed Packet Engineering Layer to execute an ARP Broadcast Sweep.

---

## ⚡ Feature Capabilities

* **Automated Asset Inventory:** Maps your immediate local Wi-Fi or router subnet, exposing active node IPs alongside their hardware manufacturer MAC addresses.
* **Service Banner Fingerprinting:** Executes automated socket-level application hook rules to extract raw banner strings from visible software ports.
* **Passive Vulnerability Signature Database:** Cross-references open port software versions against known vulnerability vectors (CVEs) to instantly flag critical risks like Authentication Bypasses and Remote Code Execution.
* **Live Packet Forensics:** The asynchronous sniff terminal tracks live network packet paths (`[TCP] ──[SYN]──>`), decodes raw TCP control flags (`SYN`, `ACK`, `RST`, `FIN`), and structures an *Intelligent Threat Profile Summary* advisory report upon completion.

---

## 🚀 Operational Manual & Flags Inventory

Execute the unified tool controller globally from the Windows Command Prompt using the following command syntax:

```cmd
portsentry [TARGET / FLAG] [OPTION_FLAG]
