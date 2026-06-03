# 🛡️ PortSentry Recon Engine v2.5 & Traffic Sniffer v2.0

An advanced, multi-threaded network auditing, asynchronous packet stream analysis, and automated local asset discovery suite. Engineered for rapid network reconnaissance, threat vector identification, and live frame monitoring on Windows environments.

Developed by **K. Trishul**.
---

## 🔗 Professional Profiles

* **LinkedIn Network Profile:** [https://www.linkedin.com/in/trishul-konakalla-267b90315/](https://www.linkedin.com/in/trishul-konakalla-267b90315/)
---

## 🏗️ Technical Capabilities & Operational Utilities

PortSentry is structured as a versatile, multi-purpose cybersecurity utility. Below is the comprehensive breakdown of its primary operations and use cases:

### 1. Zero-Input Local Wi-Fi Device Discovery (`--list`)
The primary feature of the discovery module is mapping your immediate local network environment without requiring any pre-configured layout values:
* **The Operation:** The tool instantiates a low-level Datagram Socket (`SOCK_DGRAM`) routed toward an external public DNS node (`8.8.8.8`) to capture your machine's active internal Network Interface Card (NIC) IP address dynamically.
* **The Automation:** It drops the final host octet and attaches a classless `/24` masking token to dynamically construct your local gateway's Class C subnet scope (e.g., `192.168.1.0/24`).
* **The Output:** It passes this calculated boundary into Scapy's high-speed packet generation framework to execute an Address Resolution Protocol (ARP) Broadcast frame sweep. **It immediately lists the exact IP addresses and hardware MAC address signatures of every device currently connected to your same Wi-Fi router network.**

### 2. Service Banner Fingerprinting (`-V`)
The engine operates as an active banner-grabbing utility. When targeting a specified host, it establishes explicit application socket layers against open ports. If a service is discovered (such as a web server or database application), PortSentry forces application-specific requests (like `HEAD / HTTP/1.1`) to pull the raw underlying software daemon version numbers directly from the port header.

### 3. Threat Identification & Passive CVE Database Matching (`-A`)
PortSentry acts as a proactive vulnerability scanner. It includes a built-in signature matching engine loaded with critical CVE indicators (such as authentication bypass bugs and remote code execution vulnerabilities). The moment an active service banner matches a signature within its internal database, the engine flags the port with a high-visibility critical alert warning line.

### 4. Deep Infrastructure Gate Auditing (`-sT100`)
For comprehensive perimeter checking, the suite offers a deep-probing network profile. Instead of hitting just the default 10 communication gates, it executes an aggressive sequential sweep across the top 100 highest-risk network gateways known to be utilized by hackers or critical enterprise backends.

### 5. Asynchronous Live Packet Forensics (`traffic_sniff.py`)
When any core scanning profile is initiated, PortSentry creates an inter-process file tracking placeholder (`current_target.tmp`) and instantly forks a separate, independent, and synchronized terminal window running `traffic_sniff.py`. 
* This module acts as a passive packet analyzer, decoding incoming and outgoing raw TCP control flags (`SYN`, `ACK`, `RST`, `FIN`), tracking live transmission pathways, and outputting an *Intelligent Threat Profile Summary* advisory report on your desktop when the scan ends.

---

## 🚀 Operational Manual & Flags Inventory

Execute the unified tool controller globally from the Windows Command Prompt using the following command syntax:

```cmd
portsentry [TARGET / FLAG] [OPTION_FLAG]
