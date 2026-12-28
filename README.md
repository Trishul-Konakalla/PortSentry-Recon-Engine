# PortSentry

A Python network scanning tool for Windows.

**Use it only on networks and systems you own or have written permission to test.**

## Features
- TCP connect port scanning with multiple threads
- Service banner grabbing
- Basic banner lookup against a small built-in CVE list (possible matches only, not confirmed vulnerabilities)
- ARP discovery of devices on your local `/24` network (IP and MAC addresses)
- Live packet view in a second window, using Scapy

## Setup
1. Install Python 3 and [Npcap](https://npcap.com).
2. Run:

```bat
git clone https://github.com/Trishul-Konakalla/PortSentry-Recon-Engine.git
cd PortSentry-Recon-Engine
pip install -r requirements.txt
```

## Usage

| Command | What it does |
|---|---|
| `python Port_Sentry.py --help` | Show help |
| `python Port_Sentry.py 127.0.0.1` | Scan 10 common ports (`-sT`, default) |
| `python Port_Sentry.py 127.0.0.1 -V` | Also read service banners |
| `python Port_Sentry.py scanme.nmap.org -A` | Add the CVE lookup |
| `python Port_Sentry.py scanme.nmap.org -sT100` | Scan 96 ports |
| `python Port_Sentry.py --list` | List devices on your network (may need administrator rights) |

## Limitations
- The packet window is skipped for loopback (`127.x.x.x`) targets.
- Banners can be missing or misleading, and HTTPS banners are not read.
- Sleeping or isolated devices may not appear in `--list`.
- An open port does not confirm which service is running; names are based on the port number.
