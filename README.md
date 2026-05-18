# Personal Firewall

A beginner-friendly CLI-based personal firewall project built with Python and Scapy. It monitors live TCP/UDP packets, checks them against blocked IP and port rules, and logs each packet as allowed or blocked.

> Important: This is an educational packet-monitoring firewall. It detects and logs blocked traffic in Python, but it does not drop packets at the operating-system firewall level.

## Objective

The objective of this project is to demonstrate how a basic personal firewall works by:

- Capturing live network packets
- Reading source IP, destination IP, protocol, and port
- Blocking traffic based on IP address or port rules
- Allowing all other traffic by default
- Saving rules in a JSON file
- Logging firewall events to a log file

## Tools Used

- Python
- Scapy
- JSON
- datetime
- threading

## Features

- CLI menu for easy control
- Add and remove blocked IP addresses
- Add and remove blocked TCP/UDP ports
- View current firewall rules
- Start and stop packet monitoring
- Automatically load rules from `rules.json`
- Save rule changes immediately
- Log all packet decisions in `firewall.log`
- Handles TCP and UDP traffic
- Works on Kali Linux and Windows with admin/root privileges

## Project Structure

```text
personal-firewall/
|-- firewall.py
|-- rules.json
|-- firewall.log
|-- README.md
```

## How to Run

### 1. Install Python

Make sure Python 3 is installed:

```bash
python --version
```

On some Linux systems, use:

```bash
python3 --version
```

### 2. Install Scapy

```bash
pip install scapy
```

On Kali Linux, you may need:

```bash
sudo pip install scapy
```

### 3. Run with Admin/Root Privileges

Packet sniffing requires elevated privileges.

On Kali Linux:

```bash
sudo python3 firewall.py
```

On Windows, open Command Prompt or PowerShell as Administrator:

```powershell
python firewall.py
```

Windows users may also need to install Npcap:

```text
https://npcap.com/
```

## Step-by-Step Execution Guide

1. Open a terminal in the `personal-firewall` folder.
2. Install Scapy with `pip install scapy`.
3. Run the app with admin/root privileges.
4. Choose option `5` to view current rules.
5. Choose option `1` to add a blocked IP address.
6. Choose option `3` to add a blocked port.
7. Choose option `6` to start firewall monitoring.
8. Generate normal TCP/UDP traffic by opening a website or running a DNS lookup.
9. Choose option `7` to stop firewall monitoring.
10. Open `firewall.log` to review allowed and blocked events.

## CLI Menu

```text
Personal Firewall Menu
======================
1. Add blocked IP
2. Remove blocked IP
3. Add blocked port
4. Remove blocked port
5. View current rules
6. Start firewall
7. Stop firewall
8. Exit
```

## Sample rules.json

```json
{
    "blocked_ips": [
        "192.168.1.100"
    ],
    "blocked_ports": [
        22,
        23
    ]
}
```

## Log Format

Each packet decision is saved in this format:

```text
[timestamp] ACTION Allowed - IP - Port
[timestamp] ACTION Blocked - IP - Port
```

Example:

```text
[2026-05-03 20:15:00] ACTION Allowed - 192.168.1.10 -> 8.8.8.8 - 53
[2026-05-03 20:15:05] ACTION Blocked - 192.168.1.100 -> 192.168.1.10 - 443
```

## Screenshots

### Running Firewall in Terminal

Add screenshot here:

```text
screenshots/running-firewall.png
```

### Blocking an IP

Add screenshot here:

```text
screenshots/blocking-ip.png
```

### Blocking a Port

Add screenshot here:

```text
screenshots/blocking-port.png
```

### Log File Output

Add screenshot here:

```text
screenshots/log-file-output.png
```

## Notes for Viva

- The program uses Scapy to sniff packets.
- Rules are stored in `rules.json`.
- The `process_packet()` function checks each packet against blocked IP and port rules.
- If a packet matches a rule, it is logged as `Blocked`.
- If a packet does not match any rule, it is logged as `Allowed`.
- The firewall allows all traffic by default.
- This project is for learning packet monitoring and firewall logic.

## Disclaimer

This project is intended for educational use only. It should not be used as a replacement for production firewall tools such as Windows Defender Firewall, Linux iptables, nftables, or ufw.
