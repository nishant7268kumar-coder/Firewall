"""
Personal Firewall - CLI Based Educational Firewall

This tool monitors TCP and UDP packets with Scapy, compares them against
blocked IP and port rules, and logs whether each packet is allowed or blocked.

Note: This project is designed for learning. It detects and logs blocked
traffic, but it does not drop packets at the operating-system firewall level.
"""

import json
import os
import threading
import time
from datetime import datetime

try:
    from scapy.all import IP, TCP, UDP, sniff, conf
    if os.name == 'nt':
        conf.use_pcap = False
except ImportError:
    print("Error: Scapy is not installed.")
    print("Install it with: pip install scapy")
    raise SystemExit(1)


RULES_FILE = "rules.json"
LOG_FILE = "firewall.log"


def get_default_rules():
    """Return a fresh copy of the default rules."""
    return {
        "blocked_ips": [],
        "blocked_ports": [],
    }


rules = get_default_rules()
rules_lock = threading.Lock()

firewall_thread = None
stop_firewall_event = threading.Event()


def load_rules():
    """Load firewall rules from rules.json, or create defaults if missing."""
    if not os.path.exists(RULES_FILE):
        default_rules = get_default_rules()
        save_rules(default_rules)
        return default_rules

    try:
        with open(RULES_FILE, "r", encoding="utf-8") as file:
            loaded_rules = json.load(file)

        loaded_rules.setdefault("blocked_ips", [])
        loaded_rules.setdefault("blocked_ports", [])

        loaded_rules["blocked_ips"] = [
            str(ip).strip()
            for ip in loaded_rules["blocked_ips"]
            if str(ip).strip()
        ]
        loaded_rules["blocked_ports"] = [
            int(port)
            for port in loaded_rules["blocked_ports"]
            if is_valid_port(str(port))
        ]

        return loaded_rules
    except (json.JSONDecodeError, OSError, ValueError) as error:
        print(f"Could not load rules.json: {error}")
        print("Using empty default rules for this session.")
        return get_default_rules()


def save_rules(current_rules=None):
    """Save firewall rules to rules.json."""
    data = current_rules if current_rules is not None else rules

    try:
        with open(RULES_FILE, "w", encoding="utf-8") as file:
            json.dump(data, file, indent=4)
    except OSError as error:
        print(f"Could not save rules: {error}")


def log_event(action, ip_address, port):
    """Write firewall activity to firewall.log."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    port_text = port if port is not None else "N/A"
    log_line = f"[{timestamp}] ACTION {action} - {ip_address} - {port_text}\n"

    try:
        with open(LOG_FILE, "a", encoding="utf-8") as file:
            file.write(log_line)
    except OSError as error:
        print(f"Could not write to log file: {error}")


def is_valid_port(port_text):
    """Return True when a value is a valid TCP/UDP port number."""
    try:
        port = int(port_text)
        return 1 <= port <= 65535
    except ValueError:
        return False


def get_packet_details(packet):
    """Extract IP, protocol, and port details from a packet."""
    if not packet.haslayer(IP):
        return None

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst
    protocol = "OTHER"
    source_port = None
    destination_port = None

    if packet.haslayer(TCP):
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport
    elif packet.haslayer(UDP):
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    return {
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
    }


def process_packet(packet):
    """Check a captured packet against firewall rules and log the result."""
    details = get_packet_details(packet)

    if details is None:
        return

    with rules_lock:
        blocked_ips = set(rules["blocked_ips"])
        blocked_ports = set(rules["blocked_ports"])

    source_ip = details["source_ip"]
    destination_ip = details["destination_ip"]
    source_port = details["source_port"]
    destination_port = details["destination_port"]

    ip_is_blocked = source_ip in blocked_ips or destination_ip in blocked_ips
    port_is_blocked = (
        source_port in blocked_ports or destination_port in blocked_ports
    )

    action = "Blocked" if ip_is_blocked or port_is_blocked else "Allowed"
    display_ip = f"{source_ip} -> {destination_ip}"
    display_port = destination_port if destination_port is not None else source_port

    print(
        f"{action}: {details['protocol']} "
        f"{display_ip} Port: {display_port if display_port else 'N/A'}"
    )
    log_event(action, display_ip, display_port)


def sniff_packets():
    """Run packet sniffing until the stop event is set."""
    print("Firewall started. Monitoring TCP and UDP packets...")
    print("Leave this running, or choose Stop Firewall from another menu cycle.")

    while not stop_firewall_event.is_set():
        try:
            kwargs = {
                "prn": process_packet,
                "store": False,
                "timeout": 1,
                "filter": "tcp or udp"
            }
            if os.name == 'nt':
                from scapy.all import conf
                kwargs["L2socket"] = conf.L3socket
            sniff(**kwargs)
        except PermissionError:
            print("Permission denied. Run this program as administrator/root.")
            stop_firewall_event.set()
        except OSError as error:
            print(f"Packet capture error: {error}")
            print("On Windows, install Npcap and run as administrator.")
            stop_firewall_event.set()

    print("Firewall stopped.")


def start_firewall():
    """Start firewall monitoring in a background thread."""
    global firewall_thread

    if firewall_thread is not None and firewall_thread.is_alive():
        print("Firewall is already running.")
        return

    stop_firewall_event.clear()
    firewall_thread = threading.Thread(target=sniff_packets, daemon=True)
    firewall_thread.start()


def stop_firewall():
    """Stop firewall monitoring."""
    if firewall_thread is None or not firewall_thread.is_alive():
        print("Firewall is not running.")
        return

    stop_firewall_event.set()
    firewall_thread.join(timeout=3)
    print("Stop request sent.")


def add_blocked_ip():
    """Add an IP address to the block list."""
    ip_address = input("Enter IP address to block: ").strip()

    if not ip_address:
        print("IP address cannot be empty.")
        return

    with rules_lock:
        if ip_address in rules["blocked_ips"]:
            print("This IP address is already blocked.")
            return

        rules["blocked_ips"].append(ip_address)
        save_rules(rules)

    print(f"Blocked IP added: {ip_address}")


def remove_blocked_ip():
    """Remove an IP address from the block list."""
    ip_address = input("Enter IP address to remove: ").strip()

    with rules_lock:
        if ip_address not in rules["blocked_ips"]:
            print("This IP address is not in the block list.")
            return

        rules["blocked_ips"].remove(ip_address)
        save_rules(rules)

    print(f"Blocked IP removed: {ip_address}")


def add_blocked_port():
    """Add a TCP/UDP port to the block list."""
    port_text = input("Enter port number to block: ").strip()

    if not is_valid_port(port_text):
        print("Invalid port. Enter a number from 1 to 65535.")
        return

    port = int(port_text)

    with rules_lock:
        if port in rules["blocked_ports"]:
            print("This port is already blocked.")
            return

        rules["blocked_ports"].append(port)
        rules["blocked_ports"].sort()
        save_rules(rules)

    print(f"Blocked port added: {port}")


def remove_blocked_port():
    """Remove a TCP/UDP port from the block list."""
    port_text = input("Enter port number to remove: ").strip()

    if not is_valid_port(port_text):
        print("Invalid port. Enter a number from 1 to 65535.")
        return

    port = int(port_text)

    with rules_lock:
        if port not in rules["blocked_ports"]:
            print("This port is not in the block list.")
            return

        rules["blocked_ports"].remove(port)
        save_rules(rules)

    print(f"Blocked port removed: {port}")


def view_rules():
    """Display current firewall rules."""
    with rules_lock:
        blocked_ips = rules["blocked_ips"][:]
        blocked_ports = rules["blocked_ports"][:]

    print("\nCurrent Firewall Rules")
    print("----------------------")
    print("Blocked IPs:")
    if blocked_ips:
        for ip_address in blocked_ips:
            print(f"  - {ip_address}")
    else:
        print("  No blocked IPs")

    print("Blocked Ports:")
    if blocked_ports:
        for port in blocked_ports:
            print(f"  - {port}")
    else:
        print("  No blocked ports")
    print()


def show_menu():
    """Display the CLI menu."""
    print("\nPersonal Firewall Menu")
    print("======================")
    print("1. Add blocked IP")
    print("2. Remove blocked IP")
    print("3. Add blocked port")
    print("4. Remove blocked port")
    print("5. View current rules")
    print("6. Start firewall")
    print("7. Stop firewall")
    print("8. Exit")


def main():
    """Main CLI loop."""
    global rules

    rules = load_rules()
    open(LOG_FILE, "a", encoding="utf-8").close()

    print("Personal Firewall CLI")
    print("Educational packet monitor using Scapy.")

    while True:
        show_menu()
        choice = input("Choose an option (1-8): ").strip()

        if choice == "1":
            add_blocked_ip()
        elif choice == "2":
            remove_blocked_ip()
        elif choice == "3":
            add_blocked_port()
        elif choice == "4":
            remove_blocked_port()
        elif choice == "5":
            view_rules()
        elif choice == "6":
            start_firewall()
        elif choice == "7":
            stop_firewall()
        elif choice == "8":
            stop_firewall()
            print("Goodbye.")
            break
        else:
            print("Invalid option. Please choose a number from 1 to 8.")

        time.sleep(0.2)


if __name__ == "__main__":
    main()
