# Simple TCP Port Scanner for Basic Vulnerability Assessment (Python IDLE)
# Use only on hosts you own or have explicit permission to scan (e.g., 127.0.0.1)

import socket

COMMON_SERVICES = {
    21: "FTP (unencrypted)",
    22: "SSH",
    23: "Telnet (insecure)",
    25: "SMTP",
    53: "DNS",
    80: "HTTP (unencrypted)",
    110: "POP3",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    8080: "HTTP-Alt",
}

def scan_ports(target, start_port, end_port, timeout=0.5):
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        print("Error: Could not resolve hostname.")
        return

    print(f"\nScanning {target} ({ip}) from port {start_port} to {end_port}...\n")
    open_ports = []

    for port in range(start_port, end_port + 1):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                service = COMMON_SERVICES.get(port, "Unknown")
                print(f"[OPEN] Port {port:<5} -> {service}")
                open_ports.append((port, service))

    print("\n--- Summary ---")
    print(f"Total open ports found: {len(open_ports)}")
    if not open_ports:
        print("No open ports detected in the selected range.")

# --- Main Program ---
target_host = input("Enter target host (e.g., 127.0.0.1): ").strip()
start = int(input("Start port (e.g., 20): "))
end = int(input("End port (e.g., 1024): "))

scan_ports(target_host, start, end)
