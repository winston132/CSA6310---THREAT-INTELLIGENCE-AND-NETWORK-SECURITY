# Network Segmentation & Lateral Movement Block Demo (Python IDLE)

# Security zones (trust level shown for clarity)
ZONES = {
    "Guest_WiFi": "Low Trust",
    "DMZ": "Semi-Trusted",
    "Admin_LAN": "Medium Trust",
    "Clinical_HIS": "High Trust (Sensitive)",
    "IoMT_Devices": "Critical (Sensitive)",
}

# Explicit allow-list access policy: (source_zone, dest_zone): allowed_ports
ACCESS_POLICY = {
    ("Guest_WiFi", "Internet"): {80, 443},
    ("DMZ", "Clinical_HIS"): {443},                # Portal API only
    ("Admin_LAN", "DMZ"): {443, 22},               # Portal administration
    ("Admin_LAN", "Clinical_HIS"): {443},          # HIS web client only
    ("Clinical_HIS", "IoMT_Devices"): {104, 443},  # DICOM / telemetry only
}

def check_traffic(src_zone, dst_zone, port):
    allowed_ports = ACCESS_POLICY.get((src_zone, dst_zone), set())
    if port in allowed_ports:
        return "ALLOWED", f"Permitted by policy ({src_zone} -> {dst_zone} on port {port})"
    return "BLOCKED", f"Denied by segmentation ACL ({src_zone} -> {dst_zone} on port {port})"

# Simulated traffic attempts (legitimate + lateral movement from compromised zones)
TRAFFIC_LOG = [
    ("Guest_WiFi", "Internet", 443, "Guest browsing HTTPS"),
    ("Guest_WiFi", "Clinical_HIS", 445, "Attacker SMB lateral scan from Guest Wi-Fi"),
    ("Guest_WiFi", "IoMT_Devices", 22, "Attacker SSH probe to infusion pump"),
    ("DMZ", "Clinical_HIS", 443, "Legitimate patient portal API request"),
    ("DMZ", "Clinical_HIS", 3389, "Attacker RDP lateral pivot from portal server"),
    ("Admin_LAN", "Clinical_HIS", 445, "Ransomware SMB spread from phished billing PC"),
    ("Clinical_HIS", "IoMT_Devices", 104, "Legitimate radiology DICOM transfer"),
]

# --- Run Simulation ---
print("=== NETWORK SEGMENTATION POLICY SIMULATION ===\n")
blocked_count = 0

for src, dst, port, description in TRAFFIC_LOG:
    action, reason = check_traffic(src, dst, port)
    if action == "BLOCKED":
        blocked_count += 1
    print(f"[{action:<7}] {description}")
    print(f"          {reason}\n")

print("--- Summary ---")
print(f"Total connection attempts: {len(TRAFFIC_LOG)}")
print(f"Allowed legitimate flows : {len(TRAFFIC_LOG) - blocked_count}")
print(f"Blocked lateral attempts : {blocked_count}")
