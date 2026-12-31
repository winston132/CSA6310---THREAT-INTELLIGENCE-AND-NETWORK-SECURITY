# Simple Phishing URL Detector (Python IDLE)

import re
import ipaddress
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure", "account", "bank",
    "password", "signin", "confirm", "urgent", "free", "bonus", "paypal"
]

def check_phishing_url(url):
    # Add scheme if user omits it so urlparse parses the host properly
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    host = parsed.hostname or ""
    full_lower = url.lower()
    score = 0
    flags = []

    # 1. IP-based domain
    try:
        ipaddress.ip_address(host)
        score += 3
        flags.append("Uses raw IP address instead of a domain name")
    except ValueError:
        pass

    # 2. Excessive subdomains (e.g., a.b.c.d.example.com)
    parts = host.split(".")
    if len(parts) > 3:
        score += 2
        flags.append(f"Excessive subdomains ({len(parts) - 2} found)")

    # 3. Suspicious keywords
    found_kw = [kw for kw in SUSPICIOUS_KEYWORDS if kw in full_lower]
    if found_kw:
        score += min(len(found_kw), 3)
        flags.append(f"Suspicious keywords found: {', '.join(found_kw)}")

    # 4. Missing HTTPS
    if parsed.scheme != "https":
        score += 1
        flags.append("Does not use HTTPS encryption")

    # 5. '@' symbol used to disguise real destination
    if "@" in url:
        score += 3
        flags.append("Contains '@' symbol (URL obfuscation trick)")

    # 6. Long URL or too many hyphens in domain
    if len(url) > 75:
        score += 1
        flags.append(f"Unusually long URL ({len(url)} characters)")
    if host.count("-") >= 2:
        score += 1
        flags.append("Multiple hyphens in domain name")

    # Final verdict
    if score >= 5:
        verdict = "HIGH RISK — Likely Phishing"
    elif score >= 2:
        verdict = "SUSPICIOUS — Inspect Carefully"
    else:
        verdict = "LOW RISK — Likely Safe"

    return verdict, score, flags

# --- Main Program ---
user_url = input("Enter URL to check: ").strip()
verdict, score, flags = check_phishing_url(user_url)

print("\n--- Phishing Check Report ---")
print(f"Verdict    : {verdict}")
print(f"Risk Score : {score}")
if flags:
    print("Indicators :")
    for f in flags:
        print(f"  - {f}")
else:
    print("Indicators : None detected")
