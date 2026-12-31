# Strategic / Tactical / Operational TI Report Classifier (Python IDLE)

KEYWORDS = {
    "Strategic": [
        "board", "executive", "ciso", "ceo", "director", "management",
        "budget", "risk", "trend", "geopolitical", "sector", "industry",
        "policy", "investment", "long-term", "quarterly", "annual", "briefing"
    ],
    "Tactical": [
        "architect", "manager", "defender", "blue team", "detection engineer",
        "ttp", "ttps", "mitre", "att&ck", "technique", "tactic", "procedure",
        "playbook", "campaign", "kill chain", "lateral", "phishing method",
        "malware family", "detection rule", "sigma", "yara"
    ],
    "Operational": [
        "soc", "analyst", "incident response", "responder", "firewall",
        "network admin", "siem", "ioc", "ip", "domain", "hash", "url",
        "blocklist", "indicator", "alert", "active attack", "real-time",
        "immediate", "cve", "patch", "containment", "exploit"
    ],
}

def classify_ti_report(description, audience):
    text = f"{description} {audience}".lower()
    scores = {}
    matched = {}

    for level, words in KEYWORDS.items():
        hits = [w for w in words if w in text]
        scores[level] = len(hits)
        matched[level] = hits

    best_level = max(scores, key=scores.get)
    if scores[best_level] == 0:
        return "Unclassified (add more context)", scores, matched
    return best_level, scores, matched

# --- Main Program ---
desc = input("Enter report description: ")
audience = input("Enter intended audience: ")

level, scores, matched = classify_ti_report(desc, audience)

print("\n--- Classification Result ---")
print(f"TI Report Type: {level}")
print("Keyword Scores:", scores)
if level in matched and matched[level]:
    print("Matched Terms :", ", ".join(matched[level]))
