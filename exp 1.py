# Threat Intelligence Application Area Identifier (Python IDLE)

SCENARIOS = {
    "Banking & Finance Fraud Prevention": [
        "bank", "payment", "atm", "upi", "card", "loan", "transaction",
        "account", "finance", "phishing", "swift", "wallet"
    ],
    "Healthcare Data Protection": [
        "hospital", "patient", "ehr", "his", "pacs", "medical", "clinic",
        "pharmacy", "infusion", "iomt", "health", "diagnosis"
    ],
    "E-Commerce Fraud Prevention": [
        "shop", "store", "order", "checkout", "cart", "coupon", "refund",
        "delivery", "customer", "ecommerce", "e-commerce", "marketplace"
    ],
    "Critical Infrastructure / OT Security": [
        "power", "grid", "scada", "water", "plant", "utility", "energy",
        "transport", "port", "substation", "telecom", "ics"
    ],
    "Cloud & SaaS Account Security": [
        "cloud", "aws", "azure", "api", "saas", "login", "token",
        "server", "database", "container", "portal", "devops"
    ],
}

def identify_ti_area(scenario):
    text = scenario.lower()
    scores = {
        area: sum(1 for kw in keywords if kw in text)
        for area, keywords in SCENARIOS.items()
    }
    best_area = max(scores, key=scores.get)
    if scores[best_area] == 0:
        return "General Enterprise Threat Monitoring", 0
    return best_area, scores[best_area]

# --- Main Program ---
scenario = input("Enter a short business scenario: ")
area, hits = identify_ti_area(scenario)

print("\n--- Result ---")
print(f"Recommended TI Application Area: {area}")
print(f"Matched Context Keywords: {hits}")
