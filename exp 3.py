# Security Policy Governance Element Checker (Python IDLE)

REQUIRED_ELEMENTS = {
    "Scope": [
        "scope", "applies to", "covered systems", "all employees", "boundaries"
    ],
    "Roles and Responsibilities": [
        "roles and responsibilities", "role", "responsibilit", "accountable",
        "ciso", "security team", "owner"
    ],
    "Enforcement": [
        "enforcement", "disciplinary", "non-compliance", "violation",
        "penalty", "sanctions", "consequences"
    ],
    "Review Cycle": [
        "review cycle", "annual review", "reviewed annually", "periodic review",
        "update schedule", "review frequency", "every 12 months"
    ],
    "Approval Authority": [
        "approval authority", "approved by", "authorized by", "sign-off",
        "board approval", "policy owner", "signature"
    ],
}

def check_policy(text):
    lower_text = text.lower()
    present = []
    missing = []

    for element, keywords in REQUIRED_ELEMENTS.items():
        if any(kw in lower_text for kw in keywords):
            present.append(element)
        else:
            missing.append(element)

    return present, missing

# --- Main Program ---
print("Paste your draft policy text (end with an empty line):")
lines = []
while True:
    line = input()
    if line == "":
        break
    lines.append(line)

policy_text = "\n".join(lines)
present, missing = check_policy(policy_text)

print("\n--- Governance Check Report ---")
print(f"Present ({len(present)}/{len(REQUIRED_ELEMENTS)}):")
for item in present:
    print(f"  [OK]      {item}")

print(f"\nMissing ({len(missing)}/{len(REQUIRED_ELEMENTS)}):")
if missing:
    for item in missing:
        print(f"  [MISSING] {item}")
else:
    print("  None — all required governance elements are present.")
