import json
from collections import Counter
from risk_classifier import classify_risk


def normalize_category(finding):
    credential_type = finding["type"].lower()

    if finding["method"] == "Entropy":
        return "High-entropy string"

    if "database_password" in credential_type:
        return "Database password"

    if "github_token" in credential_type:
        return "GitHub token"

    if "password" in credential_type:
        return "Password"

    if "apikey" in credential_type or "api_key" in credential_type:
        return "API key"

    if "token" in credential_type:
        return "Access token"

    if "secret" in credential_type:
        return "Client secret"

    return "Other potential credential"


def sanitize_findings(findings):
    counts = Counter()

    for finding in findings:
        category = normalize_category(finding)
        risk = classify_risk(finding)

        counts[(category, risk)] += 1

    sanitized = []

    for (category, risk), count in counts.items():
        sanitized.append({
            "category": category,
            "risk": risk,
            "count": count
        })

    return {
        "total_findings": len(findings),
        "findings": sanitized
    }


if __name__ == "__main__":
    from scanner import scan_project

    files, findings = scan_project(".")
    safe_data = sanitize_findings(findings)

    print("SecretShield AI - Sanitized Data")
    print("-" * 40)
    print(json.dumps(safe_data, indent=4))
