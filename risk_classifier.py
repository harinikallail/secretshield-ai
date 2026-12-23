def classify_risk(finding):
    credential_type = finding["type"].lower()
    method = finding["method"]

    if method == "Entropy":
        return "Medium"

    if (
        "database_password" in credential_type
        or "github_token" in credential_type
    ):
        return "Critical"

    if method == "Regex":
        return "High"

    return "Medium"


if __name__ == "__main__":
    from scanner import scan_project

    files, findings = scan_project(".")

    risk_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0
    }

    print("SecretShield AI - Risk Classification")
    print("-" * 40)

    for finding in findings:
        risk = classify_risk(finding)
        risk_counts[risk] += 1

        print(f"File: {finding['file']}")
        print(f"Line: {finding['line']}")
        print(f"Type: {finding['type']}")
        print(f"Risk: {risk}")
        print("Value: [REDACTED]")
        print("-" * 40)

    print("Risk Summary")

    for risk, count in risk_counts.items():
        print(f"{risk}: {count}")

    print(f"Total findings: {len(findings)}")
