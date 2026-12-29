import { classifyRisk } from "./riskClassifier.js";

export function normalizeCategory(finding) {
    const type = finding.type
        .toLowerCase()
        .replace(/[_-]/g, "");

    if (finding.method === "Entropy") {
        return "High-entropy string";
    }

    if (type.includes("databasepassword")) {
        return "Database password";
    }

    if (type.includes("githubtoken")) {
        return "GitHub token";
    }

    if (type.includes("password")) {
        return "Password";
    }

    if (type.includes("apikey")) {
        return "API key";
    }

    if (type.includes("token")) {
        return "Access token";
    }

    if (type.includes("secret")) {
        return "Client secret";
    }

    return "Other potential credential";
}

export function sanitizeFindings(findings) {
    const counts = new Map();

    for (const finding of findings) {
        const category = normalizeCategory(finding);
        const risk = classifyRisk(finding);
        const key = `${category}|${risk}`;

        if (!counts.has(key)) {
            counts.set(key, {
                category,
                risk,
                count: 0
            });
        }

        counts.get(key).count += 1;
    }

    return {
        total_findings: findings.length,
        findings: Array.from(counts.values())
    };
}
