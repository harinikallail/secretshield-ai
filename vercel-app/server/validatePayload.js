export const MAX_FINDINGS = 10000;

const categoryRisks = new Map([
    ["API key", "High"],
    ["Password", "High"],
    ["GitHub token", "Critical"],
    ["Database password", "Critical"],
    ["Access token", "High"],
    ["Client secret", "High"],
    ["High-entropy string", "Medium"],
    ["Other potential credential", "Medium"]
]);

function hasExactKeys(object, expected) {
    if (
        object === null ||
        typeof object !== "object" ||
        Array.isArray(object)
    ) {
        return false;
    }

    const keys = Object.keys(object);

    return keys.length === expected.length &&
        expected.every(key =>
            Object.hasOwn(object, key)
        );
}

export function validatePayload(payload) {
    if (!hasExactKeys(payload, [
        "total_findings",
        "findings"
    ])) {
        return false;
    }

    if (
        !Number.isSafeInteger(payload.total_findings) ||
        payload.total_findings < 1 ||
        payload.total_findings > MAX_FINDINGS
    ) {
        return false;
    }

    if (
        !Array.isArray(payload.findings) ||
        payload.findings.length < 1 ||
        payload.findings.length > categoryRisks.size
    ) {
        return false;
    }

    const seen = new Set();
    let total = 0;

    for (const finding of payload.findings) {
        if (!hasExactKeys(finding, [
            "category",
            "risk",
            "count"
        ])) {
            return false;
        }

        if (!categoryRisks.has(finding.category)) {
            return false;
        }

        if (
            categoryRisks.get(finding.category) !==
            finding.risk
        ) {
            return false;
        }

        if (
            !Number.isSafeInteger(finding.count) ||
            finding.count < 1 ||
            finding.count > MAX_FINDINGS
        ) {
            return false;
        }

        if (seen.has(finding.category)) {
            return false;
        }

        seen.add(finding.category);
        total += finding.count;
    }

    return total === payload.total_findings;
}
