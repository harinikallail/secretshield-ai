export function classifyRisk(finding) {
    const type = finding.type
        .toLowerCase()
        .replace(/[_-]/g, "");

    if (finding.method === "Entropy") {
        return "Medium";
    }

    if (
        type.includes("githubtoken") ||
        type.includes("databasepassword")
    ) {
        return "Critical";
    }

    if (
        type.includes("apikey") ||
        type.includes("password") ||
        type.includes("token") ||
        type.includes("secret")
    ) {
        return "High";
    }

    return "Medium";
}
