import { normalizeCategory } from "./sanitizer.js";
import { classifyRisk } from "./riskClassifier.js";

export function escapeCsvCell(value) {
    let text = String(value ?? "");

    if (
        /^\s*[=+\-@]/.test(text) ||
        /^[\t\r\n]/.test(text)
    ) {
        text = "'" + text;
    }

    return '"' + text.replace(/"/g, '""') + '"';
}

export function generateCsv(findings) {
    const headers = [
        "File",
        "Line",
        "Category",
        "Method",
        "Entropy",
        "Risk",
        "Value"
    ];

    const rows = [headers];

    for (const finding of findings) {
        rows.push([
            finding.file,
            finding.line,
            normalizeCategory(finding),
            finding.method,
            finding.entropy.toFixed(2),
            classifyRisk(finding),
            "[REDACTED]"
        ]);
    }

    return rows
        .map(row => row.map(escapeCsvCell).join(","))
        .join("\r\n");
}

export function downloadFile(content, filename, mimeType) {
    const blob = new Blob([content], {
        type: mimeType
    });

    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");

    link.href = url;
    link.download = filename;

    document.body.appendChild(link);
    link.click();
    link.remove();

    setTimeout(() => URL.revokeObjectURL(url), 1000);
}
