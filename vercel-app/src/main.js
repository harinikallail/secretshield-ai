import { renderSafeMarkdown } from "./reportRenderer.js";

import "./style.css";

import { isEnvironmentFile, scanText } from "./scanner.js";
import { classifyRisk } from "./riskClassifier.js";
import { normalizeCategory } from "./sanitizer.js";
import { demoFiles } from "./demo.js";

const getElement = id => document.getElementById(id);

const demoButton = getElement("demoButton");
const status = getElement("status");
const findingsBody = getElement("findingsBody");

let currentFindings = [];

function updateMetrics(filesScanned, findings) {
    const total = findings.length;

    const critical = findings.filter(
        item => item.risk === "Critical"
    ).length;

    const high = findings.filter(
        item => item.risk === "High"
    ).length;

    const medium = findings.filter(
        item => item.risk === "Medium"
    ).length;

    getElement("filesCount").textContent = filesScanned;
    getElement("findingsCount").textContent = total;
    getElement("criticalCount").textContent = critical;
    getElement("highCount").textContent = high;
    getElement("mediumCount").textContent = medium;

    const redacted = findings.filter(
        item => item.value === "[REDACTED]"
    ).length;

    getElement("redactedCount").textContent =
        total > 0
            ? `${Math.round(redacted / total * 100)}%`
            : "--";

    getElement("criticalBar").value =
        total > 0 ? critical / total * 100 : 0;

    getElement("highBar").value =
        total > 0 ? high / total * 100 : 0;

    getElement("mediumBar").value =
        total > 0 ? medium / total * 100 : 0;
}

function renderFindings(findings) {
    findingsBody.replaceChildren();

    if (findings.length === 0) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 7;
        cell.textContent =
            "No potential credentials detected.";

        row.appendChild(cell);
        findingsBody.appendChild(row);

        return;
    }

    for (const finding of findings) {
        const row = document.createElement("tr");

        const values = [
            finding.file,
            finding.line,
            normalizeCategory(finding),
            finding.method,
            finding.entropy.toFixed(2),
            finding.risk,
            "[REDACTED]"
        ];

        values.forEach((value, index) => {
            const cell = document.createElement("td");

            cell.textContent = String(value);

            if (index === 5) {
                cell.className =
                    `risk-${finding.risk.toLowerCase()}`;
            }

            if (index === 6) {
                cell.className = "redacted";
            }

            row.appendChild(cell);
        });

        findingsBody.appendChild(row);
    }
}

function runDemo() {
    currentFindings = [];

    for (const file of demoFiles) {
        const findings = scanText(
            file.content,
            file.name
        );

        for (const finding of findings) {
            currentFindings.push({
                ...finding,
                risk: classifyRisk(finding)
            });
        }
    }

    updateMetrics(
        demoFiles.length,
        currentFindings
    );

    renderFindings(currentFindings);

    status.textContent =
        `Demo completed. ${demoFiles.length} files scanned. ` +
        `${currentFindings.length} potential findings. ` +
        "All demo credentials are synthetic.";
}

demoButton.addEventListener("click", runDemo);

demoButton.disabled = false;

status.textContent =
    "Scanner ready. Try the sample demo.";

const fileInput = getElement("fileInput");
const scanButton = getElement("scanButton");

const MAX_FILES = 10;
const MAX_FILE_SIZE = 1024 * 1024;

const allowedExtensions = new Set([
    "py", "js", "ts", "json",
    "yaml", "yml", "txt", "html"
]);

fileInput.addEventListener("change", () => {
    const count = fileInput.files.length;

    currentFindings = [];
    updateMetrics(0, []);
    renderFindings([]);

    scanButton.disabled =
        count === 0 || count > MAX_FILES;

    if (count > MAX_FILES) {
        status.textContent =
            "Please select a maximum of 10 files.";
    } else if (count === 0) {
        status.textContent =
            "Choose files or try the sample demo.";
    } else {
        status.textContent =
            `${count} file(s) selected. Ready to scan.`;
    }
});

async function runFileScan() {
    const files = Array.from(fileInput.files);

    if (files.length === 0 || files.length > MAX_FILES) {
        status.textContent =
            "Please select between 1 and 10 files.";
        return;
    }

    scanButton.disabled = true;
    demoButton.disabled = true;
    fileInput.disabled = true;

    currentFindings = [];

    let scanned = 0;
    let skipped = 0;

    updateMetrics(0, []);
    renderFindings([]);

    status.textContent = "Scanning files locally...";

    try {
        for (const file of files) {
            const extension = file.name
                .split(".")
                .pop()
                .toLowerCase();

            if (
                (!allowedExtensions.has(extension) && !isEnvironmentFile(file.name)) ||
                file.size > MAX_FILE_SIZE
            ) {
                skipped++;
                continue;
            }

            try {
                const buffer = await file.arrayBuffer();

                const decoder = new TextDecoder(
                    "utf-8",
                    { fatal: true }
                );

                const text = decoder.decode(buffer);

                if (text.includes("\0")) {
                    skipped++;
                    continue;
                }

                const findings = scanText(
                    text,
                    file.name
                );

                for (const finding of findings) {
                    currentFindings.push({
                        ...finding,
                        risk: classifyRisk(finding)
                    });
                }

                scanned++;
            } catch {
                skipped++;
            }
        }

        updateMetrics(scanned, currentFindings);
        renderFindings(currentFindings);

        status.textContent =
            `Scan completed. ${scanned} file(s) scanned. ` +
            `${currentFindings.length} potential findings. ` +
            `${skipped} file(s) skipped. ` +
            "Files processed locally in your browser.";
    } finally {
        fileInput.value = "";
        fileInput.disabled = false;
        scanButton.disabled = true;
        demoButton.disabled = false;
    }
}

scanButton.addEventListener("click", runFileScan);

demoButton.addEventListener("click", () => {
    fileInput.value = "";
    scanButton.disabled = true;
});

import { generateCsv, downloadFile } from "./export.js";

const downloadCsv = getElement("downloadCsv");

function updateDownloadButton() {
    downloadCsv.disabled = currentFindings.length === 0;
}

const findingsObserver = new MutationObserver(
    updateDownloadButton
);

findingsObserver.observe(findingsBody, {
    childList: true
});

downloadCsv.addEventListener("click", () => {
    if (currentFindings.length === 0) {
        return;
    }

    const csv = generateCsv(currentFindings);

    downloadFile(
        csv,
        "secretshield_findings.csv",
        "text/csv;charset=utf-8"
    );
});

updateDownloadButton();

import { sanitizeFindings } from "./sanitizer.js";

const aiConsent = document.getElementById("aiConsent");
const accessPassword = document.getElementById("accessPassword");
const reportButton = document.getElementById("reportButton");
const reportOutput = document.getElementById("reportOutput");
const downloadReport = document.getElementById("downloadReport");
const advisorControls = getElement("advisorControls");
const advisorStatus = getElement("advisorStatus");

let currentReport = "";
let reportPending = false;
let scanVersion = 0;

async function checkAdvisorAvailability() {
    try {
        const response = await fetch("/api/report", { signal: AbortSignal.timeout(5000) });
        if (response.ok && (await response.json()).enabled === true) {
            advisorControls.hidden = false;
            advisorStatus.hidden = true;
            return;
        }
    } catch {
        // Local Vite previews can run with no report endpoint.
    }
    advisorStatus.textContent = "AI reports are unavailable. Scanning and CSV export still work.";
}

function updateAdvisorState() {
    const hasFindings = currentFindings.length > 0;

    aiConsent.disabled = !hasFindings || reportPending;

    reportButton.disabled =
        !hasFindings ||
        !aiConsent.checked ||
        !accessPassword.value.trim() ||
        reportPending;

    downloadReport.disabled =
        !currentReport || reportPending;
}

function resetAdvisor() {
    scanVersion++;
    currentReport = "";
    reportOutput.textContent = "";
    aiConsent.checked = false;
    updateAdvisorState();
}

const advisorObserver = new MutationObserver(resetAdvisor);

advisorObserver.observe(findingsBody, {
    childList: true,
    subtree: true
});

demoButton.addEventListener("click", resetAdvisor, true);
scanButton.addEventListener("click", resetAdvisor, true);
fileInput.addEventListener("change", resetAdvisor, true);

aiConsent.addEventListener("change", updateAdvisorState);
accessPassword.addEventListener("input", updateAdvisorState);

reportButton.addEventListener("click", async () => {
    if (
        advisorControls.hidden ||
        reportPending ||
        !currentFindings.length ||
        !aiConsent.checked ||
        !accessPassword.value.trim()
    ) {
        return;
    }

    const requestVersion = scanVersion;

    reportPending = true;
    currentReport = "";

    reportOutput.textContent =
        "Generating your AI security report...";

    reportButton.textContent = "Generating report...";
    updateAdvisorState();

    try {
        const payload = sanitizeFindings(currentFindings);

        const response = await fetch("/api/report", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "x-app-password": accessPassword.value
            },
            body: JSON.stringify(payload),
            signal: AbortSignal.timeout(30000)
        });

        if (requestVersion !== scanVersion) {
            return;
        }

        if (!response.ok) {
            const messages = {
                400: "Invalid security metadata.",
                401: "Incorrect access password.",
                429: "Too many requests. Try again later.",
                503: "AI reports are unavailable."
            };

            throw new Error(
                messages[response.status] ||
                "AI service temporarily unavailable."
            );
        }

        const result = await response.json();
        if (requestVersion !== scanVersion) {
            return;
        }

        if (
            typeof result.report !== "string" ||
            !result.report.trim()
        ) {
            throw new Error("AI returned an empty report.");
        }

        currentReport = result.report;
        reportOutput.innerHTML = renderSafeMarkdown(currentReport);

    } catch (error) {
        if (requestVersion === scanVersion) {
            reportOutput.textContent =
                error.name === "TimeoutError"
                    ? "Request timed out. Please try again."
                    : "Report generation failed. " +
                      error.message;
        }
    } finally {
        reportPending = false;

        reportButton.textContent =
            "Generate AI security report";

        updateAdvisorState();
    }
});

downloadReport.addEventListener("click", () => {
    if (!currentReport || reportPending) {
        return;
    }

    downloadFile(
        currentReport,
        "secretshield_security_report.md",
        "text/markdown;charset=utf-8"
    );
});

updateAdvisorState();
checkAdvisorAvailability();
