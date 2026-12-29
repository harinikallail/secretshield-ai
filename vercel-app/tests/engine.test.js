import test from "node:test";
import assert from "node:assert/strict";

import { calculateEntropy } from "../src/entropy.js";
import { scanText } from "../src/scanner.js";
import { classifyRisk } from "../src/riskClassifier.js";
import { sanitizeFindings } from "../src/sanitizer.js";
import reportHandler from "../api/report.js";

const sampleValue = "fake credential for testing";
const entropySample = "Ab3D" + "e5Gh" + "7Jk9" + "Mn2P";

function assignment(name, value = sampleValue) {
    return name + " = " + JSON.stringify(value);
}

test("Empty string has zero entropy", () => {
    assert.equal(calculateEntropy(""), 0);
});

test("Repeated characters have zero entropy", () => {
    assert.equal(calculateEntropy("aaaa"), 0);
});

test("Two equally frequent characters have entropy one", () => {
    assert.equal(calculateEntropy("abab"), 1);
});

test("Unpredictable synthetic string has high entropy", () => {
    assert.equal(calculateEntropy(entropySample), 4);
});

test("Scanner detects hardcoded API key", () => {
    const findings = scanText(
        assignment("api_key"),
        "sample.py"
    );

    assert.equal(findings.length, 1);
    assert.equal(findings[0].method, "Regex");
});

test("Scanner detects camelCase API key", () => {
    const findings = scanText(
        assignment("apiKey"),
        "sample.js"
    );

    assert.equal(findings.length, 1);
});

test("Scanner detects high-entropy string", () => {
    const findings = scanText(
        assignment("message", entropySample),
        "sample.js"
    );

    assert.equal(findings.length, 1);
    assert.equal(findings[0].method, "Entropy");
});

test("Scanner avoids duplicate findings", () => {
    const findings = scanText(
        assignment("api_key", entropySample),
        "sample.py"
    );

    assert.equal(findings.length, 1);
});

test("Scanner ignores environment variable reference", () => {
    const findings = scanText(
        "const apiKey = process.env.API_KEY;",
        "sample.js"
    );

    assert.equal(findings.length, 0);
});

test("Scanner detects unquoted environment and YAML values", () => {
    for (const [filename, setting] of [
        [".env.local", "export API_KEY = "],
        ["config.yaml", "  database_password: "]
    ]) {
        const findings = scanText(setting + "example # fixture", filename);
        assert.equal(findings.length, 1);
        assert.equal(findings[0].value, "[REDACTED]");
        assert.deepEqual(scanText(setting + "$APP_VALUE", filename), []);
    }
});

test("Scanner ignores ordinary application name", () => {
    const findings = scanText(
        'const appName = "SecretShield";',
        "sample.js"
    );

    assert.equal(findings.length, 0);
});

test("Scanner redacts credential values", () => {
    const findings = scanText(
        assignment("password"),
        "sample.py"
    );

    assert.equal(findings.length, 1);
    assert.equal(findings[0].value, "[REDACTED]");
    assert.ok(
        !JSON.stringify(findings).includes(sampleValue)
    );
});

test("Scanner reports correct line number", () => {
    const findings = scanText(
        ["name = demo", assignment("password")].join("\n"),
        "sample.py"
    );

    assert.equal(findings[0].line, 2);
});

test("GitHub token is classified as Critical", () => {
    assert.equal(
        classifyRisk({
            type: "github_token",
            method: "Regex"
        }),
        "Critical"
    );
});

test("Database password is classified as Critical", () => {
    assert.equal(
        classifyRisk({
            type: "database_password",
            method: "Regex"
        }),
        "Critical"
    );
});

test("API key is classified as High", () => {
    assert.equal(
        classifyRisk({
            type: "apiKey",
            method: "Regex"
        }),
        "High"
    );
});

test("Entropy finding is classified as Medium", () => {
    assert.equal(
        classifyRisk({
            type: "High-entropy string",
            method: "Entropy"
        }),
        "Medium"
    );
});

test("Sanitizer groups similar findings", () => {
    const findings = scanText(
        [assignment("api_key"), assignment("apiKey")].join("\n"),
        "sample.js"
    );

    assert.deepEqual(sanitizeFindings(findings), {
        total_findings: 2,
        findings: [
            {
                category: "API key",
                risk: "High",
                count: 2
            }
        ]
    });
});

test("Sanitizer excludes private information", () => {
    const findings = scanText(
        assignment("company_api_key"),
        "private_config.js"
    );

    const sanitized = sanitizeFindings(findings);

    assert.deepEqual(sanitized, {
        total_findings: 1,
        findings: [
            {
                category: "API key",
                risk: "High",
                count: 1
            }
        ]
    });
});

test("Sanitizer ignores unexpected input fields", () => {
    const sanitized = sanitizeFindings([
        {
            type: "api_key",
            method: "Regex",
            file: "private.js",
            line: 10,
            value: sampleValue,
            risk: "Critical",
            extra: "private information"
        }
    ]);

    assert.deepEqual(sanitized, {
        total_findings: 1,
        findings: [
            {
                category: "API key",
                risk: "High",
                count: 1
            }
        ]
    });
});

test("Sanitizer handles empty findings", () => {
    assert.deepEqual(sanitizeFindings([]), {
        total_findings: 0,
        findings: []
    });
});

test("Report requests require an explicit opt-in and valid metadata", async t => {
    const settings = {
        AI_REPORTS_ENABLED: "true",
        APP_PASSWORD: sampleValue,
        GROQ_API_KEY: sampleValue
    };
    const previous = Object.keys(settings).map(key => [key, process.env[key]]);
    t.after(() => {
        for (const [key, value] of previous) {
            if (value === undefined) {
                delete process.env[key];
            } else {
                process.env[key] = value;
            }
        }
    });

    delete process.env.AI_REPORTS_ENABLED;
    process.env.APP_PASSWORD = sampleValue;
    process.env.GROQ_API_KEY = sampleValue;

    const request = {
        method: "POST",
        headers: {
            "content-type": "application/json",
            "x-app-password": sampleValue
        },
        body: {}
    };
    const response = {
        setHeader() {},
        status(code) {
            this.statusCode = code;
            return this;
        },
        json(body) {
            return { code: this.statusCode, body };
        }
    };
    const getStatus = () => reportHandler({ method: "GET" }, response);
    assert.deepEqual(await getStatus(), { code: 200, body: { enabled: false } });
    assert.equal((await reportHandler(request, response)).code, 503);

    Object.assign(process.env, settings);
    assert.deepEqual(await getStatus(), { code: 200, body: { enabled: true } });
    assert.equal((await reportHandler(request, response)).code, 400);
});
