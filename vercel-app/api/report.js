import Groq from "groq-sdk";
import {
    createHash,
    timingSafeEqual
} from "node:crypto";

import {
    validatePayload
} from "../server/validatePayload.js";

const MAX_BODY_SIZE = 4096;

function passwordsMatch(provided, expected) {
    if (
        typeof provided !== "string" ||
        typeof expected !== "string" ||
        provided.length > 256 ||
        expected.length === 0
    ) {
        return false;
    }

    const providedHash = createHash("sha256")
        .update(provided)
        .digest();

    const expectedHash = createHash("sha256")
        .update(expected)
        .digest();

    return timingSafeEqual(
        providedHash,
        expectedHash
    );
}

const SYSTEM_PROMPT = `
You are SecretShield AI, a cybersecurity education
and secure coding assistant.

Analyze sanitized credential detection findings.

Provide a report with these sections:

1. Executive Summary
2. Risk Assessment
3. Potential Consequences
4. Prioritized Remediation Steps
5. Secure Coding Best Practices

Use simple, beginner-friendly language.

Treat findings as potential security issues,
not confirmed credential exposures.

Explain that entropy detection can produce
false positives.

Recommend revoking and rotating credentials
if real credentials have been exposed.

Explain that adding a file to .gitignore does
not remove previously committed credentials.

Never request actual credentials or private
source code.

Do not invent filenames, credential values,
permissions or confirmed security incidents.
`;

export default async function handler(req, res) {
    res.setHeader("Cache-Control", "no-store");

    const expectedPassword = process.env.APP_PASSWORD;
    const apiKey = process.env.GROQ_API_KEY;
    const enabled = process.env.AI_REPORTS_ENABLED === "true" &&
        Boolean(apiKey && expectedPassword?.trim() && expectedPassword.length <= 256);

    if (req.method === "GET") {
        return res.status(200).json({ enabled });
    }

    if (req.method !== "POST") {
        res.setHeader("Allow", "GET, POST");

        return res.status(405).json({
            error: "Method not allowed."
        });
    }

    if (!enabled) {
        return res.status(503).json({
            error: "AI reports are unavailable."
        });
    }

    const providedPassword =
        req.headers["x-app-password"];

    if (!passwordsMatch(
        providedPassword,
        expectedPassword
    )) {
        return res.status(401).json({
            error: "Invalid access password."
        });
    }

    const contentType = req.headers["content-type"];

    if (
        typeof contentType !== "string" ||
        contentType.split(";")[0].trim().toLowerCase()
            !== "application/json"
    ) {
        return res.status(415).json({
            error: "JSON content required."
        });
    }

    let payload;

    try {
        const raw = typeof req.body === "string"
            ? req.body
            : JSON.stringify(req.body);

        if (typeof raw !== "string") {
            return res.status(400).json({
                error: "Invalid request body."
            });
        }

        if (
            Buffer.byteLength(raw, "utf8") >
            MAX_BODY_SIZE
        ) {
            return res.status(413).json({
                error: "Request too large."
            });
        }

        payload = JSON.parse(raw);

    } catch {
        return res.status(400).json({
            error: "Invalid JSON payload."
        });
    }

    if (!validatePayload(payload)) {
        return res.status(400).json({
            error: "Invalid security metadata."
        });
    }

    try {
        const client = new Groq({
            apiKey,
            timeout: 20000,
            maxRetries: 0
        });

        const completion =
            await client.chat.completions.create({
                model: "openai/gpt-oss-20b",
                temperature: 0.3,
                max_completion_tokens: 2000,
                messages: [
                    {
                        role: "system",
                        content: SYSTEM_PROMPT
                    },
                    {
                        role: "user",
                        content: JSON.stringify(payload)
                    }
                ]
            });

        const report =
            completion.choices?.[0]?.message?.content;

        if (
            typeof report !== "string" ||
            !report.trim()
        ) {
            return res.status(502).json({
                error: "AI returned an empty report."
            });
        }

        return res.status(200).json({
            report: report.trim()
        });

    } catch {
        return res.status(502).json({
            error: "AI service temporarily unavailable."
        });
    }
}
