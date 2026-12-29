import { calculateEntropy } from "./entropy.js";

export const ENTROPY_THRESHOLD = 3.5;

const plainConfigPattern =
    /^[ \t]*(?:export[ \t]+)?(\w*(?:api[_-]?key|password|token|secret)\w*)[ \t]*[:=][ \t]*([^\s'"{\[|>#$][^\s#]*)(?:[ \t]+#.*)?[ \t]*$/i;

export function isEnvironmentFile(filename) {
    return /^\.env(?:\.|$)/i.test(filename);
}

export function scanText(text, filename) {
    const findings = [];
    const lines = text.split(/\r\n|\n|\r/);
    const basename = String(filename).split(/[\\/]/).pop();
    const scanPlainConfig = isEnvironmentFile(basename) || /\.ya?ml$/i.test(basename);

    for (let index = 0; index < lines.length; index++) {
        const line = lines[index];
        const matchedSpans = [];

        const pattern =
            /\b(\w*(?:api[_-]?key|password|token|secret)\w*)["']?\s*[:=]\s*["']([^"']+)["']/gi;

        const matches = Array.from(line.matchAll(pattern));
        const plainMatch = scanPlainConfig && !matches.length ? line.match(plainConfigPattern) : null;
        if (plainMatch && !/^(?:true|false|null|~)$/i.test(plainMatch[2])) {
            matches.push(plainMatch);
        }

        for (const match of matches) {
            const value = match[2];
            if (match !== plainMatch) {
                const start = match.index + match[0].length - value.length - 1;
                matchedSpans.push({ start, end: start + value.length });
            }

            findings.push({
                file: filename,
                line: index + 1,
                type: match[1],
                method: "Regex",
                entropy: Number(
                    calculateEntropy(value).toFixed(2)
                ),
                value: "[REDACTED]"
            });
        }

        const stringPattern =
            /["']([A-Za-z0-9_-]{16,})["']/g;

        for (const match of line.matchAll(stringPattern)) {
            const value = match[1];
            const start = match.index + 1;
            const end = start + value.length;

            const alreadyDetected = matchedSpans.some(
                span => span.start === start &&
                        span.end === end
            );

            if (alreadyDetected) {
                continue;
            }

            const entropy = calculateEntropy(value);

            if (entropy >= ENTROPY_THRESHOLD) {
                findings.push({
                    file: filename,
                    line: index + 1,
                    type: "High-entropy string",
                    method: "Entropy",
                    entropy: Number(entropy.toFixed(2)),
                    value: "[REDACTED]"
                });
            }
        }
    }

    return findings;
}
