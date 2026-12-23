import json
from pathlib import Path
from dotenv import dotenv_values
from groq import Groq

from scanner import scan_project
from sanitizer import sanitize_findings


SYSTEM_PROMPT = """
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

Treat all findings as potential security issues,
not confirmed credential exposures.

Explain that entropy detection can produce
false positives.

Recommend revoking and rotating credentials
if real credentials have been exposed.

Never request actual credentials or private
source code.

Do not invent filenames, credential values,
permissions, or confirmed security incidents.
"""


def generate_security_report(findings):
    safe_data = sanitize_findings(findings)

    if not safe_data["total_findings"]:
        return "No potential secrets detected. This does not guarantee security."

    env_path = Path(__file__).resolve().parent / ".env"
    api_key = dotenv_values(env_path).get("GROQ_API_KEY")

    if not api_key:
        return "Groq API key is not configured."

    client = Groq(api_key=api_key)

    user_prompt = (
        "Analyze the following sanitized security findings:\n"
        + json.dumps(safe_data, indent=2)
    )

    response = client.chat.completions.create(
        model="openai/gpt-oss-20b",
        messages=[
            {
                "role": "system",
                "content": SYSTEM_PROMPT
            },
            {
                "role": "user",
                "content": user_prompt
            }
        ],
        temperature=0.3,
        max_completion_tokens=2000
    )

    return response.choices[0].message.content


if __name__ == "__main__":
    files, findings = scan_project(".")

    print("SecretShield AI - Security Advisor")
    print("-" * 40)
    print(f"Files scanned: {len(files)}")
    print(f"Potential secrets: {len(findings)}")
    print("\nGenerating AI security report...\n")

    try:
        report = generate_security_report(findings)
        print(report)
    except Exception as error:
        print(f"AI request failed: {type(error).__name__}")
