# SecretShield AI

### GenAI-Powered Secret Detection and Secure Coding Assistant

SecretShield AI is an educational cybersecurity and DevSecOps
application that detects potential hardcoded credentials,
identifies historical credential exposure in Git repositories,
and generates AI-powered remediation recommendations.
## 🚀 Live Demo

[![Live Demo](https://img.shields.io/badge/Launch-SecretShield%20AI-2563eb?style=for-the-badge&logo=vercel)](https://secretshield-ai.vercel.app)

**[Try SecretShield AI Live →](https://secretshield-ai.vercel.app)**

Explore the application directly in your browser.

- Run a sample security scan
- Detect potential credential exposures
- Visualize security risk levels
- Download redacted CSV findings
- Generate AI-powered remediation recommendations

> **Privacy and access:** Browser-based scanning requires no
> password. AI report generation requires an access password
> and explicit consent. Only sanitized finding categories,
> risk levels and counts are shared with Groq.
> Use synthetic credentials for demonstration purposes.

---
## The Problem

Accidentally committing API keys, passwords and access tokens
can lead to unauthorized access, unexpected charges and
data breaches.

Deleting credentials from source code does not necessarily
remove them from Git history.

SecretShield AI combines automated detection, preventive
security controls and Generative AI to address these risks.

## Key Features

- Regex-based credential detection
- Shannon entropy-based detection
- Risk classification and credential redaction
- Generative AI security recommendations
- Interactive Streamlit dashboard
- Multiple source file uploads
- Git history scanning
- CSV and Markdown report downloads
- Git pre-commit protection
- SHA-256-based reviewed security exceptions
- Automated repository security scanning
- GitHub Actions CI configuration
- Automated Python and JavaScript tests
- Browser-based scanner and redacted CSV export

The Python app runs locally with Streamlit and includes Git history
scanning and pre-commit checks. The Vite app in the `vercel-app` directory
runs scans in the browser. Its optional Vercel function sends a summary
to Groq only when a user requests an AI report.
## 📸 Application Preview

### 1. Application Homepage

Interactive browser-based credential scanning interface.

![SecretShield AI Homepage](screenshots/homepage.png)

### 2. Security Dashboard

Visualize potential security findings and their risk distribution.

![Security Dashboard](screenshots/dashboard.png)

### 3. Credential Detection

Review detected credentials, file locations, entropy scores
and risk classifications with sensitive values redacted.

![Credential Detection](screenshots/findings.png)

### 4. AI Security Advisor

Generate actionable security recommendations using
sanitized findings and generative AI.

![AI Security Advisor](screenshots/ai-report.png)

---
## Architecture

```mermaid
flowchart TD
    A[Source Code or Git History] --> B[Detection Engine]
    B --> C[Regex Detection]
    B --> D[Entropy Detection]
    C --> E[Risk Classification]
    D --> E
    E --> F[Redacted Findings]
    F --> G[Streamlit Dashboard]
    F --> H[Metadata Sanitization]
    H --> I[User Consent]
    I --> J[Groq LLM]
    J --> K[AI Security Report]
    G --> L[CSV Export]
    K --> M[Markdown Export]
```

## Technology Stack

| Component | Technology |
|---|---|
| Programming language | Python 3.13 |
| User interface | Streamlit |
| Credential detection | Regex |
| Statistical detection | Shannon entropy |
| Generative AI | Groq LLM |
| Data processing | Pandas |
| Visualization | Altair |
| Version control | Git |
| Automated testing | Python unittest |
| Continuous integration | GitHub Actions |
| Content verification | SHA-256 |

## How It Works

### Regex Detection

Identifies suspicious credential assignments using common
names associated with API keys, passwords, tokens and secrets.

### Entropy Detection

Measures string unpredictability to identify potentially
generated credentials. False positives are possible.

### Risk Classification

Assigns heuristic risk levels based on credential categories.
These levels do not confirm actual exploitability.

### Generative AI

The LLM receives sanitized credential categories, risk
levels and finding counts to generate remediation advice.

The detection engine operates independently of the LLM.

## Privacy and Security

- With the recommended local Streamlit setup, scans run on your machine.
- In the web app, file contents stay in your browser.
- Detected credential values are redacted.
- Raw source code and credentials are not sent to the LLM.
- Filenames are excluded from AI requests.
- AI report generation requires user consent.
- Local environment files are excluded from ordinary folder discovery.
- Git history scanning checks committed environment files and redacts findings.
- File size and file count limits are enforced.
- Symbolic links are excluded from ordinary discovery.
- Demo credentials are synthetic and non-functional.

Local findings and exported CSV reports may contain
sensitive filenames.

## Installation

```bash
git clone https://github.com/harinikallail/secretshield-ai.git
cd secretshield-ai
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Python 3.13 is recommended.

## Optional AI Configuration

Create a local environment file:

```bash
touch .env
chmod 600 .env
```

Configure the GROQ_API_KEY variable in this file using
your own Groq key and a local text editor.

Never commit the environment file or share its contents.

The scanner works without AI configuration.

## Run the Application

```bash
streamlit run app.py --server.address 127.0.0.1
```

Open the local address displayed in your terminal.

## Application Modes

1. Scan Demo Project
2. Upload Source Code
3. Git History Scan

Only scan files and repositories that you own or have
permission to inspect.

## Git History Scanning

Examines reachable Git commits and supported historical
file snapshots within configured scanning limits. This includes committed
environment files such as `.env` and `.env.local`. Both scanners recognize
simple unquoted assignments in environment and YAML files.

Historical findings include commit identifiers and
redacted credential values.

~~~bash
python git_history_scanner.py /path/to/repo
~~~

## Pre-Commit Protection

Run the staged-file scanner manually:

```bash
python pre_commit_scanner.py .
```

The scanner examines staged Git content rather than
unstaged working-directory changes.

An installed pre-commit hook can invoke it automatically.

Git hooks are local and are not automatically installed
when a repository is cloned.

## Reviewed Security Exceptions

Each reviewed exception contains a file path, SHA-256
fingerprint and documented approval reason.

Changing approved content invalidates its fingerprint.

Allowlist changes require a separate security review.

## Automated Testing

```bash
python -m unittest discover -v
```

The Python tests cover detection, redaction, sanitization, file handling,
Git history, staged content, reviewed exceptions and CI.

Use Node.js 26 for the browser app tests and build.

~~~bash
cd vercel-app
npm ci
npm test
npm run build
~~~

Tests do not use live Groq credentials.

## Continuous Integration

GitHub Actions is configured to perform:

The workflow scans committed files, verifies Python dependencies, runs
the Python and JavaScript test suites, and builds the browser app.
The security scanner reports PNG images separately. It still scans values
in npm lockfiles and SVG text while ignoring lockfile key names and SVG
filter references for entropy detection.

Run the committed-file scanner locally:

```bash
python ci_scanner.py
```

## Browser Demo and Vercel

From `vercel-app`, run `npm ci` and `npm run dev` to try the browser demo.
The browser handles the sample scan, file scans, and redacted CSV export.
Git history and pre-commit tools are available through Python.

Before pushing, stage the intended project files and run
`python pre_commit_scanner.py .` from the repository root. Keep
local environment files, Vercel metadata, dependencies, and build output
out of the staged changes. Push the feature branch and open a pull request
after the staged scan and local tests pass.

When you are ready for the first deployment, connect the GitHub
repository in Vercel. Set the Root Directory to `vercel-app`, select Vite,
and use Node.js 26. The default build runs `npm run build` and publishes
the `dist` directory. Vercel's first deployment can target Production.
Keep AI reports disabled for the first deploy. Before merging a release
pull request, check the sample scan, a synthetic file, and its CSV
download in a Vercel preview.

Browser AI reports are off unless `AI_REPORTS_ENABLED` is set to `true` alongside
`APP_PASSWORD` and `GROQ_API_KEY` in the Vercel environment you intend to use.
Before enabling reports, publish a Vercel Firewall rule that rate-limits
POST requests to `/api/report` by IP, for example five requests per minute.
Store the Groq key and a strong, unique access password as server-side
secrets. Leave the `VITE_` prefix off these settings. Use synthetic data to
check report generation and the rate-limit response before enabling reports
in Production.

[Vercel build settings](https://vercel.com/docs/builds/configure-a-build) ·
[Vercel Firewall rate limiting](https://vercel.com/docs/vercel-firewall/vercel-waf/rate-limiting)

## Limitations

SecretShield AI is an educational project, not a replacement
for enterprise secret scanning or professional security audits.

- Regex and entropy detection can miss credentials.
- False positives are possible.
- Supported formats and scanning limits restrict coverage.
- Git history scanning does not inspect every Git object.
- Historical findings may repeat across commits.
- Reviewed exceptions exclude exact approved file content.
- Local Git hooks can be bypassed.
- CI scans the latest committed snapshot, not all history.
- CI cannot prevent the initial upload of credentials.
- Repository-controlled CI policies require independent review.
- AI recommendations may be incomplete or inaccurate.
- Zero findings do not guarantee repository security.

If a real credential is exposed, revoke or rotate it
immediately. Removing it from source code is insufficient.

## Development Status

- The Python app includes local scanning, Git history checks, and a Streamlit dashboard.
- The browser app is available in the `vercel-app` directory for local development.
- The release workflow runs the security scan, Python tests, JavaScript tests, and Vite build.

## Author

Harini Valson

Built as a hands-on AI engineering, Generative AI,
cybersecurity and DevSecOps portfolio project.
