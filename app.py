import streamlit as st
import pandas as pd
import altair as alt
from pathlib import Path

from scanner import scan_project, scan_text
from git_history_scanner import scan_git_history
from risk_classifier import classify_risk
from sanitizer import normalize_category
from ai_advisor import generate_security_report


MAX_FILE_SIZE = 1024 * 1024
MAX_FILES = 10

st.set_page_config(
    page_title="SecretShield AI",
    page_icon="🛡️",
    layout="wide"
)


def save_scan_results(file_count, findings):
    st.session_state.pop("history_summary", None)
    st.session_state["files_count"] = file_count
    st.session_state["findings"] = findings
    st.session_state.pop("ai_report", None)
    st.session_state.pop("ai_consent", None)


st.title("🛡️ SecretShield AI")
st.subheader("Detect. Protect. Remediate.")

st.write(
    "An AI-powered security assistant that detects "
    "potentially exposed credentials in source code."
)

st.info(
    "Local scanning with redacted credential values. "
    "AI analysis is optional."
)

st.sidebar.header("About SecretShield AI")

st.sidebar.markdown("""
### Detection techniques

- Regular expressions
- Shannon entropy
- Rule-based risk classification
- Generative AI recommendations

### Privacy

- Local credential detection
- Redacted findings
- Optional sanitized AI analysis
""")

st.divider()
st.header("Security Scanner")

scan_mode = st.radio(
    "Choose your scanning method",
    ["Scan Demo Project", "Upload Source Code", "Git History Scan"]
)

if st.session_state.get("last_scan_mode") != scan_mode:
    for key in (
        "findings", "files_count", "history_summary",
        "ai_report", "ai_consent"
    ):
        st.session_state.pop(key, None)

    st.session_state["last_scan_mode"] = scan_mode


if scan_mode == "Scan Demo Project":

    st.caption(
        "Scan our demonstration project "
        "containing synthetic test credentials."
    )

    if st.button("Scan Demo Project", type="primary"):

        with st.spinner("Scanning project files..."):
            folder = Path(__file__).resolve().parent / "demo"
            files, findings = scan_project(folder)

            for finding in findings:
                finding["file"] = str(
                    Path(finding["file"]).relative_to(folder)
                )

            save_scan_results(len(files), findings)

elif scan_mode == "Upload Source Code":

    st.caption(
        "Upload only files you own or are authorized "
        "to scan. Use synthetic data for testing."
    )

    uploaded_files = st.file_uploader(
        "Upload source code files",
        type=[
            "py", "js", "ts", "json",
            "yaml", "yml", "txt", "html"
        ],
        accept_multiple_files=True
    )

    st.caption("Maximum 10 files, 1 MB per file.")

    if st.button(
        "Scan Uploaded Files",
        type="primary",
        disabled=not uploaded_files
    ):

        if len(uploaded_files) > MAX_FILES:
            st.error("Please upload no more than 10 files.")

        else:
            findings = []
            scanned_count = 0

            with st.spinner("Scanning uploaded files..."):

                for uploaded_file in uploaded_files:

                    if uploaded_file.size > MAX_FILE_SIZE:
                        st.warning(
                            "Skipped a file exceeding 1 MB."
                        )
                        continue

                    try:
                        text = uploaded_file.getvalue().decode(
                            "utf-8"
                        )

                        filename = Path(uploaded_file.name).name

                        findings.extend(
                            scan_text(text, filename)
                        )

                        scanned_count += 1

                    except UnicodeDecodeError:
                        st.warning(
                            "Skipped a file with unsupported encoding."
                        )

                save_scan_results(scanned_count, findings)



elif scan_mode == "Git History Scan":

    st.caption(
        "Scan historical commits in a local Git repository. "
        "Only scan repositories you own or are authorized to inspect."
    )

    repo_input = st.text_input(
        "Local Git repository path",
        value=str(
            Path.home() / "Desktop" / "secretshield-history-lab"
        )
    )

    authorized = st.checkbox(
        "I am authorized to scan this repository.",
        key="history_authorized"
    )

    st.caption(
        "Limits: 50 commits, 1,000 supported file snapshots, "
        "and 1 MiB per file."
    )

    if st.button(
        "Scan Git History",
        type="primary",
        disabled=not authorized or not repo_input.strip()
    ):

        for key in (
            "findings", "files_count", "history_summary",
            "ai_report", "ai_consent"
        ):
            st.session_state.pop(key, None)

        with st.spinner("Scanning Git history..."):

            try:
                repo = Path(repo_input).expanduser().resolve()

                if not repo.is_dir():
                    raise ValueError("Invalid repository directory.")

                if not (repo / ".git").exists():
                    raise ValueError("Select the Git repository root.")

                current_files, current_findings = scan_project(repo)
                result = scan_git_history(repo)

                save_scan_results(
                    result["snapshots_scanned"],
                    result["findings"]
                )

                st.session_state["history_summary"] = {
                    "commits": result["commits_selected"],
                    "snapshots": result["snapshots_scanned"],
                    "skipped": result["skipped"],
                    "truncated": result["truncated"],
                    "current_files": len(current_files),
                    "current_findings": len(current_findings),
                    "historical_findings": len(result["findings"])
                }

            except Exception as error:
                st.error(
                    f"Git history scan failed: "
                    f"{type(error).__name__}"
                )

    if "history_summary" in st.session_state:

        summary = st.session_state["history_summary"]

        st.subheader("Git History Overview")

        h1, h2, h3, h4 = st.columns(4)

        h1.metric("Commits Selected", summary["commits"])
        h2.metric("Snapshots Scanned", summary["snapshots"])
        h3.metric("Current Findings", summary["current_findings"])
        h4.metric("Historical Findings", summary["historical_findings"])

        st.caption(
            f"Current files scanned: {summary['current_files']} | "
            f"Historical snapshots skipped: {summary['skipped']}"
        )

        if summary["truncated"]:
            st.warning(
                "Scan limits reached. Results are incomplete."
            )

        if summary["skipped"]:
            st.warning(
                "Some historical snapshots could not be scanned."
            )

        if summary["historical_findings"] > summary["current_findings"]:
            st.warning(
                "More findings were detected in Git history "
                "than in the current working directory."
            )

        st.caption(
            "Historical findings may include repeated credentials "
            "across multiple commits. Not all Git objects or file "
            "formats are scanned."
        )


if "findings" in st.session_state:

    findings = st.session_state["findings"]

    critical = sum(
        classify_risk(f) == "Critical"
        for f in findings
    )

    high = sum(
        classify_risk(f) == "High"
        for f in findings
    )

    medium = sum(
        classify_risk(f) == "Medium"
        for f in findings
    )

    st.divider()
    st.header("Security Overview")

    col1, col2, col3, col4, col5 = st.columns(5)

    col1.metric(
        "Snapshots Scanned"
        if scan_mode == "Git History Scan"
        else "Files Scanned",
        st.session_state["files_count"]
    )

    col2.metric("Total Findings", len(findings))
    col3.metric("Critical", critical)
    col4.metric("High", high)
    col5.metric("Medium", medium)

    st.subheader("Risk Distribution")

    risk_data = pd.DataFrame({
        "Risk": ["Critical", "High", "Medium"],
        "Count": [critical, high, medium]
    })

    chart = alt.Chart(risk_data).mark_bar(
        cornerRadiusTopLeft=5,
        cornerRadiusTopRight=5
    ).encode(
        x=alt.X(
            "Risk:N",
            sort=["Critical", "High", "Medium"],
            axis=alt.Axis(labelAngle=0)
        ),
        y=alt.Y("Count:Q"),
        color=alt.Color(
            "Risk:N",
            scale=alt.Scale(
                domain=["Critical", "High", "Medium"],
                range=["#DC2626", "#EA580C", "#EAB308"]
            ),
            legend=None
        ),
        tooltip=["Risk", "Count"]
    ).properties(height=300)

    st.altair_chart(chart, width="stretch")

    st.subheader(
        "Historical Security Findings"
        if scan_mode == "Git History Scan"
        else "Detected Credentials"
    )

    rows = []

    for finding in findings:
        rows.append({
            "File": finding["file"],
            "Line": finding["line"],
            "Category": normalize_category(finding),
            "Method": finding["method"],
            "Entropy": finding["entropy"],
            "Risk": classify_risk(finding),
            "Value": "[REDACTED]"
        })

    if scan_mode == "Git History Scan":
        for row, finding in zip(rows, findings):
            row["Commit"] = finding["commit"]

    if rows:
        st.dataframe(
            pd.DataFrame(rows),
            hide_index=True,
            width="stretch"
        )

    elif st.session_state["files_count"] == 0:
        st.warning("No files were successfully scanned.")

    else:
        st.success("No potential secrets detected.")

    if rows:
        export_df = pd.DataFrame(rows)

        def safe_csv_cell(value):
            if isinstance(value, str):
                if value.lstrip().startswith(
                    ("=", "+", "-", "@")
                ) or value.startswith(
                    ("\t", "\r", "\n")
                ):
                    return "'" + value
            return value

        export_df["File"] = export_df["File"].map(
            safe_csv_cell
        )

        st.download_button(
            label="Download Security Findings (CSV)",
            data=export_df.to_csv(index=False).encode("utf-8"),
            file_name="secretshield_findings.csv",
            mime="text/csv"
        )

        st.caption(
            "Credential values are redacted. "
            "Filenames may still be sensitive."
        )

    st.warning(
        "Findings are potential security issues, "
        "not confirmed credential exposures. "
        "No findings does not guarantee security."
    )

    st.divider()
    st.header("AI Security Advisor")

    st.info(
        "Only approved credential categories, risk "
        "levels and counts are sent to Groq. "
        "Source code and credential values "
        "are not included."
    )

    consent = st.checkbox(
        "I agree to send sanitized findings to Groq.",
        key="ai_consent"
    )

    if st.button(
        "Generate AI Security Report",
        type="primary",
        disabled=not consent or not findings
    ):

        st.session_state.pop("ai_report", None)

        with st.spinner("Generating AI security report..."):

            try:
                report = generate_security_report(findings)
                st.session_state["ai_report"] = report

            except Exception as error:
                st.error(
                    f"AI request failed: "
                    f"{type(error).__name__}"
                )

    if "ai_report" in st.session_state:

        st.subheader("AI-Generated Security Report")

        st.markdown(st.session_state["ai_report"])

        st.download_button(
            label="Download AI Security Report",
            data=st.session_state["ai_report"],
            file_name="secretshield_security_report.md",
            mime="text/markdown"
        )

        st.caption(
            "AI-generated recommendations may contain "
            "errors. Review them before taking action."
        )

st.divider()

st.caption(
    "SecretShield AI | Privacy-first credential detection"
)
