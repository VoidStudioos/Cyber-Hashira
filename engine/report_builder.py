# -*- coding: utf-8 -*-
"""
Cyber Hashira — One-Click Bug Bounty Report Builder (Item 2)
Generates HackerOne / Bugcrowd-ready Markdown, HTML, and OASIS SARIF v2.1.0
reports directly from workspace findings.
"""

import datetime
import html
import json
from typing import Dict, Any, List


SEVERITY_TO_SARIF = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


class BugBountyReportBuilder:
    """Builds Markdown, HTML, and SARIF v2.1.0 reports from findings."""

    @staticmethod
    def to_markdown(workspace_name: str, target: str, findings: List[Dict[str, Any]]) -> str:
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        lines = [
            f"# Security Assessment & Bug Bounty Report — {workspace_name}",
            "",
            f"- **Primary Target:** `{target}`",
            f"- **Generated At:** `{now}`",
            f"- **Total Findings:** `{len(findings)}`",
            "",
            "---",
            "",
            "## Summary of Findings",
            "",
            "| # | Severity | Source | Target | Title |",
            "|---|---|---|---|---|",
        ]
        for idx, f in enumerate(findings, 1):
            lines.append(
                f"| {idx} | **{f.get('severity', 'INFO')}** | `{f.get('source', 'studio')}` | `{f.get('target', target)}` | {f.get('title', 'Finding')} |"
            )

        lines.extend(["", "---", "", "## Detailed Technical Findings", ""])
        for idx, f in enumerate(findings, 1):
            details = f.get("details") or {}
            lines.append(f"### {idx}. [{f.get('severity', 'INFO')}] {f.get('title', 'Finding')}")
            lines.append(f"- **Asset / Target:** `{f.get('target', target)}`")
            lines.append(f"- **Source Engine:** `{f.get('source', 'studio')}`")
            if details.get("parameter"):
                lines.append(f"- **Parameter:** `{details['parameter']}`")
            if details.get("url"):
                lines.append(f"- **Endpoint:** `{details['url']}`")
            if details.get("evidence"):
                lines.append(f"- **Evidence / Proof:** {details['evidence']}")
            if details.get("remediation"):
                lines.append(f"- **Remediation:** {details['remediation']}")
            lines.append("")

        return "\n".join(lines)

    @staticmethod
    def to_sarif(workspace_name: str, target: str, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        results = []
        for idx, f in enumerate(findings, 1):
            sev = str(f.get("severity", "INFO")).upper()
            details = f.get("details") or {}
            results.append({
                "ruleId": f"CH-{f.get('source', 'SCAN').upper()}-{idx:03d}",
                "level": SEVERITY_TO_SARIF.get(sev, "note"),
                "message": {
                    "text": f"{f.get('title', 'Finding')} — {details.get('evidence', '')}".strip(" —")
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": str(details.get("url") or f.get("target") or target)
                            }
                        }
                    }
                ],
                "properties": {
                    "severity": sev,
                    "workspace": workspace_name,
                    "remediation": details.get("remediation", ""),
                },
            })

        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Cyber Hashira",
                            "version": "1.5.0",
                            "informationUri": "https://github.com/VoidStudioos/Cyber-Hashira",
                        }
                    },
                    "results": results,
                }
            ],
        }

    def to_html(self, workspace_name: str, target: str, findings: List[Dict[str, Any]]) -> str:
        rows = []
        for f in findings:
            details = f.get("details") or {}
            rows.append(
                f"<tr>"
                f"<td><strong>{html.escape(str(f.get('severity', 'INFO')))}</strong></td>"
                f"<td>{html.escape(str(f.get('source', '')))}</td>"
                f"<td><code>{html.escape(str(f.get('target', '')))}</code></td>"
                f"<td>{html.escape(str(f.get('title', '')))}</td>"
                f"<td>{html.escape(str(details.get('evidence', '')))}</td>"
                f"</tr>"
            )
        rows_html = "\n".join(rows) if rows else "<tr><td colspan='5'>No findings recorded.</td></tr>"
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Cyber Hashira Report — {html.escape(workspace_name)}</title>
<style>
body {{ font-family: system-ui, sans-serif; background: #0a0e17; color: #e2e8f0; padding: 32px; }}
h1 {{ color: #22d3ee; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 20px; background: #111827; }}
th, td {{ border: 1px solid #1f2937; padding: 10px; text-align: left; font-size: 13px; }}
th {{ background: #1e293b; color: #38bdf8; }}
</style>
</head>
<body>
<h1>Cyber Hashira — Security Assessment Report</h1>
<p><strong>Workspace:</strong> {html.escape(workspace_name)} | <strong>Target:</strong> <code>{html.escape(target)}</code> | <strong>Findings:</strong> {len(findings)}</p>
<table>
<thead><tr><th>Severity</th><th>Source</th><th>Target</th><th>Title</th><th>Evidence</th></tr></thead>
<tbody>{rows_html}</tbody>
</table>
</body>
</html>"""
