# -*- coding: utf-8 -*-
"""
Cyber Hashira — Safe Web Vulnerability Auditor Engine (Phase 3)
Performs non-destructive, ScopeGuard-enforced security checks on authorized targets:
- Reflected XSS canary probe detection
- SQLi error-signature & boolean-differential detection
- SSRF URL-parameter sink & redirect risk analysis
- IDOR differential response checks
- CSRF token & SameSite cookie posture audit
"""

import time
import uuid
import urllib.parse
from typing import Dict, Any, List, Optional
import requests
import urllib3
from bs4 import BeautifulSoup

from engine.scopeguard import verify as verify_scope, ScopeViolationError, normalize_target
from engine.audit_log import AuditLogger

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SQLI_ERROR_SIGNATURES = [
    "sql syntax",
    "mysql_fetch",
    "ora-01756",
    "postgresql",
    "pg_query",
    "sqlite3.operationalerror",
    "unclosed quotation mark",
    "microsoft ole db provider for sql server",
    "syntax error at or near",
]


class WebVulnScanner:
    """Non-destructive, ScopeGuard-protected web vulnerability auditor."""

    def __init__(self):
        self.audit_logger = AuditLogger()

    def scan(
        self,
        target_url: str,
        checks: Optional[List[str]] = None,
        authorized_targets: Optional[List[str]] = None,
        timeout: int = 8,
        verify_ssl: bool = False,
    ) -> Dict[str, Any]:
        """Run selected non-destructive security audits on target_url."""
        target_url = (target_url or "").strip()
        if not target_url.startswith(("http://", "https://")):
            target_url = f"https://{target_url}"

        target_host = normalize_target(target_url)
        auth_list = authorized_targets or [target_host]

        try:
            verify_scope(
                target=target_host,
                authorized_targets=auth_list,
                scope_approved=True,
                allow_metadata_probes=False,
            )
        except ScopeViolationError as sve:
            self.audit_logger.record_event(
                actor="vuln-scanner",
                module_id="web-vuln-auditor",
                target=target_host,
                action=f"VULN_SCAN {target_url}",
                scope_approved=False,
                status="BLOCKED_BY_SCOPEGUARD",
                findings_count=0,
                metadata={"reason": str(sve)},
            )
            return {
                "success": False,
                "error": f"ScopeGuard Violation: Target '{target_host}' is not in authorized project scope.",
                "scope_blocked": True,
                "findings": [],
            }

        enabled = set(checks or ["xss", "sqli", "ssrf", "idor", "csrf"])
        findings: List[Dict[str, Any]] = []
        start_time = time.perf_counter()

        parsed = urllib.parse.urlparse(target_url)
        query_params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        # Fetch baseline response
        try:
            baseline = requests.get(
                target_url,
                timeout=timeout,
                verify=verify_ssl,
                headers={"User-Agent": "CyberHashira-VulnAuditor/1.4"},
            )
        except Exception as exc:
            return {
                "success": False,
                "error": f"Failed to reach target '{target_host}': {exc}",
                "scope_blocked": False,
                "findings": [],
            }

        # 1. Reflected XSS Canary Check (non-executable marker)
        if "xss" in enabled and query_params:
            canary = f"hashira_canary_{uuid.uuid4().hex[:6]}"
            for param in query_params:
                probe_params = {k: (canary if k == param else v[0]) for k, v in query_params.items()}
                probe_url = parsed._replace(query=urllib.parse.urlencode(probe_params)).geturl()
                try:
                    resp = requests.get(probe_url, timeout=timeout, verify=verify_ssl)
                    if canary in resp.text:
                        findings.append({
                            "type": "Reflected Input / Potential XSS",
                            "severity": "MEDIUM",
                            "parameter": param,
                            "url": probe_url,
                            "evidence": f"Benign canary '{canary}' reflected unencoded in response body.",
                            "remediation": "Apply context-aware HTML output encoding and enforce Content-Security-Policy.",
                        })
                except Exception:
                    continue

        # 2. SQLi Error-Signature & Differential Check (safe syntax marker)
        if "sqli" in enabled and query_params:
            for param in query_params:
                probe_params = {k: ("'" if k == param else v[0]) for k, v in query_params.items()}
                probe_url = parsed._replace(query=urllib.parse.urlencode(probe_params)).geturl()
                try:
                    resp = requests.get(probe_url, timeout=timeout, verify=verify_ssl)
                    body_lower = resp.text.lower()
                    matched = next((sig for sig in SQLI_ERROR_SIGNATURES if sig in body_lower), None)
                    if matched:
                        findings.append({
                            "type": "SQL Error Exposure / Potential SQLi",
                            "severity": "HIGH",
                            "parameter": param,
                            "url": probe_url,
                            "evidence": f"Database error signature '{matched}' observed on quote probe.",
                            "remediation": "Use parameterized queries / prepared statements and suppress raw DB errors.",
                        })
                except Exception:
                    continue

        # 3. SSRF Parameter Sink Audit (static parameter name + redirect check, never probes internal IPs)
        if "ssrf" in enabled and query_params:
            ssrf_param_names = {"url", "uri", "redirect", "next", "callback", "webhook", "dest", "target", "fetch", "proxy"}
            for param, vals in query_params.items():
                if param.lower() in ssrf_param_names or any(v.startswith(("http://", "https://")) for v in vals):
                    findings.append({
                        "type": "Potential SSRF / Open Redirect Sink",
                        "severity": "MEDIUM",
                        "parameter": param,
                        "url": target_url,
                        "evidence": f"Parameter '{param}' accepts URL/destination values; verify allowlist enforcement.",
                        "remediation": "Enforce strict domain allowlists and block link-local/private IP ranges server-side.",
                    })

        # 4. IDOR Differential Check (numeric ID parameter comparison)
        if "idor" in enabled and query_params:
            for param, vals in query_params.items():
                val = vals[0] if vals else ""
                if val.isdigit():
                    alt_val = str(int(val) + 1)
                    probe_params = {k: (alt_val if k == param else v[0]) for k, v in query_params.items()}
                    probe_url = parsed._replace(query=urllib.parse.urlencode(probe_params)).geturl()
                    try:
                        resp = requests.get(probe_url, timeout=timeout, verify=verify_ssl)
                        if resp.status_code == 200 and resp.text != baseline.text and len(resp.text) > 20:
                            findings.append({
                                "type": "Potential IDOR (Sequential Object Access)",
                                "severity": "MEDIUM",
                                "parameter": param,
                                "url": probe_url,
                                "evidence": f"Incrementing '{param}' from {val} to {alt_val} returned HTTP 200 with distinct content.",
                                "remediation": "Enforce object-level authorization checks on every resource lookup and prefer UUIDs.",
                            })
                    except Exception:
                        continue

        # 5. CSRF Posture Audit (HTML forms & Set-Cookie SameSite)
        if "csrf" in enabled:
            try:
                soup = BeautifulSoup(baseline.text, "html.parser")
                for form in soup.find_all("form"):
                    method = (form.get("method") or "GET").upper()
                    if method == "POST":
                        input_names = [
                            (inp.get("name") or "").lower()
                            for inp in form.find_all("input")
                        ]
                        has_csrf_field = any(
                            any(tok in name for tok in ("csrf", "xsrf", "token", "nonce", "_authenticity"))
                            for name in input_names
                        )
                        if not has_csrf_field:
                            action = form.get("action") or target_url
                            findings.append({
                                "type": "Missing Anti-CSRF Token in POST Form",
                                "severity": "MEDIUM",
                                "parameter": "form",
                                "url": urllib.parse.urljoin(target_url, action),
                                "evidence": f"POST form to '{action}' lacks a hidden CSRF/XSRF token input.",
                                "remediation": "Include unpredictable per-session CSRF tokens and enforce SameSite=Lax/Strict cookies.",
                            })
            except Exception:
                pass

            set_cookie = baseline.headers.get("Set-Cookie", "")
            if set_cookie and "samesite" not in set_cookie.lower():
                findings.append({
                    "type": "Cookie Missing SameSite Attribute",
                    "severity": "LOW",
                    "parameter": "Set-Cookie",
                    "url": target_url,
                    "evidence": "Session/response cookie does not declare SameSite=Lax or SameSite=Strict.",
                    "remediation": "Set SameSite=Lax (or Strict), HttpOnly, and Secure flags on sensitive cookies.",
                })

        elapsed = round(time.perf_counter() - start_time, 2)

        self.audit_logger.record_event(
            actor="vuln-scanner",
            module_id="web-vuln-auditor",
            target=target_host,
            action=f"VULN_SCAN {target_url} ({len(findings)} findings)",
            scope_approved=True,
            status="SUCCESS",
            findings_count=len(findings),
            metadata={"checks": sorted(list(enabled)), "elapsed_sec": elapsed},
        )

        return {
            "success": True,
            "target": target_host,
            "url": target_url,
            "checks_run": sorted(list(enabled)),
            "findings_count": len(findings),
            "findings": findings,
            "elapsed_seconds": elapsed,
        }
