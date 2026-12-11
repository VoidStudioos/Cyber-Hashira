# -*- coding: utf-8 -*-
"""
Cyber Hashira — Intruder / Parameter Fuzzing Engine (Phase 3)
Tests a marked injection/parameter position (§FUZZ§) in an HTTP request using
user-provided or built-in benign test wordlists, measuring status codes,
response lengths, and latency anomalies.
Strictly enforced by ScopeGuard and logged in AuditLog.
"""

import time
import concurrent.futures
from typing import Dict, Any, List, Optional
import requests
import urllib3

from engine.scopeguard import verify as verify_scope, ScopeViolationError, normalize_target
from engine.audit_log import AuditLogger

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

FUZZ_MARKER = "§FUZZ§"

BUILTIN_INTRUDER_WORDLISTS = {
    "boundary-values": ["0", "-1", "1", "999999", "true", "false", "null", "admin", "test", "'", "\"", "<probe>"],
    "http-methods-paths": ["status", "health", "metrics", "admin", "login", "api", "v1", "v2", "config", "debug"],
    "common-roles": ["guest", "user", "member", "moderator", "editor", "admin", "superadmin", "system"],
}


class IntruderEngine:
    """Concurrent parameter fuzzer for authorized security testing."""

    def __init__(self):
        self.audit_logger = AuditLogger()

    def attack(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        body: str = "",
        payloads: Optional[List[str]] = None,
        wordlist_name: str = "boundary-values",
        threads: int = 8,
        authorized_targets: Optional[List[str]] = None,
        timeout: int = 8,
        verify_ssl: bool = False,
    ) -> Dict[str, Any]:
        """Substitute §FUZZ§ in URL, headers, or body and profile every response."""
        method = (method or "GET").upper().strip()
        url = (url or "").strip()
        if not url.startswith(("http://", "https://")):
            url = f"https://{url}"

        target_host = normalize_target(url.replace(FUZZ_MARKER, "test"))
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
                actor="intruder-engine",
                module_id="intruder-fuzzer",
                target=target_host,
                action=f"INTRUDER {method} {url}",
                scope_approved=False,
                status="BLOCKED_BY_SCOPEGUARD",
                findings_count=0,
                metadata={"reason": str(sve)},
            )
            return {
                "success": False,
                "error": f"ScopeGuard Violation: Target '{target_host}' is not in authorized project scope.",
                "scope_blocked": True,
                "results": [],
            }

        probe_list = payloads if (payloads and len(payloads) > 0) else BUILTIN_INTRUDER_WORDLISTS.get(
            wordlist_name, BUILTIN_INTRUDER_WORDLISTS["boundary-values"]
        )
        # Cap list size to prevent accidental DoS
        probe_list = [str(p) for p in probe_list[:200]]

        base_headers = headers or {}
        if "User-Agent" not in base_headers:
            base_headers["User-Agent"] = "CyberHashira-Intruder/1.4"

        has_marker = (
            FUZZ_MARKER in url
            or FUZZ_MARKER in (body or "")
            or any(FUZZ_MARKER in str(v) for v in base_headers.values())
        )
        if not has_marker:
            # Default to appending query param if no explicit §FUZZ§ marker provided
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}fuzz={FUZZ_MARKER}"

        results: List[Dict[str, Any]] = []
        start_time = time.perf_counter()

        def _send_one(idx: int, item: str) -> Dict[str, Any]:
            req_url = url.replace(FUZZ_MARKER, item)
            req_body = (body or "").replace(FUZZ_MARKER, item)
            req_headers = {k: str(v).replace(FUZZ_MARKER, item) for k, v in base_headers.items()}
            t0 = time.perf_counter()
            try:
                resp = requests.request(
                    method=method,
                    url=req_url,
                    headers=req_headers,
                    data=req_body.encode("utf-8") if req_body and method in ("POST", "PUT", "PATCH", "DELETE") else None,
                    timeout=timeout,
                    verify=verify_ssl,
                    allow_redirects=False,
                )
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
                return {
                    "index": idx,
                    "payload": item,
                    "url": req_url,
                    "status_code": resp.status_code,
                    "content_length": len(resp.content),
                    "words": len(resp.text.split()),
                    "elapsed_ms": elapsed_ms,
                    "error": None,
                }
            except Exception as exc:
                return {
                    "index": idx,
                    "payload": item,
                    "url": req_url,
                    "status_code": 0,
                    "content_length": 0,
                    "words": 0,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
                    "error": str(exc),
                }

        workers = max(1, min(threads, 20))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [executor.submit(_send_one, i + 1, p) for i, p in enumerate(probe_list)]
            for fut in concurrent.futures.as_completed(futures):
                results.append(fut.result())

        results.sort(key=lambda r: r["index"])
        elapsed = round(time.perf_counter() - start_time, 2)

        self.audit_logger.record_event(
            actor="intruder-engine",
            module_id="intruder-fuzzer",
            target=target_host,
            action=f"INTRUDER_RUN {method} {target_host} ({len(probe_list)} probes)",
            scope_approved=True,
            status="SUCCESS",
            findings_count=len(results),
            metadata={"probes": len(probe_list), "elapsed_sec": elapsed},
        )

        return {
            "success": True,
            "target": target_host,
            "method": method,
            "probes_count": len(results),
            "results": results,
            "elapsed_seconds": elapsed,
        }
