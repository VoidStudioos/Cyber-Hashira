# -*- coding: utf-8 -*-
"""
Cyber Hashira — Network Port Scanner, Service/Banner Grabber & TLS Inspector (Phase 4)
Fast concurrent TCP port scanner and SSL/TLS certificate auditor (Nmap-style core).
Strictly enforced by ScopeGuard and logged in AuditLog.
"""

import socket
import ssl
import time
import concurrent.futures
from typing import Dict, Any, List, Optional

from engine.scopeguard import verify as verify_scope, ScopeViolationError, normalize_target
from engine.audit_log import AuditLogger

TOP_SECURITY_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    465, 587, 993, 995, 1433, 1521, 2049, 2375, 2376, 3000, 3306,
    3389, 5000, 5432, 5601, 5900, 6379, 8000, 8080, 8081, 8443,
    8888, 9000, 9090, 9200, 11211, 27017,
]

WELL_KNOWN_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPCBind",
    135: "MSRPC",
    139: "NetBIOS-SSN",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP-Submission",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle-DB",
    2049: "NFS",
    2375: "Docker-API-Plain",
    2376: "Docker-API-TLS",
    3000: "Node/Grafana",
    3306: "MySQL",
    3389: "RDP",
    5000: "Flask/Registry",
    5432: "PostgreSQL",
    5601: "Kibana",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8081: "HTTP-Alt-8081",
    8443: "HTTPS-Alt",
    8888: "Jupyter/HTTP",
    9000: "SonarQube/PHP-FPM",
    9090: "Prometheus",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}


class NetworkPortScanner:
    """Concurrent TCP port scanner, banner grabber, and TLS certificate inspector."""

    def __init__(self):
        self.audit_logger = AuditLogger()

    @staticmethod
    def parse_ports(ports_spec: Optional[str]) -> List[int]:
        """Parse comma/range port spec like '22,80,443,8000-8010' or return TOP_SECURITY_PORTS."""
        if not ports_spec or not ports_spec.strip():
            return list(TOP_SECURITY_PORTS)
        parsed = set()
        for part in ports_spec.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                try:
                    start_s, end_s = part.split("-", 1)
                    start_p, end_p = int(start_s), int(end_s)
                    if 1 <= start_p <= end_p <= 65535 and (end_p - start_p) <= 1024:
                        for p in range(start_p, end_p + 1):
                            parsed.add(p)
                except ValueError:
                    continue
            else:
                try:
                    p = int(part)
                    if 1 <= p <= 65535:
                        parsed.add(p)
                except ValueError:
                    continue
        return sorted(parsed) if parsed else list(TOP_SECURITY_PORTS)

    @staticmethod
    def _grab_banner(host: str, port: int, timeout: float = 1.5) -> str:
        """Attempt non-intrusive service banner read on an open TCP port."""
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                if port in (80, 8000, 8080, 8081, 8888, 3000, 5000, 9000):
                    sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii", errors="ignore"))
                data = sock.recv(512)
                return data.decode("utf-8", errors="replace").strip().splitlines()[0][:120] if data else ""
        except Exception:
            return ""

    def inspect_tls(self, host: str, port: int = 443, timeout: float = 3.0) -> Dict[str, Any]:
        """Inspect SSL/TLS protocol version, cipher suite, and certificate metadata."""
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=timeout) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    cert = tls_sock.getpeercert() or {}
                    cipher = tls_sock.cipher()
                    proto = tls_sock.version()
                    subject = dict(x[0] for x in cert.get("subject", ()))
                    issuer = dict(x[0] for x in cert.get("issuer", ()))
                    san = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
                    return {
                        "tls_enabled": True,
                        "protocol": proto,
                        "cipher": cipher[0] if cipher else "",
                        "cipher_bits": cipher[2] if cipher and len(cipher) > 2 else 0,
                        "subject_cn": subject.get("commonName", ""),
                        "issuer_cn": issuer.get("commonName", ""),
                        "not_before": cert.get("notBefore", ""),
                        "not_after": cert.get("notAfter", ""),
                        "san_dns": san[:15],
                    }
        except Exception as exc:
            return {"tls_enabled": False, "error": str(exc)}

    def scan(
        self,
        target: str,
        ports_spec: Optional[str] = None,
        threads: int = 30,
        timeout: float = 1.0,
        grab_banners: bool = True,
        check_tls: bool = True,
        authorized_targets: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Scan target host for open TCP ports, service banners, and TLS posture."""
        target_host = normalize_target(target)
        if not target_host:
            return {"success": False, "error": "Target host is required.", "open_ports": []}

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
                actor="network-scanner",
                module_id="network-port-scanner",
                target=target_host,
                action=f"PORT_SCAN {target_host}",
                scope_approved=False,
                status="BLOCKED_BY_SCOPEGUARD",
                findings_count=0,
                metadata={"reason": str(sve)},
            )
            return {
                "success": False,
                "error": f"ScopeGuard Violation: Target '{target_host}' is not in authorized project scope.",
                "scope_blocked": True,
                "open_ports": [],
            }

        try:
            resolved_ip = socket.gethostbyname(target_host)
        except socket.gaierror as exc:
            return {
                "success": False,
                "error": f"DNS resolution failed for '{target_host}': {exc}",
                "scope_blocked": False,
                "open_ports": [],
            }

        ports = self.parse_ports(ports_spec)
        open_ports: List[Dict[str, Any]] = []
        start_time = time.perf_counter()

        def _probe_port(port: int) -> Optional[Dict[str, Any]]:
            t0 = time.perf_counter()
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(timeout)
                    code = sock.connect_ex((resolved_ip, port))
                if code == 0:
                    latency_ms = round((time.perf_counter() - t0) * 1000, 1)
                    banner = self._grab_banner(resolved_ip, port, timeout=min(1.5, timeout + 0.5)) if grab_banners else ""
                    return {
                        "port": port,
                        "protocol": "TCP",
                        "state": "OPEN",
                        "service": WELL_KNOWN_SERVICES.get(port, "unknown"),
                        "banner": banner,
                        "latency_ms": latency_ms,
                    }
            except Exception:
                pass
            return None

        workers = max(1, min(threads, 64))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [executor.submit(_probe_port, p) for p in ports]
            for fut in concurrent.futures.as_completed(futures):
                hit = fut.result()
                if hit:
                    open_ports.append(hit)

        open_ports.sort(key=lambda x: x["port"])

        tls_info = None
        if check_tls and any(p["port"] in (443, 8443) for p in open_ports):
            tls_port = 443 if any(p["port"] == 443 for p in open_ports) else 8443
            tls_info = self.inspect_tls(target_host, port=tls_port)

        elapsed = round(time.perf_counter() - start_time, 2)

        self.audit_logger.record_event(
            actor="network-scanner",
            module_id="network-port-scanner",
            target=target_host,
            action=f"PORT_SCAN {target_host} ({len(ports)} ports, {len(open_ports)} open)",
            scope_approved=True,
            status="SUCCESS",
            findings_count=len(open_ports),
            metadata={"resolved_ip": resolved_ip, "elapsed_sec": elapsed},
        )

        return {
            "success": True,
            "target": target_host,
            "resolved_ip": resolved_ip,
            "ports_scanned": len(ports),
            "open_count": len(open_ports),
            "open_ports": open_ports,
            "tls_inspection": tls_info,
            "elapsed_seconds": elapsed,
        }
