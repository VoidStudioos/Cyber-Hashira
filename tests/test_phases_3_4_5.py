# -*- coding: utf-8 -*-
"""
Cyber Hashira — Automated Tests for Phases 3, 4 & 5
Covers WebVulnScanner, IntruderEngine, NetworkPortScanner, UtilityStudio, and Flask APIs.
"""

import base64
import json
import secrets
import socket
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from engine.vuln_scanner import WebVulnScanner
from engine.intruder import IntruderEngine
from engine.net_scanner import NetworkPortScanner
from engine.utils_studio import UtilityStudio
from ui.web.app import app


class TestPhase3VulnAndIntruder:
    def test_vuln_scanner_blocks_out_of_scope(self):
        scanner = WebVulnScanner()
        res = scanner.scan("https://evil-unauthorized.example", authorized_targets=["internal.lab"])
        assert res["success"] is False
        assert res["scope_blocked"] is True

    @patch("requests.get")
    def test_vuln_scanner_detects_xss_sqli_idor_csrf(self, mock_get):
        def side_effect(url, **kwargs):
            resp = MagicMock()
            resp.status_code = 200
            resp.headers = {"Set-Cookie": "session=abc; HttpOnly"}
            if "hashira_canary_" in url:
                # Reflect canary from URL
                q = url.split("q=")[1].split("&")[0]
                resp.text = f"<html>Results for {q}</html>"
            elif "%27" in url or "'" in url:
                resp.text = "You have an error in your SQL syntax near ''"
            elif "id=2" in url:
                resp.text = "<html>User profile #2 (Alice)</html>"
            else:
                resp.text = '<html><form method="POST" action="/update"><input name="email"></form></html>'
            return resp

        mock_get.side_effect = side_effect
        scanner = WebVulnScanner()
        res = scanner.scan(
            "http://127.0.0.1:8080/search?q=hello&id=1&redirect=https://example.com",
            authorized_targets=["127.0.0.1"],
        )
        assert res["success"] is True
        types = {f["type"] for f in res["findings"]}
        assert "Reflected Input / Potential XSS" in types
        assert "SQL Error Exposure / Potential SQLi" in types
        assert "Potential SSRF / Open Redirect Sink" in types
        assert "Potential IDOR (Sequential Object Access)" in types
        assert "Missing Anti-CSRF Token in POST Form" in types
        assert "Cookie Missing SameSite Attribute" in types

    def test_intruder_blocks_out_of_scope(self):
        intruder = IntruderEngine()
        res = intruder.attack("GET", "https://outside.example/?id=§FUZZ§", authorized_targets=["internal.lab"])
        assert res["success"] is False
        assert res["scope_blocked"] is True

    @patch("requests.request")
    def test_intruder_substitutes_fuzz_marker(self, mock_req):
        def side_effect(**kwargs):
            r = MagicMock()
            r.status_code = 200 if "admin" in kwargs["url"] else 404
            r.content = b"OK" if r.status_code == 200 else b"Not Found"
            r.text = r.content.decode()
            return r

        mock_req.side_effect = side_effect
        intruder = IntruderEngine()
        res = intruder.attack(
            method="GET",
            url="http://127.0.0.1:8080/role/§FUZZ§",
            payloads=["guest", "admin"],
            threads=2,
            authorized_targets=["127.0.0.1"],
        )
        assert res["success"] is True
        assert res["probes_count"] == 2
        statuses = {r["payload"]: r["status_code"] for r in res["results"]}
        assert statuses["admin"] == 200
        assert statuses["guest"] == 404


class TestPhase4NetworkScanner:
    def test_port_parser(self):
        ports = NetworkPortScanner.parse_ports("22,80,8000-8002")
        assert ports == [22, 80, 8000, 8001, 8002]

    def test_net_scanner_blocks_out_of_scope(self):
        scanner = NetworkPortScanner()
        res = scanner.scan("198.51.100.10", ports_spec="80,443", authorized_targets=["127.0.0.1"])
        assert res["success"] is False
        assert res["scope_blocked"] is True

    def test_net_scanner_finds_ephemeral_localhost_port(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            scanner = NetworkPortScanner()
            res = scanner.scan(
                "127.0.0.1",
                ports_spec=f"{port}",
                grab_banners=False,
                check_tls=False,
                authorized_targets=["127.0.0.1"],
            )
            assert res["success"] is True
            assert res["open_count"] == 1
            assert res["open_ports"][0]["port"] == port
        finally:
            srv.close()


class TestPhase5UtilityStudio:
    def test_transforms(self):
        studio = UtilityStudio()
        enc = studio.transform("cyber hashira!", "base64", "encode")
        assert enc["success"] is True
        dec = studio.transform(enc["output"], "base64", "decode")
        assert dec["output"] == "cyber hashira!"

        u_enc = studio.transform("a=1&b=hello world", "url", "encode")
        assert studio.transform(u_enc["output"], "url", "decode")["output"] == "a=1&b=hello world"

        h_enc = studio.transform("ABC", "hex", "encode")
        assert h_enc["output"] == "414243"
        assert studio.transform("414243", "hex", "decode")["output"] == "ABC"

    def test_jwt_inspector_flags_alg_none_and_missing_exp(self):
        studio = UtilityStudio()
        hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
        pay = base64.urlsafe_b64encode(json.dumps({"sub": "123", "role": "admin"}).encode()).decode().rstrip("=")
        token = f"{hdr}.{pay}."
        res = studio.inspect_jwt(token)
        assert res["success"] is True
        issues = {w["issue"] for w in res["warnings"]}
        assert "Unsecured JWT Algorithm (alg=none)" in issues
        assert "Missing Expiration Claim (exp)" in issues

    def test_hash_analyzer(self):
        studio = UtilityStudio()
        res = studio.analyze_hash("cyber-hashira")
        assert res["success"] is True
        assert len(res["digests"]["sha256"]) == 64

        ident = studio.analyze_hash("5d41402abc4b2a76b9719d911017c592")
        assert "MD5 (128-bit) / NTLM" in ident["identified_formats"]


class TestPhase345FlaskAPIs:
    CSRF = secrets.token_hex(24)

    @pytest.fixture
    def client(self):
        app.config["TESTING"] = True
        with app.test_client() as client:
            with client.session_transaction() as sess:
                sess["authenticated"] = True
                sess["csrf_token"] = self.CSRF
            yield client

    def test_utils_api_routes(self, client):
        r1 = client.post("/api/utils/transform", json={"text": "hi", "mode": "base64", "operation": "encode"}, headers={"X-CSRF-Token": self.CSRF})
        assert r1.status_code == 200 and r1.get_json()["output"] == "aGk="

        r2 = client.post("/api/utils/hash", json={"text": "hi"}, headers={"X-CSRF-Token": self.CSRF})
        assert r2.status_code == 200 and "sha256" in r2.get_json()["digests"]

        r3 = client.post("/api/utils/jwt", json={"token": "bad"}, headers={"X-CSRF-Token": self.CSRF})
        assert r3.status_code == 200 and r3.get_json()["success"] is False

    def test_vuln_intruder_network_scope_blocked_apis(self, client):
        for route, body in [
            ("/api/vuln/scan", {"url": "https://evil.example", "authorized_targets": ["internal.lab"]}),
            ("/api/intruder/run", {"url": "https://evil.example/?x=§FUZZ§", "authorized_targets": ["internal.lab"]}),
            ("/api/network/scan", {"target": "evil.example", "authorized_targets": ["internal.lab"]}),
        ]:
            resp = client.post(route, json=body, headers={"X-CSRF-Token": self.CSRF})
            assert resp.status_code == 200
            data = resp.get_json()
            assert data["success"] is False
            assert data["scope_blocked"] is True
