# -*- coding: utf-8 -*-
"""
Cyber Hashira — Tests for Workspaces (SQLite), Report Builder, and Proxy Root CA
"""

import json
import secrets
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from engine.workspaces import WorkspaceManager
from engine.report_builder import BugBountyReportBuilder
from engine.proxy_ca import ensure_root_ca, get_host_cert_paths
from engine.proxy import set_mitm_mode, get_proxy_status
from ui.web.app import app


class TestWorkspaceManager:
    def test_workspace_lifecycle_and_findings_persistence(self, tmp_path):
        db = tmp_path / "test_ws.db"
        wm = WorkspaceManager(db_path=db)

        active = wm.get_active_workspace()
        assert active["id"] == "default"

        created = wm.create_workspace("Acme Program", "Scope test", ["api.acme.com"])
        assert created["success"] is True
        ws_id = created["workspace"]["id"]
        assert wm.get_active_workspace()["id"] == ws_id

        wm.add_finding("vuln-auditor", "api.acme.com", "Reflected XSS", "HIGH", {"parameter": "q"})
        findings = wm.list_findings()
        assert len(findings) == 1
        assert findings[0]["title"] == "Reflected XSS"

        # Verify persistence across a new WorkspaceManager instance
        wm2 = WorkspaceManager(db_path=db)
        assert len(wm2.list_findings(workspace_id=ws_id)) == 1
        assert wm2.clear_findings(workspace_id=ws_id) == 1
        assert wm2.list_findings(workspace_id=ws_id) == []


class TestBugBountyReportBuilder:
    def test_markdown_html_sarif_export(self):
        rb = BugBountyReportBuilder()
        sample = [
            {
                "severity": "HIGH",
                "source": "vuln-auditor",
                "target": "app.target.internal",
                "title": "SQL Error Exposure",
                "details": {"parameter": "id", "url": "https://app.target.internal/item?id=1", "evidence": "SQL syntax error", "remediation": "Use prepared statements"},
            }
        ]
        md = rb.to_markdown("Target Corp", "app.target.internal", sample)
        assert "SQL Error Exposure" in md
        assert "prepared statements" in md

        html_out = rb.to_html("Target Corp", "app.target.internal", sample)
        assert "<table>" in html_out and "SQL Error Exposure" in html_out

        sarif = rb.to_sarif("Target Corp", "app.target.internal", sample)
        assert sarif["version"] == "2.1.0"
        assert sarif["runs"][0]["results"][0]["level"] == "error"


class TestProxyRootCA:
    def test_root_ca_and_leaf_cert_generation(self, tmp_path):
        ca_crt, ca_key = ensure_root_ca(ca_dir=tmp_path)
        assert ca_crt.is_file() and ca_key.is_file()
        assert b"BEGIN CERTIFICATE" in ca_crt.read_bytes()

        leaf_crt, leaf_key = get_host_cert_paths("app.example.internal", ca_dir=tmp_path)
        assert leaf_crt.is_file() and leaf_key.is_file()
        assert b"BEGIN CERTIFICATE" in leaf_crt.read_bytes()

    def test_mitm_toggle(self):
        st = set_mitm_mode(True)
        assert st["mitm_enabled"] is True
        st2 = set_mitm_mode(False)
        assert st2["mitm_enabled"] is False
        assert get_proxy_status()["mitm_enabled"] is False


class TestWorkspaceReportCaFlaskAPIs:
    CSRF = secrets.token_hex(24)

    @pytest.fixture
    def client(self):
        app.config["TESTING"] = True
        with app.test_client() as client:
            with client.session_transaction() as sess:
                sess["authenticated"] = True
                sess["csrf_token"] = self.CSRF
            yield client

    def test_workspaces_and_reports_api(self, client):
        r = client.get("/api/workspaces")
        assert r.status_code == 200
        assert "workspaces" in r.get_json()

        r_exp = client.post(
            "/api/reports/export",
            json={"format": "sarif", "findings": [{"severity": "MEDIUM", "source": "test", "target": "127.0.0.1", "title": "Sample"}]},
            headers={"X-CSRF-Token": self.CSRF},
        )
        assert r_exp.status_code == 200
        data = r_exp.get_json()
        assert data["success"] is True
        assert json.loads(data["content"])["version"] == "2.1.0"

    def test_proxy_ca_download_api(self, client):
        r = client.get("/api/proxy/ca.crt")
        assert r.status_code == 200
        assert b"BEGIN CERTIFICATE" in r.data
