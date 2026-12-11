# -*- coding: utf-8 -*-
"""
Cyber Hashira — Workspace & Persistent SQLite Evidence Manager (Item 1)
Manages isolated security engagement workspaces, authorized target scopes,
and persistent storage of findings across Repeater, Recon, Vuln, and Port Scans.
"""

import datetime
import json
import sqlite3
import uuid
from pathlib import Path
from typing import Dict, Any, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = REPO_ROOT / "evidence_vault" / "workspaces.db"


class WorkspaceManager:
    """SQLite-backed workspace and finding persistence manager."""

    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS workspaces (
                    id TEXT PRIMARY KEY,
                    name TEXT UNIQUE NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    authorized_targets TEXT NOT NULL DEFAULT '[]',
                    is_active INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    target TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'INFO',
                    details TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
                )
            """)
            row = conn.execute("SELECT COUNT(*) AS cnt FROM workspaces").fetchone()
            if row["cnt"] == 0:
                now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                conn.execute(
                    "INSERT INTO workspaces (id, name, description, authorized_targets, is_active, created_at) VALUES (?, ?, ?, ?, 1, ?)",
                    ("default", "Default Lab Workspace", "Local authorized lab & testing scope", json.dumps(["127.0.0.1", "localhost"]), now),
                )
            conn.commit()

    @staticmethod
    def _row_to_ws(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "description": row["description"],
            "authorized_targets": json.loads(row["authorized_targets"] or "[]"),
            "is_active": bool(row["is_active"]),
            "created_at": row["created_at"],
        }

    def list_workspaces(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM workspaces ORDER BY is_active DESC, created_at DESC").fetchall()
            return [self._row_to_ws(r) for r in rows]

    def get_active_workspace(self) -> Dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM workspaces WHERE is_active = 1 LIMIT 1").fetchone()
            if not row:
                row = conn.execute("SELECT * FROM workspaces LIMIT 1").fetchone()
            return self._row_to_ws(row)

    def create_workspace(
        self,
        name: str,
        description: str = "",
        authorized_targets: Optional[List[str]] = None,
        activate: bool = True,
    ) -> Dict[str, Any]:
        name = (name or "").strip()
        if not name:
            return {"success": False, "error": "Workspace name is required."}

        ws_id = str(uuid.uuid4())[:8]
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        targets = [t.strip() for t in (authorized_targets or []) if t and t.strip()]

        try:
            with self._connect() as conn:
                if activate:
                    conn.execute("UPDATE workspaces SET is_active = 0")
                conn.execute(
                    "INSERT INTO workspaces (id, name, description, authorized_targets, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (ws_id, name, description.strip(), json.dumps(targets), 1 if activate else 0, now),
                )
                conn.commit()
            return {
                "success": True,
                "workspace": {
                    "id": ws_id,
                    "name": name,
                    "description": description.strip(),
                    "authorized_targets": targets,
                    "is_active": activate,
                    "created_at": now,
                },
            }
        except sqlite3.IntegrityError:
            return {"success": False, "error": f"Workspace '{name}' already exists."}

    def set_active_workspace(self, workspace_id: str) -> Dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM workspaces WHERE id = ?", (workspace_id,)).fetchone()
            if not row:
                return {"success": False, "error": f"Workspace '{workspace_id}' not found."}
            conn.execute("UPDATE workspaces SET is_active = 0")
            conn.execute("UPDATE workspaces SET is_active = 1 WHERE id = ?", (workspace_id,))
            conn.commit()
        return {"success": True, "workspace": self.get_active_workspace()}

    def add_finding(
        self,
        source: str,
        target: str,
        title: str,
        severity: str = "INFO",
        details: Optional[Dict[str, Any]] = None,
        workspace_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        ws_id = workspace_id or self.get_active_workspace()["id"]
        finding_id = str(uuid.uuid4())[:10]
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO findings (id, workspace_id, source, target, title, severity, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (finding_id, ws_id, source, target, title, severity.upper(), json.dumps(details or {}, ensure_ascii=False), now),
            )
            conn.commit()
        return {"id": finding_id, "workspace_id": ws_id, "source": source, "target": target, "title": title, "severity": severity.upper(), "created_at": now}

    def list_findings(self, workspace_id: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
        ws_id = workspace_id or self.get_active_workspace()["id"]
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM findings WHERE workspace_id = ? ORDER BY created_at DESC LIMIT ?",
                (ws_id, limit),
            ).fetchall()
            out = []
            for r in rows:
                out.append({
                    "id": r["id"],
                    "workspace_id": r["workspace_id"],
                    "source": r["source"],
                    "target": r["target"],
                    "title": r["title"],
                    "severity": r["severity"],
                    "details": json.loads(r["details"] or "{}"),
                    "created_at": r["created_at"],
                })
            return out

    def clear_findings(self, workspace_id: Optional[str] = None) -> int:
        ws_id = workspace_id or self.get_active_workspace()["id"]
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM findings WHERE workspace_id = ?", (ws_id,))
            conn.commit()
            return cur.rowcount
