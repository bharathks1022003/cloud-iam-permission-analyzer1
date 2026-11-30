"""Small SQLite persistence layer for report history."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any
from uuid import uuid4


def database_path() -> Path:
    configured = os.getenv("IAM_ANALYZER_DB", "data/iam_analyzer.db")
    return Path(configured)


def _connect() -> sqlite3.Connection:
    path = database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    return connection


def init_db() -> None:
    with _connect() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id TEXT PRIMARY KEY,
                source_name TEXT NOT NULL,
                analyzed_at TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                finding_count INTEGER NOT NULL,
                policy_hash TEXT NOT NULL,
                report_json TEXT NOT NULL
            )
            """
        )
        connection.execute("CREATE INDEX IF NOT EXISTS idx_reports_analyzed_at ON reports(analyzed_at DESC)")


def save_report(report: dict[str, Any]) -> dict[str, Any]:
    init_db()
    report_id = str(uuid4())
    report_with_id = {"id": report_id, **report}
    summary = report["summary"]
    with _connect() as connection:
        connection.execute(
            """
            INSERT INTO reports (id, source_name, analyzed_at, risk_score, risk_level, finding_count, policy_hash, report_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report_id,
                report["source_name"],
                report["analyzed_at"],
                report["risk_score"],
                report["risk_level"],
                summary["finding_count"],
                report["policy_hash"],
                json.dumps(report_with_id),
            ),
        )
    return report_with_id


def list_reports(limit: int = 20) -> list[dict[str, Any]]:
    init_db()
    safe_limit = min(max(int(limit), 1), 100)
    with _connect() as connection:
        rows = connection.execute(
            "SELECT id, source_name, analyzed_at, risk_score, risk_level, finding_count, policy_hash FROM reports ORDER BY analyzed_at DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_report(report_id: str) -> dict[str, Any] | None:
    init_db()
    with _connect() as connection:
        row = connection.execute("SELECT report_json FROM reports WHERE id = ?", (report_id,)).fetchone()
    return json.loads(row["report_json"]) if row else None

