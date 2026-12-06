"""SQLite persistence for scan results.

schema.sql is the canonical schema (also usable from the sqlite3 CLI):
    sqlite3 scan_results.db < sql/schema.sql
This module applies the same schema idempotently and inserts one scan row per
run plus one row per finding, so results can be trended over time with plain
SQL (see sql/summary_queries.sql).
"""

import os
import sqlite3
import time
from typing import Dict, List, Optional

from .findings import Finding

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DB = os.path.join(ROOT, "scan_results.db")
SCHEMA_FILE = os.path.join(ROOT, "sql", "schema.sql")


def _schema() -> str:
    if os.path.isfile(SCHEMA_FILE):
        with open(SCHEMA_FILE, encoding="utf-8") as fh:
            return fh.read()
    return _FALLBACK_SCHEMA


_FALLBACK_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    target TEXT NOT NULL,
    scheme TEXT,
    host TEXT,
    port INTEGER,
    risk_score INTEGER DEFAULT 0,
    grade TEXT,
    authorized_by TEXT,
    tool_version TEXT,
    modules_run TEXT,
    modules_skipped TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    check_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT,
    url TEXT,
    evidence TEXT,
    remediation TEXT,
    reference TEXT,
    module TEXT,
    cwe TEXT,
    cvss REAL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(severity);
"""


class Store:
    """Thin wrapper: opening the DB never raises, failures are reported as strings."""

    def __init__(self, path: str = DEFAULT_DB):
        self.path = path
        self.error: Optional[str] = None
        self.conn: Optional[sqlite3.Connection] = None
        try:
            self.conn = sqlite3.connect(path, timeout=10)
            self.conn.execute("PRAGMA foreign_keys = ON")
            self.conn.executescript(_schema())
            self.conn.commit()
        except sqlite3.Error as exc:
            self.error = f"sqlite: {exc}"
            self.conn = None

    def save_scan(self, meta: dict, findings: List[Finding],
                  modules: List[dict]) -> Optional[int]:
        if not self.conn:
            return None
        try:
            cur = self.conn.execute(
                """INSERT INTO scans (started_at, finished_at, target, scheme, host,
                       port, risk_score, grade, authorized_by, tool_version,
                       modules_run, modules_skipped)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    meta.get("started_at"), meta.get("finished_at"), meta.get("target"),
                    meta.get("scheme"), meta.get("host"), meta.get("port"),
                    meta.get("risk_score", 0), meta.get("grade", ""),
                    meta.get("authorized_by", ""), meta.get("tool_version", ""),
                    ",".join(m["name"] for m in modules if m.get("ok")),
                    ",".join(m["name"] for m in modules if m.get("skipped")),
                ),
            )
            scan_id = cur.lastrowid
            # module_runs: useful for "which module has been failing for weeks?"
            self.conn.executemany(
                """INSERT INTO module_runs (scan_id, name, ok, skipped, reason, duration)
                   VALUES (?,?,?,?,?,?)""",
                [(scan_id, m.get("name", "?"), int(bool(m.get("ok"))),
                  int(bool(m.get("skipped"))), (m.get("reason") or "")[:240],
                  float(m.get("duration") or 0))
                 for m in modules],
            )
            self.conn.executemany(
                """INSERT INTO findings (scan_id, check_id, title, severity, category,
                       url, evidence, remediation, reference, module, cwe, cvss)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                [(scan_id, f.id, f.title, f.severity, f.category, f.url, f.evidence,
                  f.remediation, f.reference, f.module, f.cwe, f.cvss)
                 for f in findings],
            )
            self.conn.commit()
            return scan_id
        except sqlite3.Error as exc:
            self.error = f"sqlite insert failed: {exc}"
            return None

    def close(self):
        if self.conn:
            self.conn.close()
            self.conn = None


def record(meta: dict, findings: List[Finding], modules: List[dict],
           path: str = DEFAULT_DB) -> Dict[str, object]:
    store = Store(path)
    scan_id = store.save_scan(meta, findings, modules)
    err = store.error
    store.close()
    return {"db": path, "scan_id": scan_id, "error": err}


def quick_summary(path: str = DEFAULT_DB) -> List[tuple]:
    """Run the built-in summary query (used by --show-stats)."""
    if not os.path.isfile(path):
        return []
    try:
        with sqlite3.connect(path) as conn:
            cur = conn.execute(
                """SELECT s.id, s.target, s.risk_score, s.grade, s.finished_at,
                          COUNT(f.id), SUM(f.severity='critical'), SUM(f.severity='high')
                   FROM scans s LEFT JOIN findings f ON f.scan_id = s.id
                   GROUP BY s.id ORDER BY s.id DESC LIMIT 20""")
            return cur.fetchall()
    except sqlite3.Error:
        return []


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
