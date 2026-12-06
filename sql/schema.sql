-- WebMisconfigScanner - SQLite schema
-- Usage:  sqlite3 scan_results.db < sql/schema.sql
-- The Python scanner applies this file automatically (wmscore/db.py), so you
-- only need it when creating the database by hand or for tooling.

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS scans (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at     TEXT    NOT NULL,            -- ISO-8601 UTC
    finished_at    TEXT,
    target         TEXT    NOT NULL,            -- full URL that was authorised
    scheme         TEXT,
    host           TEXT,
    port           INTEGER,
    risk_score     INTEGER DEFAULT 0,          -- 0-100
    grade          TEXT,                        -- A..F
    authorized_by  TEXT,                        -- how authorisation was confirmed
    tool_version   TEXT,
    modules_run    TEXT,                        -- csv
    modules_skipped TEXT                       -- csv + reason
);

CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    check_id    TEXT    NOT NULL,              -- HDR-CSP, PATH-001, TLS-WEAK ...
    title       TEXT    NOT NULL,
    severity    TEXT    NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
    category    TEXT,
    url         TEXT,
    evidence    TEXT,
    remediation TEXT,
    reference   TEXT,
    module      TEXT,
    cwe         TEXT,
    cvss        REAL
);

CREATE TABLE IF NOT EXISTS module_runs (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id   INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    name      TEXT NOT NULL,
    ok        INTEGER,
    skipped   INTEGER,
    reason    TEXT,
    duration  REAL
);

CREATE INDEX IF NOT EXISTS idx_findings_scan     ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_check    ON findings(check_id);
CREATE INDEX IF NOT EXISTS idx_scans_target      ON scans(host);

-- Convenience view used by the report footer and summary queries.
CREATE VIEW IF NOT EXISTS v_scan_summary AS
SELECT s.id, s.target, s.started_at, s.risk_score, s.grade,
       COUNT(f.id)                                            AS finding_count,
       SUM(CASE WHEN f.severity = 'critical' THEN 1 ELSE 0 END) AS critical,
       SUM(CASE WHEN f.severity = 'high'     THEN 1 ELSE 0 END) AS high,
       SUM(CASE WHEN f.severity = 'medium'   THEN 1 ELSE 0 END) AS medium,
       SUM(CASE WHEN f.severity = 'low'      THEN 1 ELSE 0 END) AS low,
       SUM(CASE WHEN f.severity = 'info'     THEN 1 ELSE 0 END) AS info
FROM scans s
LEFT JOIN findings f ON f.scan_id = s.id
GROUP BY s.id;
