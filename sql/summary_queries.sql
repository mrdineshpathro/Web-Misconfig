-- Handy queries for scan_results.db
-- Run one at a time:  sqlite3 -header -column scan_results.db < this_file
-- or interactively:   sqlite3 -header -column scan_results.db

-- 1. One line per scan (uses the v_scan_summary view)
SELECT id, target, grade, risk_score, finding_count, critical, high, medium
FROM v_scan_summary ORDER BY id DESC;

-- 2. All critical/high findings of the latest scan
SELECT check_id, severity, url, title
FROM findings
WHERE scan_id = (SELECT MAX(id) FROM scans) AND severity IN ('critical','high')
ORDER BY severity, check_id;

-- 3. Which checks fire most often across all targets (your environment's
--    systemic problems)
SELECT check_id, severity, COUNT(*) AS hits, COUNT(DISTINCT scan_id) AS scans
FROM findings GROUP BY check_id, severity ORDER BY hits DESC;

-- 4. Severity distribution for one host over time
SELECT s.id, s.started_at, f.severity, COUNT(*) AS n
FROM scans s JOIN findings f ON f.scan_id = s.id
WHERE s.host = :host
GROUP BY s.id, f.severity ORDER BY s.id;

-- 5. Risk-score trend (average per day)
SELECT substr(started_at, 1, 10) AS day, COUNT(*) AS scans,
       ROUND(AVG(risk_score), 1) AS avg_score, MIN(grade) AS worst_grade
FROM scans GROUP BY day ORDER BY day DESC;

-- 6. Findings grouped by the module that produced them (module health check)
SELECT module, COUNT(*) AS findings, SUM(severity='high') AS high,
       SUM(severity='critical') AS critical
FROM findings GROUP BY module ORDER BY findings DESC;

-- 7. Targets with the longest unchanged critical finding (needs >1 scan)
SELECT host, check_id, COUNT(*) AS consecutive_scans, MAX(s.started_at) AS last_seen
FROM findings f JOIN scans s ON s.id = f.scan_id
WHERE f.severity IN ('critical','high')
GROUP BY host, check_id HAVING consecutive_scans > 1
ORDER BY consecutive_scans DESC;

-- 8. Delete scans older than 90 days
-- DELETE FROM scans WHERE started_at < datetime('now','-90 day');
