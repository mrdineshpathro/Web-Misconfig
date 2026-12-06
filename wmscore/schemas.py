"""Draft-07 JSON Schemas for the v2 report and evidence bundle.

``--format json`` output is validated against ``REPORT_SCHEMA`` in the test
suite, so a field rename cannot silently break a consumer. The schema is
deliberately *permissive* about extra properties (v1 consumers keep working)
but strict about the fields the tool promises.
"""

import json
from typing import Dict

FINDING_SCHEMA: Dict = {
    "type": "object",
    "required": ["id", "title", "severity", "category", "url", "module",
                 "confidence", "tier"],
    "properties": {
        "id": {"type": "string", "pattern": "^[A-Z0-9][A-Z0-9_.-]*$"},
        "title": {"type": "string", "minLength": 1},
        "severity": {"enum": ["critical", "high", "medium", "low", "info"]},
        "confidence": {"enum": ["certain", "firm", "tentative"]},
        "tier": {"enum": ["A", "B", "C"]},
        "category": {"type": "string"},
        "url": {"type": "string"},
        "evidence": {"type": "string"},
        "remediation": {"type": "string"},
        "reference": {"type": "string"},
        "module": {"type": "string"},
        "cwe": {"type": ["string", "null"]},
        "cvss": {"type": ["number", "null"]},
        "hint": {"type": "string"},
        "suppressed": {"type": "boolean"},
        "suppression_reason": {"type": "string"},
        "evidence_id": {"type": ["string", "null"]},
    },
    "additionalProperties": True,
}

REPORT_SCHEMA: Dict = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "WebMisconfigurationScanner report v2",
    "type": "object",
    "required": ["tool", "version", "generated_at", "target", "risk_score",
                 "grade", "summary", "findings"],
    "properties": {
        "tool": {"type": "string"},
        "version": {"type": "string", "pattern": r"^\d+\.\d+\.\d+$"},
        "schema": {"const": "wms/report/2"},
        "generated_at": {"type": "string"},
        "target": {
            "type": "object",
            "required": ["url", "host", "scheme", "port"],
        },
        "risk_score": {"type": "integer", "minimum": 0, "maximum": 100},
        "grade": {"enum": ["A", "B", "C", "D", "E", "F"]},
        "summary": {
            "type": "object",
            "required": ["critical", "high", "medium", "low", "info"],
        },
        "confidence_summary": {"type": "object"},
        "tier_summary": {"type": "object"},
        "scope": {"type": ["object", "null"]},
        "suppression": {"type": ["object", "null"]},
        "baseline": {"type": ["object", "null"]},
        "edge": {"type": ["object", "null"]},
        "kali": {
            "type": ["object", "null"],
            "properties": {
                "enabled": {"type": "boolean"},
                "profile": {"enum": ["quick", "standard", "deep"]},
                "discovery": {"type": "boolean"},
                "tools_run": {"type": "array", "items": {"type": "string"}},
                "tools": {"type": "array"},
                "skipped": {"type": "array"},
                "corroborated": {"type": "array"},
                "created": {"type": "array"},
                "disagreements": {"type": "array"},
                "tech": {"type": "object"},
                "discovered": {"type": "array"},
            },
        },
        "corroboration": {"enum": ["none", "partial", "strong"]},
        "modules": {"type": "array"},
        "findings": {"type": "array", "items": FINDING_SCHEMA},
    },
    "additionalProperties": True,
}

EVIDENCE_SCHEMA: Dict = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "WebMisconfigurationScanner evidence bundle v1",
    "type": "object",
    "required": ["schema", "finding", "request", "response", "assertion"],
    "properties": {
        "schema": {"const": "wms/evidence/1"},
        "finding": {"type": "object", "required": ["id", "url", "severity"]},
        "request": {"type": "object", "required": ["method", "url"]},
        "response": {"type": "object", "required": ["status", "headers"]},
        "assertion": {"type": "string"},
        "replay": {"type": "string", "pattern": "^curl "},
    },
    "additionalProperties": True,
}


def write_all(directory: str) -> Dict[str, str]:
    """Write the three schemas to ``directory`` (used by `make schemas`)."""
    import os
    os.makedirs(directory, exist_ok=True)
    paths = {}
    for name, schema in (("report-v2.json", REPORT_SCHEMA),
                         ("evidence-v1.json", EVIDENCE_SCHEMA),
                         ("finding-v2.json", FINDING_SCHEMA)):
        path = os.path.join(directory, name)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(schema, fh, indent=2, sort_keys=True)
        paths[name] = path
    return paths
