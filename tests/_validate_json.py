#!/usr/bin/env python3
"""Validate a module's stdout: exit 0 and print a summary when it is good JSON."""
import json
import sys

raw = sys.stdin.read()
start = raw.find("{")
if start < 0:
    print("no JSON object on stdout")
    sys.exit(1)
try:
    data = json.loads(raw[start:])
except json.JSONDecodeError as exc:
    print("invalid JSON: %s" % exc)
    sys.exit(1)
if not isinstance(data, dict):
    print("top level is not an object")
    sys.exit(1)
if "findings" not in data:
    print('missing "findings" key')
    sys.exit(1)
findings = data.get("findings") or []
if not isinstance(findings, list):
    print('"findings" is not a list')
    sys.exit(1)
bad = [f for f in findings if not isinstance(f, dict) or "title" not in f]
if bad:
    print("finding without a title: %r" % (bad[0],))
    sys.exit(1)
print("ok=%s findings=%d data_keys=%d" % (
    data.get("ok"), len(findings), len(data.get("data") or {})))
