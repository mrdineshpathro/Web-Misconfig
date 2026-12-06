"""Declarative scan profiles: ``wms.yml`` / ``wms.json`` (v2 feature 34).

One file describes a whole engagement, so nobody has to remember a 12-flag
command line:

    version: 1
    name: acme-quarterly
    defaults:
      modules: [tls, headers, cors, js, robots, paths]
      exclude: [ports]
      threads: 8
      timeout: 10
      rate_limit: 15
      fail_on: high
      output: reports/{host}-{date}.html
    targets:
      - https://www.example.com
      - https://api.example.com
        rate_limit: 5            # per-target override
        exclude: [paths]

Design notes
------------
* Only a flat, documented subset of YAML is accepted (no PyYAML dependency, no
  anchors, no multi-document). Nested mappings one level deep are supported
  because targets need overrides; anything deeper is rejected with an error
  rather than silently ignored.
* ``{host}``, ``{date}`` and ``{time}`` are expanded in ``output``.
* Unknown keys are rejected: a typo in a profile must not silently disable a
  module.
"""

import datetime
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .target import TargetError, parse_target

ALLOWED_DEFAULTS = {
    "modules", "exclude", "threads", "timeout", "rate_limit", "fail_on",
    "output", "allow_private", "active", "no_db", "suppress",
}
ALLOWED_TARGET_KEYS = {"url", "modules", "exclude", "rate_limit", "timeout",
                       "threads", "output", "allow_private"}
ALLOWED_TOP = {"version", "name", "defaults", "targets"}


class ProfileError(ValueError):
    """Raised for an invalid profile - a profile error stops the run."""


@dataclass
class TargetSpec:
    url: str
    overrides: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Profile:
    name: str = "default"
    defaults: Dict[str, Any] = field(default_factory=dict)
    targets: List[TargetSpec] = field(default_factory=list)
    source: str = ""

    def for_target(self, spec: TargetSpec) -> Dict[str, Any]:
        merged = dict(self.defaults)
        merged.update(spec.overrides)
        return merged

    def expand_output(self, pattern: str, host: str) -> str:
        today = datetime.date.today()
        return (pattern.replace("{host}", host)
                       .replace("{date}", today.isoformat())
                       .replace("{time}", datetime.datetime.now().strftime("%H%M%S")))

    def summary(self) -> dict:
        return {
            "source": self.source, "name": self.name,
            "targets": len(self.targets), "defaults": sorted(self.defaults),
        }


# --------------------------------------------------------------------------
# Minimal YAML reader (flat scalars, one level of nesting, lists)
# --------------------------------------------------------------------------
def _scalar(text: str) -> Any:
    text = text.strip()
    if not text:
        return ""
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_scalar(part) for part in inner.split(",")]
    low = text.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "~"):
        return None
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        pass
    return text


def _strip_comment(line: str) -> str:
    """Remove a trailing comment, respecting quotes."""
    out, quote = [], None
    for ch in line:
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            out.append(ch)
        elif ch == "#":
            break
        else:
            out.append(ch)
    return "".join(out).rstrip()


def _parse_yaml(content: str) -> Dict[str, Any]:
    data: Dict[str, Any] = {}
    section: Optional[str] = None          # "defaults" | "targets"
    current_target: Optional[Dict[str, Any]] = None

    for lineno, raw in enumerate(content.splitlines(), 1):
        line = _strip_comment(raw)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        text = line.strip()

        if indent == 0:
            if text.startswith("- "):
                raise ProfileError(f"line {lineno}: list item outside 'targets:'")
            key, _, value = text.partition(":")
            key = key.strip()
            if key not in ALLOWED_TOP:
                raise ProfileError(
                    f"line {lineno}: unknown top-level key {key!r} "
                    f"(allowed: {', '.join(sorted(ALLOWED_TOP))})")
            if value.strip():
                data[key] = _scalar(value)
                section = None
            else:
                section = key
                data[key] = [] if key == "targets" else {}
            continue

        if section == "defaults":
            key, _, value = text.partition(":")
            key = key.strip()
            if key not in ALLOWED_DEFAULTS:
                raise ProfileError(
                    f"line {lineno}: unknown default {key!r} "
                    f"(allowed: {', '.join(sorted(ALLOWED_DEFAULTS))})")
            data["defaults"][key] = _scalar(value)
            continue

        if section == "targets":
            if text.startswith("- "):
                current_target = {}
                data["targets"].append(current_target)
                text = text[2:].strip()
                if not text:
                    continue
                # `- https://example.com` is the common shorthand for a bare URL.
                if re.match(r"^https?://", text, re.I):
                    current_target["url"] = _scalar(text)
                    continue
            if current_target is None:
                raise ProfileError(f"line {lineno}: target entry must start with '- '")
            key, _, value = text.partition(":")
            key = key.strip()
            if key not in ALLOWED_TARGET_KEYS:
                raise ProfileError(
                    f"line {lineno}: unknown target key {key!r} "
                    f"(allowed: {', '.join(sorted(ALLOWED_TARGET_KEYS))})")
            if key == "url" and not value.strip():
                raise ProfileError(f"line {lineno}: target url cannot be empty")
            current_target[key] = _scalar(value)
            continue

        raise ProfileError(f"line {lineno}: unexpected indented content")

    return data


# --------------------------------------------------------------------------
# Loading + validation
# --------------------------------------------------------------------------
def load(path: str) -> Profile:
    if not os.path.isfile(path):
        raise ProfileError(f"profile not found: {path}")
    with open(path, encoding="utf-8") as fh:
        content = fh.read()
    try:
        if content.lstrip().startswith("{"):
            data = json.loads(content)
        else:
            data = _parse_yaml(content)
    except json.JSONDecodeError as exc:
        raise ProfileError(f"{path}: invalid JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise ProfileError(f"{path}: top level must be a mapping")

    profile = Profile(source=path, name=str(data.get("name") or "default"))
    profile.defaults = dict(data.get("defaults") or {})
    raw_targets = data.get("targets") or []
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ProfileError(f"{path}: 'targets' must be a non-empty list")

    for index, entry in enumerate(raw_targets, 1):
        if isinstance(entry, str):
            entry = {"url": entry}
        if not isinstance(entry, dict):
            raise ProfileError(f"{path}: target #{index} is not a mapping or string")
        url = str(entry.get("url") or "").strip()
        if not url:
            raise ProfileError(f"{path}: target #{index} has no url")
        try:
            parse_target(url)          # fails fast on a bad URL, before any network I/O
        except TargetError as exc:
            raise ProfileError(f"{path}: target #{index} {url!r}: {exc}") from exc
        overrides = {k: v for k, v in entry.items() if k != "url"}
        profile.targets.append(TargetSpec(url=url, overrides=overrides))

    _validate_defaults(profile)
    return profile


def _validate_defaults(profile: Profile) -> None:
    for key in ("threads", "timeout", "rate_limit"):
        if key in profile.defaults:
            value = profile.defaults[key]
            if not isinstance(value, (int, float)) or value <= 0:
                raise ProfileError(f"defaults.{key} must be a positive number")
    if "fail_on" in profile.defaults:
        allowed = {"none", "info", "low", "medium", "high", "critical"}
        if str(profile.defaults["fail_on"]).lower() not in allowed:
            raise ProfileError(f"defaults.fail_on must be one of {sorted(allowed)}")
    for key in ("modules", "exclude"):
        if key in profile.defaults and not isinstance(profile.defaults[key], (list, str)):
            raise ProfileError(f"defaults.{key} must be a list")


def skeleton() -> str:
    """Starter profile written by `wms profile --init`."""
    return """# WebMisconfigurationScanner scan profile (v2)
version: 1
name: my-engagement
defaults:
  modules: [tls, headers, cors, js, robots, paths]
  exclude: [ports]
  threads: 8
  timeout: 10
  rate_limit: 15
  fail_on: high
  output: reports/{host}-{date}.html
targets:
  - https://www.example.com
  - https://api.example.com
    rate_limit: 5
"""
