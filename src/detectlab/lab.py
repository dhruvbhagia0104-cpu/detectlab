"""Load the rule library, run every rule's tests, compile, and build the coverage report."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from . import __version__
from .attack import TACTICS, TECHNIQUES
from .kql import CompileError, table_for, to_kql
from .sigma import Rule, SigmaError, evaluate, load_rule


def _every(s: str) -> timedelta:
    m = re.match(r"^(\d+)([smh])$", str(s))
    if not m:
        raise SigmaError(f"bad `every` value {s!r}")
    unit = {"s": "seconds", "m": "minutes", "h": "hours"}[m.group(2)]
    return timedelta(**{unit: int(m.group(1))})


def expand_case(case: dict) -> list[dict]:
    """A test case has literal `events`, or a `generate` block:
        generate: {count, start, every, template: {...}, vary: {Field: "user{i}@x.com"}}"""
    events = list(case.get("events") or [])
    gen = case.get("generate")
    if gen:
        start = datetime.fromisoformat(str(gen["start"]).replace("Z", "+00:00"))
        step = _every(gen.get("every", "1s"))
        for i in range(int(gen["count"])):
            ev = dict(gen.get("template") or {})
            for k, pattern in (gen.get("vary") or {}).items():
                ev[k] = str(pattern).format(i=i + 1)
            ev.setdefault("TimeGenerated", (start + i * step).astimezone(timezone.utc).isoformat().replace("+00:00", "Z"))
            events.append(ev)
    return events


def run_tests(rule: Rule, tests_path: Path) -> list[dict]:
    if not tests_path.exists():
        return []
    spec = yaml.safe_load(tests_path.read_text()) or {}
    out = []
    for expect, key in ((True, "should_alert"), (False, "should_not_alert")):
        for case in spec.get(key) or []:
            events = expand_case(case)
            try:
                alerts = evaluate(rule, events)
                fired = bool(alerts)
                err = None
            except SigmaError as e:
                fired, alerts, err = False, [], str(e)
            out.append({
                "name": case.get("name", "(unnamed)"),
                "expect": "alert" if expect else "no alert",
                "fired": fired,
                "passed": err is None and fired == expect,
                "events": len(events),
                "alerts": alerts[:3] if rule.correlation else len(alerts),
                "sample": events[:3],
                "error": err,
            })
    return out


def load_library(rules_dir: str | Path) -> tuple[list[tuple[Rule, Path]], list[dict]]:
    rules, errors = [], []
    for path in sorted(Path(rules_dir).rglob("*.yml")):
        if path.name.endswith(".tests.yml"):
            continue
        try:
            rules.append((load_rule(path), path))
        except (SigmaError, yaml.YAMLError, KeyError) as e:
            errors.append({"file": str(path), "error": str(e)})
    return rules, errors


def build_report(rules_dir: str | Path) -> dict:
    root = Path(rules_dir)
    loaded, errors = load_library(root)
    rules_out = []
    for rule, path in loaded:
        tests = run_tests(rule, path.with_name(path.name[:-4] + ".tests.yml"))
        try:
            kql = to_kql(rule)
            table = table_for(rule.logsource)[0]
            compile_error = None
        except CompileError as e:
            kql, table, compile_error = None, None, str(e)
        unknown = [t for t in rule.techniques if t not in TECHNIQUES and t.split(".")[0] not in TECHNIQUES]
        rules_out.append({
            "id": rule.id,
            "title": rule.title,
            "description": rule.description.strip(),
            "level": rule.level,
            "status": rule.status,
            "file": str(path.relative_to(root.parent) if root.parent in path.parents else path),
            "logsource": rule.logsource,
            "table": table,
            "techniques": rule.techniques,
            "tactics": rule.tactics,
            "unknown_techniques": unknown,
            "correlation": rule.correlation,
            "falsepositives": rule.falsepositives,
            "sigma": path.read_text(),
            "kql": kql,
            "compile_error": compile_error,
            "tests": tests,
            "tests_passed": sum(t["passed"] for t in tests),
            "tests_total": len(tests),
            "healthy": compile_error is None and bool(tests) and all(t["passed"] for t in tests),
        })

    coverage = []
    for tid, (name, tactic) in TECHNIQUES.items():
        covering = [r for r in rules_out if tid in r["techniques"]
                    or any(t.startswith(tid + ".") for t in r["techniques"])]
        coverage.append({
            "technique": tid, "name": name, "tactic": tactic,
            "rules": [r["id"] for r in covering],
            "state": "none" if not covering else ("broken" if not all(r["healthy"] for r in covering) else "covered"),
        })
    covered = sum(1 for c in coverage if c["state"] == "covered")
    return {
        "tool_version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tactics": [{"id": k, "name": n} for k, n in TACTICS],
        "summary": {
            "rules": len(rules_out),
            "healthy": sum(r["healthy"] for r in rules_out),
            "tests": sum(r["tests_total"] for r in rules_out),
            "tests_passed": sum(r["tests_passed"] for r in rules_out),
            "untested": sum(1 for r in rules_out if not r["tests_total"]),
            "techniques_in_scope": len(coverage),
            "techniques_covered": covered,
            "load_errors": len(errors),
        },
        "rules": rules_out,
        "coverage": coverage,
        "load_errors": errors,
    }
