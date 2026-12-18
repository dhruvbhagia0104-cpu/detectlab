"""Compile Sigma rules to KQL for Microsoft Sentinel, and to deployable analytics rules."""

from __future__ import annotations

import re

from .sigma import FieldMatch, Node, Rule, glob_regex, has_wildcard, timespan, unescape

# logsource -> (table, extra filter)
TABLES = {
    ("azure", "signinlogs", None): ("SigninLogs", None),
    ("azure", "auditlogs", None): ("AuditLogs", None),
    ("azure", "activitylogs", None): ("AzureActivity", None),
    ("m365", "exchange", None): ("OfficeActivity", 'OfficeWorkload == "Exchange"'),
    ("windows", None, "process_creation"): ("SecurityEvent", "EventID == 4688"),
}

SEVERITY = {"informational": "Informational", "low": "Low", "medium": "Medium", "high": "High", "critical": "High"}


class CompileError(ValueError):
    pass


def table_for(logsource: dict) -> tuple[str, str | None]:
    key = (logsource.get("product"), logsource.get("service"), logsource.get("category"))
    if key not in TABLES:
        raise CompileError(f"no Sentinel table mapping for logsource {logsource}")
    return TABLES[key]


def _q(s) -> str:
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _field(name: str) -> str:
    if "." in name:
        return f"tostring({name})"
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
        return f"['{name}']"
    return name


def _value_expr(f: str, mods: set[str], v) -> str:
    cs = "cased" in mods
    if v is None:
        return f"isempty({f})"
    if mods & {"gt", "gte", "lt", "lte"}:
        op = ">" if "gt" in mods else ">=" if "gte" in mods else "<" if "lt" in mods else "<="
        return f"toreal({f}) {op} {float(v):g}"
    s = str(v)
    if "re" in mods:
        return f"{f} matches regex {_q(s)}"
    flag = "" if cs else "(?i)"
    for mod, op in (("contains", "contains"), ("startswith", "startswith"), ("endswith", "endswith")):
        if mod in mods:
            if has_wildcard(s):
                rx = glob_regex(s)
                rx = "^" + rx if mod == "startswith" else rx + "$" if mod == "endswith" else rx
                return f"{f} matches regex {_q(flag + rx)}"
            return f"{f} {op}{'_cs' if cs else ''} {_q(unescape(s))}"
    if has_wildcard(s):
        return f"{f} matches regex {_q(flag + '^' + glob_regex(s) + '$')}"
    return f"{f} {'==' if cs else '=~'} {_q(unescape(s))}"


def _fm_expr(fm: FieldMatch) -> str:
    f = _field(fm.field)
    mods = set(fm.modifiers)
    if "exists" in mods:
        want = bool(fm.values[0]) if fm.values else True
        return f"isnotempty({f})" if want else f"isempty({f})"
    plain = not (mods - {"cased"}) and all(v is not None and not has_wildcard(str(v)) for v in fm.values)
    if plain and len(fm.values) > 1:
        op = "in" if "cased" in mods else "in~"
        return f"{f} {op} ({', '.join(_q(unescape(str(v))) for v in fm.values)})"
    parts = [_value_expr(f, mods, v) for v in fm.values]
    if len(parts) == 1:
        return parts[0]
    joiner = " and " if "all" in mods else " or "
    return "(" + joiner.join(parts) + ")"


def _node_expr(node: Node, sels: dict) -> str:
    if node.op == "sel":
        groups = []
        for group in sels[node.name]:
            fe = [_fm_expr(fm) for fm in group]
            groups.append(fe[0] if len(fe) == 1 else "(" + " and ".join(fe) + ")")
        return groups[0] if len(groups) == 1 else "(" + " or ".join(groups) + ")"
    if node.op == "not":
        return f"not({_node_expr(node.children[0], sels)})"
    inner = f" {node.op} ".join(_node_expr(c, sels) for c in node.children)
    return f"({inner})"


def _strip_outer(expr: str) -> str:
    if not (expr.startswith("(") and expr.endswith(")")):
        return expr
    depth = 0
    for i, ch in enumerate(expr):
        depth += ch == "("
        depth -= ch == ")"
        if depth == 0 and i < len(expr) - 1:
            return expr
    return expr[1:-1]


def to_kql(rule: Rule) -> str:
    table, prefilter = table_for(rule.logsource)
    lines = [table]
    if prefilter:
        lines.append(f"| where {prefilter}")
    lines.append(f"| where {_strip_outer(_node_expr(rule.condition, rule.selections))}")
    if rule.correlation:
        c = rule.correlation
        span = timespan(c.get("timespan", "5m"))
        minutes = int(span.total_seconds() // 60) or 1
        by = [_field(g) for g in c.get("group-by") or []]
        cond = dict(c.get("condition") or {"gte": 1})
        value_field = cond.pop("field", None)
        if c["type"] == "event_count":
            agg, name = "count()", "EventCount"
        else:
            agg, name = f"dcount({_field(value_field)})", "DistinctCount"
        lines.append(f"| summarize {name} = {agg}, FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)"
                     f" by {', '.join(by + [f'bin(TimeGenerated, {minutes}m)'])}")
        ops = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<=", "eq": "=="}
        tests = [f"{name} {ops[k]} {v}" for k, v in cond.items() if k in ops]
        lines.append(f"| where {' and '.join(tests)}")
    return "\n".join(lines)


def _tactic_name(t: str) -> str:
    return "".join(w.capitalize() for w in t.split("_"))


def to_arm(rules: list[Rule]) -> dict:
    """A deployable ARM template with one Sentinel scheduled analytics rule per Sigma rule."""
    resources = []
    for r in rules:
        period = "PT1H"
        if r.correlation:
            minutes = max(60, int(timespan(r.correlation.get("timespan", "5m")).total_seconds() // 60))
            period = f"PT{minutes // 60}H" if minutes % 60 == 0 else f"PT{minutes}M"
        resources.append({
            "type": "Microsoft.SecurityInsights/alertRules",
            "apiVersion": "2023-02-01",
            "name": r.id,
            "scope": "[format('Microsoft.OperationalInsights/workspaces/{0}', parameters('workspaceName'))]",
            "kind": "Scheduled",
            "properties": {
                "displayName": r.title,
                "description": r.description.strip(),
                "severity": SEVERITY.get(r.level, "Medium"),
                "enabled": True,
                "query": to_kql(r),
                "queryFrequency": "PT1H",
                "queryPeriod": period,
                "triggerOperator": "GreaterThan",
                "triggerThreshold": 0,
                "suppressionDuration": "PT1H",
                "suppressionEnabled": False,
                "tactics": sorted({_tactic_name(t) for t in r.tactics}),
                "techniques": sorted({t.split(".")[0] for t in r.techniques}),
                "eventGroupingSettings": {"aggregationKind": "AlertPerResult"},
            },
        })
    return {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "parameters": {"workspaceName": {"type": "string",
                                         "metadata": {"description": "Log Analytics workspace with Microsoft Sentinel"}}},
        "resources": resources,
    }
