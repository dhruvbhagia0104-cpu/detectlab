"""A focused Sigma implementation: parse rules, evaluate them against events.

Supported:
  * detection selections as maps (AND of fields) or lists of maps (OR)
  * values as scalars or lists (OR), `*`/`?` wildcards, `null`
  * modifiers: contains, startswith, endswith, re, all, cased, exists, gt/gte/lt/lte
  * conditions: and / or / not / parentheses, `1 of sel*`, `all of sel*`, `1 of them`, `all of them`
  * correlation rules (Sigma v2): event_count and value_count with group-by + timespan
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import yaml


class SigmaError(ValueError):
    pass


# ---------------------------------------------------------------------------
# Field matchers
# ---------------------------------------------------------------------------

@dataclass
class FieldMatch:
    field: str
    modifiers: list[str]
    values: list

    def _get(self, event: dict):
        cur = event
        for part in self.field.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            elif isinstance(cur, dict):
                # case-insensitive field lookup, like most SIEMs
                hit = next((v for k, v in cur.items() if k.lower() == part.lower()), _MISSING)
                if hit is _MISSING:
                    return _MISSING
                cur = hit
            else:
                return _MISSING
        return cur

    def matches(self, event: dict) -> bool:
        val = self._get(event)
        mods = set(self.modifiers)
        if "exists" in mods:
            want = bool(self.values[0]) if self.values else True
            return (val is not _MISSING) == want
        if val is _MISSING:
            return any(v is None for v in self.values)
        results = [self._one(val, v, mods) for v in self.values]
        return all(results) if "all" in mods else any(results)

    @staticmethod
    def _one(val, expected, mods: set[str]) -> bool:
        if expected is None:
            return val is None or val == ""
        if mods & {"gt", "gte", "lt", "lte"}:
            try:
                a, b = float(val), float(expected)
            except (TypeError, ValueError):
                return False
            return ("gt" in mods and a > b) or ("gte" in mods and a >= b) or \
                   ("lt" in mods and a < b) or ("lte" in mods and a <= b)
        sval = val if isinstance(val, str) else ("true" if val is True else "false" if val is False else str(val))
        exp = str(expected)
        if "re" in mods:
            return re.search(exp, sval) is not None
        cased = "cased" in mods
        if not cased:
            sval, exp = sval.lower(), exp.lower()
        if not has_wildcard(exp):
            lit = unescape(exp)
            if "contains" in mods:
                return lit in sval
            if "startswith" in mods:
                return sval.startswith(lit)
            if "endswith" in mods:
                return sval.endswith(lit)
            return sval == lit
        body = glob_regex(exp)
        if "contains" in mods:
            rx = body
        elif "startswith" in mods:
            rx = "^" + body
        elif "endswith" in mods:
            rx = body + "$"
        else:
            rx = "^" + body + "$"
        return re.search(rx, sval, re.S) is not None


def has_wildcard(s: str) -> bool:
    """Unescaped * or ? (Sigma escapes them as \\* and \\?)."""
    i = 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s) and s[i + 1] in "*?\\":
            i += 2
            continue
        if s[i] in "*?":
            return True
        i += 1
    return False


def unescape(s: str) -> str:
    return re.sub(r"\\([*?\\])", r"\1", s)


def glob_regex(s: str) -> str:
    """Sigma wildcard pattern -> regex body (escaped wildcards stay literal)."""
    out, i = "", 0
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s) and s[i + 1] in "*?\\":
            out += re.escape(s[i + 1])
            i += 2
            continue
        out += ".*" if ch == "*" else "." if ch == "?" else re.escape(ch)
        i += 1
    return out


class _Missing:
    pass


_MISSING = _Missing()

KNOWN_MODS = {"contains", "startswith", "endswith", "re", "all", "cased", "exists", "gt", "gte", "lt", "lte"}


def _parse_selection(body) -> list[list[FieldMatch]]:
    """Returns OR-of-ANDs: [[FieldMatch, ...], ...]."""
    maps = body if isinstance(body, list) else [body]
    out = []
    for m in maps:
        if not isinstance(m, dict):
            raise SigmaError(f"keyword-only selections are not supported: {m!r}")
        group = []
        for key, value in m.items():
            fname, *mods = str(key).split("|")
            bad = set(mods) - KNOWN_MODS
            if bad:
                raise SigmaError(f"unsupported modifier(s) {bad} on {fname}")
            values = value if isinstance(value, list) else [value]
            group.append(FieldMatch(fname, mods, values))
        out.append(group)
    return out


# ---------------------------------------------------------------------------
# Condition grammar
# ---------------------------------------------------------------------------

TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _tokens(s: str) -> list[str]:
    pos, out = 0, []
    while pos < len(s):
        m = TOKEN_RE.match(s, pos)
        if not m:
            if s[pos:].strip():
                raise SigmaError(f"bad condition near {s[pos:]!r}")
            break
        out.append(m.group(1))
        pos = m.end()
    return out


@dataclass
class Node:
    op: str                          # and | or | not | sel
    children: list["Node"] = field(default_factory=list)
    name: str | None = None


def parse_condition(cond: str, names: list[str]) -> Node:
    toks = _tokens(cond)
    i = 0

    def expand(pattern: str) -> list[str]:
        if pattern == "them":
            return [n for n in names if not n.startswith("_")]
        hits = [n for n in names if fnmatch.fnmatchcase(n, pattern)]
        if not hits:
            raise SigmaError(f"condition references unknown selection {pattern!r}")
        return hits

    def peek():
        return toks[i].lower() if i < len(toks) else None

    def take():
        nonlocal i
        i += 1
        return toks[i - 1]

    def parse_or():
        left = parse_and()
        while peek() == "or":
            take()
            left = Node("or", [left, parse_and()])
        return left

    def parse_and():
        left = parse_not()
        while peek() == "and":
            take()
            left = Node("and", [left, parse_not()])
        return left

    def parse_not():
        if peek() == "not":
            take()
            return Node("not", [parse_not()])
        return parse_atom()

    def parse_atom():
        t = peek()
        if t is None:
            raise SigmaError("unexpected end of condition")
        if t == "(":
            take()
            n = parse_or()
            if peek() != ")":
                raise SigmaError("missing )")
            take()
            return n
        if t in ("1", "all") and i + 2 < len(toks) and toks[i + 1].lower() == "of":
            quant = take().lower()
            take()
            targets = [Node("sel", name=n) for n in expand(take())]
            return Node("or" if quant == "1" else "and", targets)
        name = take()
        if name not in names:
            raise SigmaError(f"condition references unknown selection {name!r}")
        return Node("sel", name=name)

    tree = parse_or()
    if i != len(toks):
        raise SigmaError(f"unexpected token {toks[i]!r} in condition")
    return tree


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

@dataclass
class Rule:
    path: str
    id: str
    title: str
    description: str
    level: str
    status: str
    tags: list[str]
    logsource: dict
    selections: dict[str, list[list[FieldMatch]]]
    condition: Node
    condition_text: str
    falsepositives: list[str]
    raw: dict
    correlation: dict | None = None
    base: "Rule | None" = None      # for correlation rules

    @property
    def techniques(self) -> list[str]:
        return sorted({t.split(".", 1)[1].upper() for t in self.tags
                       if re.match(r"^attack\.t\d{4}(\.\d{3})?$", t, re.I)})

    @property
    def tactics(self) -> list[str]:
        return [t.split(".", 1)[1] for t in self.tags
                if t.lower().startswith("attack.") and not re.match(r"^attack\.[tsg]\d{4}", t, re.I)]

    def match(self, event: dict) -> bool:
        return _eval(self.condition, self.selections, event)


def _eval(node: Node, sels: dict, event: dict) -> bool:
    if node.op == "sel":
        return any(all(fm.matches(event) for fm in group) for group in sels[node.name])
    if node.op == "not":
        return not _eval(node.children[0], sels, event)
    if node.op == "and":
        return all(_eval(c, sels, event) for c in node.children)
    return any(_eval(c, sels, event) for c in node.children)


def _parse_one(doc: dict, path: str) -> Rule:
    for key in ("title", "logsource"):
        if key not in doc:
            raise SigmaError(f"{path}: missing `{key}`")
    det = doc.get("detection") or {}
    cond = det.get("condition")
    if not cond:
        raise SigmaError(f"{path}: detection has no condition")
    if isinstance(cond, list):
        cond = " or ".join(f"({c})" for c in cond)
    sels = {k: _parse_selection(v) for k, v in det.items() if k not in ("condition", "timeframe")}
    return Rule(path=path, id=str(doc.get("id", "")), title=doc["title"], description=doc.get("description", ""),
                level=doc.get("level", "medium"), status=doc.get("status", "experimental"), tags=doc.get("tags") or [],
                logsource=doc["logsource"], selections=sels, condition=parse_condition(cond, list(sels)),
                condition_text=cond, falsepositives=doc.get("falsepositives") or [], raw=doc)


def load_rule(path: str | Path) -> Rule:
    """A rule file may hold one detection, or a correlation followed by its base detection (`---`)."""
    text = Path(path).read_text()
    docs = [d for d in yaml.safe_load_all(text) if d]
    if not docs:
        raise SigmaError(f"{path}: empty")
    corr_doc = next((d for d in docs if "correlation" in d), None)
    if corr_doc is None:
        return _parse_one(docs[0], str(path))
    base_docs = [d for d in docs if "correlation" not in d]
    if not base_docs:
        raise SigmaError(f"{path}: correlation needs its base detection in the same file")
    base = _parse_one(base_docs[0], str(path))
    corr = corr_doc["correlation"]
    if corr.get("type") not in ("event_count", "value_count"):
        raise SigmaError(f"{path}: only event_count and value_count correlations are supported")
    rule = Rule(path=str(path), id=str(corr_doc.get("id", base.id)), title=corr_doc["title"],
                description=corr_doc.get("description", base.description), level=corr_doc.get("level", base.level),
                status=corr_doc.get("status", base.status), tags=corr_doc.get("tags") or base.tags,
                logsource=base.logsource, selections=base.selections, condition=base.condition,
                condition_text=base.condition_text, falsepositives=corr_doc.get("falsepositives") or base.falsepositives,
                raw=corr_doc, correlation=corr, base=base)
    return rule


# ---------------------------------------------------------------------------
# Correlations
# ---------------------------------------------------------------------------

_SPAN = re.compile(r"^(\d+)([smhd])$")


def timespan(s: str) -> timedelta:
    m = _SPAN.match(str(s))
    if not m:
        raise SigmaError(f"bad timespan {s!r}")
    n, unit = int(m.group(1)), m.group(2)
    unit_name = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}[unit]
    return timedelta(**{unit_name: n})


def _ts(event: dict) -> datetime:
    raw = event.get("TimeGenerated") or event.get("timestamp")
    if not raw:
        raise SigmaError("correlation test events need a TimeGenerated field")
    return datetime.fromisoformat(str(raw).replace("Z", "+00:00"))


def _cmp(value: int, cond: dict) -> bool:
    ops = {"gt": value > cond.get("gt", 0), "gte": value >= cond.get("gte", 0),
           "lt": value < cond.get("lt", 0), "lte": value <= cond.get("lte", 0), "eq": value == cond.get("eq", 0)}
    return all(ops[k] for k in cond if k in ops)


def evaluate(rule: Rule, events: list[dict]) -> list[dict]:
    """Return alerts. Simple rules: one alert per matching event.
    Correlations: one alert per group whose sliding window meets the condition."""
    hits = [e for e in events if rule.match(e)]
    if not rule.correlation:
        return [{"event": e} for e in hits]
    corr = rule.correlation
    span = timespan(corr.get("timespan", "5m"))
    group_by = corr.get("group-by") or []
    cond = dict(corr.get("condition") or {"gte": 1})
    value_field = cond.pop("field", None)
    groups: dict[tuple, list[dict]] = {}
    for e in hits:
        key = tuple(str(FieldMatch(g, [], [])._get(e)) for g in group_by)
        groups.setdefault(key, []).append(e)
    alerts = []
    for key, evs in groups.items():
        evs.sort(key=_ts)
        start = 0
        for end in range(len(evs)):
            while _ts(evs[end]) - _ts(evs[start]) > span:
                start += 1
            window = evs[start:end + 1]
            if corr["type"] == "event_count":
                value = len(window)
            else:
                value = len({str(FieldMatch(value_field, [], [])._get(x)) for x in window})
            if _cmp(value, cond):
                alerts.append({"group": dict(zip(group_by, key)), "value": value,
                               "first": window[0].get("TimeGenerated"), "last": window[-1].get("TimeGenerated")})
                break
    return alerts
