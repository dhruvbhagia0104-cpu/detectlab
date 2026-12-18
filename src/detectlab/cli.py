"""detectlab command line.

    detectlab test                 # run every rule's tests (non-zero exit on failure)
    detectlab build -o out/        # KQL files, Sentinel ARM template, coverage report
    detectlab show RULE            # print one rule's KQL
    detectlab serve                # dashboard
    detectlab export-site _site    # static dashboard for GitHub Pages
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .kql import to_arm
from .lab import build_report, load_library

DEFAULT_RULES = "rules"


def _print_report(r: dict, verbose: bool) -> None:
    s = r["summary"]
    for rule in r["rules"]:
        mark = "✅" if rule["healthy"] else "❌"
        print(f"{mark} {rule['title']}  ({rule['tests_passed']}/{rule['tests_total']} tests)")
        for t in rule["tests"]:
            if verbose or not t["passed"]:
                status = "pass" if t["passed"] else "FAIL"
                print(f"     [{status}] expected {t['expect']}, got {'alert' if t['fired'] else 'no alert'}: {t['name']}"
                      + (f" ({t['error']})" if t["error"] else ""))
        if rule["compile_error"]:
            print(f"     compile error: {rule['compile_error']}")
        if not rule["tests_total"]:
            print("     no tests: add a .tests.yml next to the rule")
    for e in r["load_errors"]:
        print(f"❌ {e['file']}: {e['error']}")
    print(f"\n{s['healthy']}/{s['rules']} rules healthy, {s['tests_passed']}/{s['tests']} tests passed, "
          f"{s['techniques_covered']}/{s['techniques_in_scope']} ATT&CK techniques covered")


def cmd_test(a) -> int:
    r = build_report(a.rules)
    _print_report(r, a.verbose)
    s = r["summary"]
    ok = s["healthy"] == s["rules"] and not s["load_errors"]
    return 0 if ok else 1


def cmd_build(a) -> int:
    r = build_report(a.rules)
    out = Path(a.out)
    (out / "kql").mkdir(parents=True, exist_ok=True)
    loaded, _ = load_library(a.rules)
    healthy = {x["id"] for x in r["rules"] if x["healthy"]}
    deploy = [rule for rule, _ in loaded if rule.id in healthy or a.include_unhealthy]
    for x in r["rules"]:
        if x["kql"]:
            name = Path(x["file"]).stem
            (out / "kql" / f"{name}.kql").write_text(f"// {x['title']}\n// {', '.join(x['techniques'])}\n{x['kql']}\n")
    (out / "sentinel-analytics-rules.json").write_text(json.dumps(to_arm(deploy), indent=2))
    (out / "report.json").write_text(json.dumps(r, indent=1))
    print(f"wrote {len(r['rules'])} KQL queries, an ARM template with {len(deploy)} analytics rule(s), and report.json to {out}")
    skipped = len(r["rules"]) - len(deploy)
    if skipped:
        print(f"skipped {skipped} rule(s) with failing or missing tests (use --include-unhealthy to override)")
    return 0


def cmd_show(a) -> int:
    r = build_report(a.rules)
    for x in r["rules"]:
        if a.rule.lower() in (x["id"].lower(), Path(x["file"]).stem.lower()) or a.rule.lower() in x["title"].lower():
            print(x["kql"] or x["compile_error"])
            return 0
    print(f"no rule matching {a.rule!r}", file=sys.stderr)
    return 2


def cmd_serve(a) -> int:
    import uvicorn
    from .server import create_app
    print(f"detectlab dashboard → http://{a.host}:{a.port}", file=sys.stderr)
    uvicorn.run(create_app(Path(a.rules)), host=a.host, port=a.port, log_level="warning")
    return 0


def cmd_export(a) -> int:
    import shutil
    from .server import WEB_DIST
    if not WEB_DIST.exists():
        print("dashboard not built: cd web && npm ci && npm run build", file=sys.stderr)
        return 2
    out = Path(a.out)
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(WEB_DIST, out)
    (out / "api").mkdir()
    (out / "api" / "report.json").write_text(json.dumps(build_report(a.rules)))
    (out / ".nojekyll").write_text("")
    print(f"exported dashboard to {out}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="detectlab", description="Detection-as-code for Microsoft Sentinel")
    p.add_argument("--rules", default=DEFAULT_RULES, help="rules directory (default: ./rules)")
    sub = p.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("test", help="run all rule tests")
    t.add_argument("-v", "--verbose", action="store_true")
    t.set_defaults(func=cmd_test)
    b = sub.add_parser("build", help="compile KQL + Sentinel ARM template")
    b.add_argument("-o", "--out", default="dist")
    b.add_argument("--include-unhealthy", action="store_true")
    b.set_defaults(func=cmd_build)
    s = sub.add_parser("show", help="print a rule's KQL")
    s.add_argument("rule")
    s.set_defaults(func=cmd_show)
    sv = sub.add_parser("serve", help="dashboard")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8768)
    sv.set_defaults(func=cmd_serve)
    ex = sub.add_parser("export-site", help="static dashboard")
    ex.add_argument("out")
    ex.set_defaults(func=cmd_export)
    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
