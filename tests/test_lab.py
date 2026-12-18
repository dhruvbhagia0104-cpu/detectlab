import json
from pathlib import Path

from fastapi.testclient import TestClient

from detectlab.cli import main
from detectlab.kql import to_arm, to_kql
from detectlab.lab import build_report, load_library
from detectlab.server import create_app

RULES = Path(__file__).resolve().parents[1] / "rules"


def test_every_bundled_rule_is_healthy():
    r = build_report(RULES)
    bad = [x["title"] for x in r["rules"] if not x["healthy"]]
    assert not bad, bad
    assert r["summary"]["rules"] >= 15 and not r["load_errors"]


def test_correlation_kql_and_window_logic():
    rules = {Path(p).stem: rule for rule, p in load_library(RULES)[0]}
    kql = to_kql(rules["password_spray"])
    assert kql.startswith("SigninLogs\n| where ResultType =~ \"50126\"")
    assert "dcount(UserPrincipalName)" in kql and "bin(TimeGenerated, 10m)" in kql and ">= 10" in kql


def test_windows_prefilter_and_lists():
    rules = {Path(p).stem: rule for rule, p in load_library(RULES)[0]}
    kql = to_kql(rules["legacy_auth_success"])
    assert 'ClientAppUsed in~ ("Exchange ActiveSync", "IMAP4"' in kql
    assert to_kql(rules["shadow_copy_deletion"]).startswith("SecurityEvent\n| where EventID == 4688")


def test_arm_template_shape():
    rules = [r for r, _ in load_library(RULES)[0]]
    arm = to_arm(rules)
    res = arm["resources"]
    assert len(res) == len(rules)
    assert all(r["type"] == "Microsoft.SecurityInsights/alertRules" and r["kind"] == "Scheduled" for r in res)
    assert all(r["properties"]["query"] for r in res)
    assert len({r["name"] for r in res}) == len(res)  # unique rule ids


def test_cli_fails_on_broken_rule(tmp_path):
    (tmp_path / "r.yml").write_text(
        "title: t\nid: x\nlogsource: {product: azure, service: signinlogs}\n"
        "detection:\n  sel: {ResultType: '0'}\n  condition: sel\n")
    (tmp_path / "r.tests.yml").write_text("should_alert:\n  - name: wrong\n    events: [{ResultType: '1'}]\n")
    assert main(["--rules", str(tmp_path), "test"]) == 1
    (tmp_path / "r.tests.yml").write_text("should_alert:\n  - name: right\n    events: [{ResultType: '0'}]\n")
    assert main(["--rules", str(tmp_path), "test"]) == 0


def test_api_and_export(tmp_path):
    c = TestClient(create_app(RULES))
    r = c.get("/api/report.json").json()
    assert r["summary"]["tests"] == r["summary"]["tests_passed"]
    assert c.get("/api/nope.json").status_code == 404
    assert main(["--rules", str(RULES), "build", "-o", str(tmp_path / "dist")]) == 0
    assert json.loads((tmp_path / "dist" / "sentinel-analytics-rules.json").read_text())["resources"]
