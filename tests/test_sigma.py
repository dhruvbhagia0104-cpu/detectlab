import pytest

from detectlab.sigma import FieldMatch, SigmaError, parse_condition, _parse_one


def rule(det, logsource=None):
    return _parse_one({"title": "t", "logsource": logsource or {"product": "azure", "service": "signinlogs"},
                       "detection": det}, "x.yml")


def test_modifiers_and_case_insensitivity():
    r = rule({"sel": {"CommandLine|contains|all": ["vssadmin", "DELETE"]}, "condition": "sel"})
    assert r.match({"CommandLine": "VSSADMIN delete shadows"})
    assert not r.match({"CommandLine": "vssadmin list shadows"})


def test_wildcards_and_escaped_wildcards():
    assert FieldMatch("f", [], ["power*.exe"]).matches({"f": "powershell.exe"})
    assert FieldMatch("f", ["contains"], ['src":"\\*"']).matches({"f": '{"src":"*"}'})
    assert not FieldMatch("f", ["contains"], ['src":"\\*"']).matches({"f": '{"src":"10.0.0.0/8"}'})


def test_nested_fields_lists_and_null():
    r = rule({"sel": {"InitiatedBy.user.userPrincipalName|endswith": "@evil.com", "Result": ["success", "partial"]},
              "condition": "sel"})
    assert r.match({"InitiatedBy": {"user": {"userPrincipalName": "x@evil.com"}}, "Result": "Success"})
    assert FieldMatch("missing", [], [None]).matches({})


def test_condition_grammar():
    names = ["selection_a", "selection_b", "filter"]
    tree = parse_condition("1 of selection_* and not filter", names)
    assert tree.op == "and" and tree.children[1].op == "not"
    with pytest.raises(SigmaError):
        parse_condition("selection_c", names)
    with pytest.raises(SigmaError):
        parse_condition("(selection_a", names)


def test_condition_semantics():
    r = rule({"a": {"x": 1}, "b": {"y": 2}, "f": {"z": 3}, "condition": "(a or b) and not f"})
    assert r.match({"x": 1}) and r.match({"y": 2})
    assert not r.match({"x": 1, "z": 3})
    r2 = rule({"a": {"x": 1}, "b": {"y": 2}, "condition": "all of them"})
    assert r2.match({"x": 1, "y": 2}) and not r2.match({"x": 1})


def test_unsupported_modifier_is_an_error():
    with pytest.raises(SigmaError):
        rule({"sel": {"f|base64offset": "x"}, "condition": "sel"})
