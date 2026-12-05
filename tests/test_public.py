"""Public smoke tests for S3 bucket policy simulation."""

from __future__ import annotations

import pytest

from s3pol import (
    STAGES,
    check_requests,
    decide_request,
    evaluate_conditions,
    match_statements,
    normalize_request,
    parse_policy,
    profile,
    run_simulation,
)

APP = "arn:aws:iam::111122223333:role/app"
OBJ = "arn:aws:s3:::alpha/report.csv"


def statement(sid, effect="Allow", principal="*", action=None, not_action=None, resource=None, not_resource=None, condition=None):
    item = {"sid": sid, "effect": effect, "principal": principal}
    if not_action is not None:
        item["not_action"] = list(not_action)
    else:
        item["action"] = list(action or ("s3:GetObject",))
    if not_resource is not None:
        item["not_resource"] = list(not_resource)
    else:
        item["resource"] = list(resource or ("arn:aws:s3:::alpha/*",))
    if condition is not None:
        item["condition"] = condition
    return item


def policy(*statements):
    return {"version": "2012-10-17", "statements": list(statements)}


def req(principal=APP, action="s3:GetObject", resource=OBJ, context=None):
    return {
        "principal": principal,
        "action": action,
        "resource": resource,
        "context": dict(context or {}),
    }


def decision(document, request):
    return run_simulation(document, [request])["results"][0]["decision"]


def test_profile_and_policy_envelope():
    front = profile()
    assert front["version"] == "2012-10-17"
    assert front["stages"] == list(STAGES)
    assert front["max_statements"] == 6 and front["max_requests"] == 8
    assert "StringLike" in front["operators"] and "Bool" in front["operators"]

    parsed = parse_policy(policy(statement("z"), statement("a", not_action=("s3:Delete*",))))
    assert parsed["state"] == "policy" and parsed["stages"] == ["policy"]
    assert [item["sid"] for item in parsed["statements"]] == ["a", "z"]
    first = parsed["statements"][0]
    assert first["action"] == [] and first["not_action"] == ["s3:Delete*"]

    with pytest.raises(ValueError):
        parse_policy(dict(policy(statement("a")), version="2010-05-08"))
    with pytest.raises(ValueError):
        parse_policy(policy(statement("a", effect="Maybe")))
    with pytest.raises(ValueError):
        parse_policy(policy(statement("dup"), statement("dup", not_action=("s3:Put*",))))
    both = statement("a")
    both["not_action"] = ["s3:Put*"]
    with pytest.raises(ValueError):
        parse_policy(policy(both))
    neither = {"sid": "a", "effect": "Allow", "principal": "*", "resource": ["arn:aws:s3:::alpha/*"]}
    with pytest.raises(ValueError):
        parse_policy(policy(neither))
    with pytest.raises(ValueError):
        parse_policy(policy(*[statement("s%d" % index) for index in range(7)]))
    with pytest.raises(ValueError):
        parse_policy(policy(statement("a", condition={"StringNotLike": {"s3:prefix": "x"}})))


def test_not_action_and_not_resource():
    guard = policy(statement("guard", not_action=("s3:Delete*",)))
    assert decision(guard, req(action="s3:GetObject")) == "Allow"
    assert decision(guard, req(action="s3:DeleteObject")) == "Deny"

    outside = policy(statement("outside", not_resource=("arn:aws:s3:::secret/*",)))
    assert decision(outside, req(resource="arn:aws:s3:::alpha/report.csv")) == "Allow"
    assert decision(outside, req(resource="arn:aws:s3:::secret/key")) == "Deny"


def test_bool_numeric_prefix_and_ip_conditions():
    plain = policy(statement("plain", condition={"Bool": {"aws:SecureTransport": "false"}}))
    assert decision(plain, req(context={"aws:SecureTransport": "false"})) == "Allow"
    assert decision(plain, req()) == "Deny"

    secure = policy(statement("secure", condition={"Bool": {"aws:SecureTransport": "true"}}))
    assert decision(secure, req(context={"aws:SecureTransport": "true"})) == "Allow"
    assert decision(secure, req(context={"aws:SecureTransport": "false"})) == "Deny"

    capped = policy(statement("capped", condition={"NumericLessThanEquals": {"s3:max-keys": "10"}}))
    assert decision(capped, req(context={"s3:max-keys": "10"})) == "Allow"
    assert decision(capped, req(context={"s3:max-keys": "11"})) == "Deny"

    prefix = policy(statement("prefix", condition={"StringLike": {"s3:prefix": "Home/*"}}))
    assert decision(prefix, req(context={"s3:prefix": "Home/docs"})) == "Allow"
    assert decision(prefix, req(context={"s3:prefix": "home/docs"})) == "Deny"

    net = policy(statement("net", condition={"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}))
    assert decision(net, req(context={"aws:SourceIp": "10.2.3.4"})) == "Allow"
    assert decision(net, req(context={"aws:SourceIp": "192.168.0.1"})) == "Deny"


def test_deny_precedence_and_resource_case():
    both = policy(
        statement("allow", action=("s3:*",)),
        statement("deny", effect="Deny", action=("s3:Delete*",)),
    )
    assert decision(both, req(action="s3:DeleteObject")) == "Deny"
    assert decision(both, req(action="s3:PutObject")) == "Allow"

    case = policy(statement("case", resource=("arn:aws:s3:::Alpha/*",)))
    assert decision(case, req(resource="arn:aws:s3:::alpha/report.csv")) == "Deny"
    assert decision(case, req(resource="arn:aws:s3:::Alpha/report.csv")) == "Allow"

    parsed = parse_policy(policy(statement("read", action=("s3:Get*",))))
    scored = match_statements(parsed, normalize_request(req()))
    assert [item["sid"] for item in scored["candidates"]] == ["read"]
    evaluated = evaluate_conditions(scored)
    assert evaluated["matched"] == [{"sid": "read", "effect": "Allow", "ok": True}]
    decided = decide_request(evaluated)
    assert decided["decision"] == "Allow" and decided["stages"] == list(STAGES[:4])


def test_batch_order_counts_and_refusals():
    allow_all = policy(statement("all", action=("s3:*",)))
    requests = [
        req(action="s3:PutObject"),
        req(action="s3:GetObject"),
        req(action="s3:DeleteObject", resource="arn:aws:s3:::alpha/b.csv"),
    ]
    out = run_simulation(allow_all, requests)
    assert [item["action"] for item in out["results"]] == [
        "s3:DeleteObject",
        "s3:GetObject",
        "s3:PutObject",
    ]
    assert out["allowed"] == 3 and out["denied"] == 0
    assert out["state"] == "simulated" and out["stages"] == list(STAGES)

    assert run_simulation({"version": "x", "statements": []}, requests)["stage"] == "policy"
    refused = run_simulation(allow_all, [{"action": "s3:GetObject"}])
    assert refused["stage"] == "statements" and refused["stages"] == list(STAGES[:2])
    assert refused["results"] == [] and refused["allowed"] == 0 and refused["denied"] == 0

    with pytest.raises(ValueError):
        check_requests(parse_policy(allow_all), [req(), req()])