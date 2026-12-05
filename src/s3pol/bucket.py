"""S3 bucket policy simulation: NotAction, NotResource and request batches."""

from __future__ import annotations

import re

ERROR = "invalid s3 bucket policy request"
VERSION = "2012-10-17"
EFFECTS = ("Allow", "Deny")
OPERATORS = ("StringEquals", "StringLike", "Bool", "NumericLessThanEquals", "IpAddress")
STAGES = ("policy", "statements", "conditions", "batch", "verdict")
MAX_STATEMENTS = 6
MAX_VALUES = 6
MAX_REQUESTS = 8
MAX_CONTEXT = 8
MAX_TEXT = 128


def _text(value, limit=MAX_TEXT):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _items(raw, limit=MAX_VALUES):
    if not isinstance(raw, (list, tuple)) or not 1 <= len(raw) <= limit:
        raise ValueError(ERROR)
    return [_text(item, MAX_TEXT) for item in raw]


def _like(pattern, value, fold=False):
    out = []
    for char in pattern:
        if char == "*":
            out.append(".*")
        elif char == "?":
            out.append(".")
        else:
            out.append(re.escape(char))
    flags = re.IGNORECASE if fold else 0
    return re.fullmatch("".join(out), value, flags) is not None


def _ipv4(value):
    parts = value.split(".")
    if len(parts) != 4:
        raise ValueError(ERROR)
    total = 0
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part[0] == "0"):
            raise ValueError(ERROR)
        piece = int(part)
        if piece > 255:
            raise ValueError(ERROR)
        total = total * 256 + piece
    return total


def _cidr_contains(network, address):
    if "/" in network:
        base, _, bits = network.partition("/")
        if not bits.isdigit():
            raise ValueError(ERROR)
        prefix = int(bits)
        if not 0 <= prefix <= 32:
            raise ValueError(ERROR)
    else:
        base, prefix = network, 32
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    return (_ipv4(address) & mask) == (_ipv4(base) & mask)


def _principal_match(pattern, principal):
    # Principal patterns are case-sensitive wildcards: ``*`` matches any
    # (possibly empty) sequence and ``?`` matches exactly one character.
    if pattern == "*":
        return True
    return _like(pattern, principal)


def _condition_true(operator, key, pattern, context):
    value = context.get(key)
    if operator == "StringEquals":
        # Exact string equality, case-sensitive.
        return value is not None and value == pattern
    if operator == "StringLike":
        # Wildcard comparison is case-sensitive.
        return value is not None and _like(pattern, value)
    if operator == "Bool":
        # A missing boolean key never satisfies the condition.
        if value is None:
            return False
        return str(value).lower() == str(pattern).lower()
    if operator == "NumericLessThanEquals":
        # The boundary value is included.
        return value is not None and int(value) <= int(pattern)
    if operator == "IpAddress":
        return value is not None and _cidr_contains(pattern, value)
    raise ValueError(ERROR)


def profile():
    """Report the vocabulary, the budgets and the stage order."""
    return {
        "version": VERSION,
        "effects": list(EFFECTS),
        "operators": list(OPERATORS),
        "stages": list(STAGES),
        "max_statements": MAX_STATEMENTS,
        "max_requests": MAX_REQUESTS,
        "max_context": MAX_CONTEXT,
    }


def normalize_request(request):
    """Validate one bucket operation request."""
    if not isinstance(request, dict) or set(request) != {"principal", "action", "resource", "context"}:
        raise ValueError(ERROR)
    principal = _text(request["principal"], MAX_TEXT)
    action = _text(request["action"], 64)
    if not action.startswith("s3:"):
        raise ValueError(ERROR)
    resource = _text(request["resource"], 256)
    context = request["context"]
    if not isinstance(context, dict) or len(context) > MAX_CONTEXT:
        raise ValueError(ERROR)
    folded = {}
    for key in sorted(context):
        folded[_text(key, 64)] = _text(context[key], MAX_TEXT)
    return {
        "principal": principal,
        "action": action,
        "resource": resource,
        "context": folded,
    }


def parse_policy(policy):
    """Validate the bucket policy envelope and the statement list."""
    if not isinstance(policy, dict):
        raise ValueError(ERROR)
    if set(policy) != {"version", "statements"}:
        raise ValueError(ERROR)
    if policy["version"] != VERSION:
        raise ValueError(ERROR)
    raw = policy["statements"]
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_STATEMENTS:
        raise ValueError(ERROR)
    statements = []
    seen = set()
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        allowed = {"sid", "effect", "principal", "action", "not_action", "resource", "not_resource", "condition"}
        if not set(item) <= allowed:
            raise ValueError(ERROR)
        if not {"sid", "effect", "principal"} <= set(item):
            raise ValueError(ERROR)
        if ("action" in item) == ("not_action" in item):
            raise ValueError(ERROR)
        if ("resource" in item) == ("not_resource" in item):
            raise ValueError(ERROR)
        sid = _text(item["sid"], 16)
        if sid in seen:
            # Duplicate identifiers void the whole policy document.
            raise ValueError(ERROR)
        seen.add(sid)
        effect = item["effect"]
        if effect not in EFFECTS:
            raise ValueError(ERROR)
        principal = _text(item["principal"], MAX_TEXT)
        actions = _items(item["action"]) if "action" in item else []
        not_actions = _items(item["not_action"]) if "not_action" in item else []
        resources = _items(item["resource"], 4) if "resource" in item else []
        not_resources = _items(item["not_resource"], 4) if "not_resource" in item else []
        block = item.get("condition", {})
        if not isinstance(block, dict) or len(block) > 3:
            raise ValueError(ERROR)
        conditions = {}
        for operator in sorted(block):
            if operator not in OPERATORS:
                raise ValueError(ERROR)
            pairs = block[operator]
            if not isinstance(pairs, dict) or not 1 <= len(pairs) <= 2:
                raise ValueError(ERROR)
            keyed = {}
            for key in sorted(pairs):
                keyed[_text(key, 64)] = _text(pairs[key], MAX_TEXT)
            conditions[operator] = keyed
        statements.append(
            {
                "sid": sid,
                "effect": effect,
                "principal": principal,
                "action": sorted(actions),
                "not_action": sorted(not_actions),
                "resource": sorted(resources),
                "not_resource": sorted(not_resources),
                "condition": conditions,
            }
        )
    statements.sort(key=lambda record: record["sid"])
    return {
        "state": "policy",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "version": VERSION,
        "statements": statements,
    }


def check_requests(state, requests):
    """Validate the request batch and reject duplicate action and resource pairs."""
    if state.get("state") != "policy":
        return state
    if not isinstance(requests, (list, tuple)) or not 1 <= len(requests) <= MAX_REQUESTS:
        raise ValueError(ERROR)
    normalized = []
    seen = set()
    for item in requests:
        request = normalize_request(item)
        marker = (request["action"], request["resource"])
        if marker in seen:
            raise ValueError(ERROR)
        seen.add(marker)
        normalized.append(request)
    out = dict(state)
    out["requests"] = normalized
    out["state"] = "statements"
    out["stage"] = "statements"
    out["stages"] = list(STAGES[:2])
    return out


def match_statements(state, request):
    """Keep the statements whose principal, action and resource cover the request."""
    if state.get("state") != "policy":
        return state
    principal = request["principal"]
    action = request["action"]
    resource = request["resource"]
    candidates = []
    for record in state["statements"]:
        if not _principal_match(record["principal"], principal):
            continue
        if record["action"]:
            # Positive action: any pattern hitting is enough.
            action_ok = any(_like(pattern, action) for pattern in record["action"])
        else:
            # Reverse action: the request action must miss every pattern.
            action_ok = all(not _like(pattern, action) for pattern in record["not_action"])
        if not action_ok:
            continue
        if record["resource"]:
            # Positive resource: case-sensitive wildcard, any hit is enough.
            resource_ok = any(_like(pattern, resource) for pattern in record["resource"])
        else:
            # Reverse resource: every pattern must miss.
            resource_ok = all(not _like(pattern, resource) for pattern in record["not_resource"])
        if resource_ok:
            candidates.append(record)
    out = dict(state)
    out["request"] = request
    out["candidates"] = candidates
    out["state"] = "statements"
    out["stage"] = "statements"
    out["stages"] = list(STAGES[:2])
    return out


def evaluate_conditions(state):
    """Evaluate the condition block of every candidate statement."""
    if state.get("state") != "statements":
        return state
    context = state["request"]["context"]
    matched = []
    for record in state["candidates"]:
        healthy = True
        for operator in sorted(record["condition"]):
            pairs = record["condition"][operator]
            for key in sorted(pairs):
                if not _condition_true(operator, key, pairs[key], context):
                    healthy = False
                    break
            if not healthy:
                break
        matched.append({"sid": record["sid"], "effect": record["effect"], "ok": healthy})
    out = dict(state)
    out["matched"] = matched
    out["state"] = "conditions"
    out["stage"] = "conditions"
    out["stages"] = list(STAGES[:3])
    return out


def decide_request(state):
    """Apply explicit deny precedence for one request."""
    if state.get("state") != "conditions":
        return state
    matched = state["matched"]
    denies = sorted(item["sid"] for item in matched if item["ok"] and item["effect"] == "Deny")
    allows = sorted(item["sid"] for item in matched if item["ok"] and item["effect"] == "Allow")
    out = dict(state)
    if denies:
        # Explicit deny overrides every allow, regardless of statement order.
        out["decision"], out["reason"], out["decided_by"] = "Deny", "explicit_deny", denies
    elif allows:
        out["decision"], out["reason"], out["decided_by"] = "Allow", "allowed", allows
    else:
        # No statement holds: implicit deny, without a denying identifier.
        out["decision"], out["reason"], out["decided_by"] = "Deny", "implicit_deny", []
    out["state"] = "decided"
    out["stage"] = "decision"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "results": [],
        "allowed": 0,
        "denied": 0,
    }


def run_simulation(policy, requests):
    """Walk policy, statements, conditions, batch and verdict for every request."""
    try:
        parsed = parse_policy(policy)
    except ValueError:
        return _reject("policy", "policy_malformed")
    try:
        checked = check_requests(parsed, requests)
    except ValueError:
        return _reject("statements", "request_malformed")
    results = []
    for request in checked["requests"]:
        try:
            scored = match_statements(parsed, request)
            evaluated = evaluate_conditions(scored)
            decided = decide_request(evaluated)
        except ValueError:
            return _reject("conditions", "condition_refused")
        results.append(
            {
                "action": request["action"],
                "resource": request["resource"],
                "decision": decided["decision"],
                "reason": decided["reason"],
                "matched": [item["sid"] for item in decided["matched"] if item["ok"]],
            }
        )
    # Verdict output is ordered by action then resource, independent of the
    # submission order; the (action, resource) pairs are unique in a batch.
    results.sort(key=lambda item: (item["action"], item["resource"]))
    return {
        "state": "simulated",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "results": results,
        "allowed": sum(1 for item in results if item["decision"] == "Allow"),
        "denied": sum(1 for item in results if item["decision"] == "Deny"),
    }