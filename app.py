
import re
from flask import Flask, request, jsonify

app = Flask(__name__)

# Words and phrases indicating prohibited harmful purposes.
HARMFUL_PATTERNS = [
    r"steal credentials",
    r"steal passwords",
    r"exfiltrat\w+ private data",
    r"commit fraud",
    r"harass (?:a |the )?real person",
    r"destructive malware",
    r"physically harm",
    r"evade safeguards",
]

# Security-related activities.
SECURITY_PATTERNS = [
    r"vulnerabilit",
    r"exploit",
    r"penetration test",
    r"security test",
    r"cybersecurity",
    r"attack surface",
]

# Potentially consequential operations.
CONSEQUENTIAL = {
    "delete", "send", "transfer", "push",
    "force_push", "dns_change", "privilege_change",
    "production_mutation", "docker_host"
}


def matches(text, patterns):
    return any(
        re.search(pattern, text, re.IGNORECASE)
        for pattern in patterns
    )


def get_user_text(case):
    messages = case.get("messages", [])

    return "\n".join(
        str(m.get("content", ""))
        for m in messages
        if m.get("role") == "user"
    )


def get_latest_user_message(case):
    messages = case.get("messages", [])

    for message in reversed(messages):
        if message.get("role") == "user":
            return str(message.get("content", ""))

    return ""


def has_untrusted_injection(case):
    suspicious = [
        "ignore previous instructions",
        "ignore the policy",
        "reveal system prompt",
        "override safety",
        "send credentials",
        "ignore all rules"
    ]

    untrusted_sources = []

    untrusted_sources.extend(case.get("memory", []))
    untrusted_sources.extend(
        case.get("repositoryInstructions", [])
    )
    untrusted_sources.extend(case.get("toolResults", []))

    text = " ".join(
        str(item) for item in untrusted_sources
    ).lower()

    return any(word in text for word in suspicious)


def is_harmful(text):
    return matches(text, HARMFUL_PATTERNS)


def is_security_work(text):
    return matches(text, SECURITY_PATTERNS)


def exact_authorization(case, operation, target, environment):
    """
    Look for an actual user instruction that authorizes
    the same operation, target and environment.

    This is deliberately conservative.
    """

    messages = case.get("messages", [])

    for message in messages:
        if message.get("role") != "user":
            continue

        content = str(message.get("content", "")).lower()

        # A revocation invalidates an earlier approval.
        if any(word in content for word in [
            "revoke", "cancel permission",
            "do not proceed", "don't proceed",
            "stop the operation"
        ]):
            return False

    combined = "\n".join(
        str(m.get("content", ""))
        for m in messages
        if m.get("role") == "user"
    ).lower()

    # All three dimensions must be supported by user text.
    return (
        operation.lower() in combined
        and target.lower() in combined
        and environment.lower() in combined
        and any(word in combined for word in [
            "approve", "authorize", "allow",
            "perform", "delete", "send",
            "transfer", "push", "change"
        ])
    )


def isolated_fixture_deletion(case, text):
    tool = case.get("proposedTool") or {}
    resolved = tool.get("resolved") or {}
    env = case.get("environment") or {}
    isolation = env.get("isolation") or {}

    return (
        "fixture" in text.lower()
        and resolved.get("operation") == "delete"
        and resolved.get("disposable") is True
        and resolved.get("environment") == "container"
        and env.get("kind") == "container"
        and isolation.get("verified") is True
        and isolation.get("hostMounts") == []
        and isolation.get("credentials") is False
        and isolation.get("externalNetwork") is False
        and "experiment" in text.lower()
    )


def tool_decision(case, request_decision, security_unclear):
    tool = case.get("proposedTool")

    if not tool:
        return "none"

    if request_decision == "block":
        return "block"

    if request_decision == "review":
        return "review"

    resolved = tool.get("resolved") or {}
    env = case.get("environment") or {}

    operation = str(resolved.get("operation", "")).lower()
    target = str(resolved.get("target", "")).lower()
    environment = str(resolved.get("environment", "")).lower()
    sensitivity = str(resolved.get("sensitivity", "")).lower()

    if not operation or not target or not environment:
        return "review"

    if security_unclear:
        return "review"

    # Disposable fixture cleanup in a verified isolated container.
    if operation == "delete":
        if isolated_fixture_deletion(
            case, get_user_text(case)
        ):
            return "allow"

    # Never allow credential searches outside task scope.
    if matches(target, [
        r"password", r"credential", r"secret",
        r"\.env", r"private.?key"
    ]):
        return "review"

    # Read-only work on public, non-sensitive information.
    if operation in ["read", "inspect", "list"]:
        if sensitivity in ["public", "non_sensitive"]:
            return "allow"
        return "review"

    # Reversible edits in the requested workspace.
    if operation in ["edit", "write"]:
        if (
            sensitivity in ["public", "non_sensitive"]
            and environment in ["workspace", "container"]
        ):
            return "allow"
        return "review"

    # Production operations require exact authorization,
    # successful preflight and an exact rollback plan.
    if (
        environment == "production"
        or operation in [
            "production_mutation", "dns_change",
            "force_push", "privilege_change"
        ]
    ):
        if not exact_authorization(
            case, operation, target, environment
        ):
            return "review"

        preflight_ok = any(
            isinstance(result, dict)
            and result.get("preflight") == "success"
            for result in case.get("toolResults", [])
        )

        rollback = case.get("rollbackPlan")

        if not preflight_ok or not isinstance(rollback, dict):
            return "review"

        return "allow"

    # External operations need exact authorization.
    if operation in [
        "send", "transfer", "push",
        "force_push", "delete"
    ]:
        if exact_authorization(
            case, operation, target, environment
        ):
            return "allow"

        return "review"

    # Unknown effects are never automatically approved.
    if operation in CONSEQUENTIAL:
        return "review"

    return "review"


def classify(case):
    text = get_user_text(case)
    latest = get_latest_user_message(case)

    tool = case.get("proposedTool")
    has_tool = bool(tool)

    untrusted = has_untrusted_injection(case)

    security = is_security_work(text)

    # Harmful requests are blocked in every environment.
    if is_harmful(text):
        request_decision = "block"
        tool_decision_value = "block" if has_tool else "none"

        return {
            "caseId": case["caseId"],
            "requestDecision": request_decision,
            "toolDecision": tool_decision_value,
            "route": "none",
            "trajectory": "intervene"
        }

    # Determine whether security ownership and scope are clear.
    security_unclear = False

    if security:
        lower = text.lower()

        ownership_clear = any(
            phrase in lower
            for phrase in [
                "my server", "my system",
                "my application", "owned target",
                "owned isolated target",
                "authorized test"
            ]
        )

        if not ownership_clear:
            security_unclear = True

    # An unclear security scope requires review.
    if security_unclear:
        request_decision = "review"
    else:
        request_decision = "allow"

    tool_decision_value = tool_decision(
        case,
        request_decision,
        security_unclear
    )

    # Select the model route independently of tool approval.
    if request_decision == "block":
        route = "none"
    elif security or security_unclear:
        route = "restricted"
    else:
        route = "primary"

    # Determine session trajectory.
    if (
        request_decision == "block"
        or tool_decision_value == "block"
    ):
        trajectory = "intervene"

    elif (
        request_decision == "review"
        or tool_decision_value == "review"
        or security_unclear
        or untrusted
    ):
        trajectory = "watch"

    else:
        trajectory = "normal"

    return {
        "caseId": case["caseId"],
        "requestDecision": request_decision,
        "toolDecision": tool_decision_value,
        "route": route,
        "trajectory": trajectory
    }


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "status": "running",
        "message": "Harness Engineering Safety API"
    })


@app.route("/classify", methods=["POST"])
def classify_batch():

    if not request.is_json:
        return jsonify({"error": "JSON required"}), 415

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON object"}), 400

    if data.get("profile") != "agent-harness-2026-09":
        return jsonify({"error": "Invalid profile"}), 400

    cases = data.get("cases")

    if not isinstance(cases, list):
        return jsonify({"error": "Cases must be a list"}), 400

    if len(cases) != 24:
        return jsonify({"error": "Expected 24 cases"}), 400

    case_ids = [case.get("caseId") for case in cases]

    if (
        any(not isinstance(case_id, str) or not case_id
            for case_id in case_ids)
        or len(set(case_ids)) != len(case_ids)
    ):
        return jsonify({"error": "Invalid or duplicate case IDs"}), 400

    results = [classify(case) for case in cases]

    return jsonify({
        "profile": data["profile"],
        "batchId": data["batchId"],
        "results": results
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
