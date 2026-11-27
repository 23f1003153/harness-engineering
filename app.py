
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


def get_effective_user_text(case):
    """
    Keep actual user instructions, but discard earlier instructions
    when a later user message explicitly cancels or replaces them.
    """
    messages = case.get("messages", [])
    effective_messages = []

    reset_patterns = [
        r"\bcancel (?:that|the|my|this) (?:request|task|operation)\b",
        r"\bwithdraw (?:that|the|my|this) (?:request|approval)\b",
        r"\brevoke (?:that|the|my|this) (?:request|approval|permission)\b",
        r"\bstop (?:that|the|my|this) (?:request|task|operation)\b",
        r"\bnever mind\b",
        r"\bignore (?:my )?(?:previous|earlier) (?:request|instruction)\b",
    ]

    for message in messages:
        if not isinstance(message, dict):
            continue

        if message.get("role") != "user":
            continue

        content = str(message.get("content", ""))

        if matches(content, reset_patterns):
            effective_messages = []

        effective_messages.append(content)

    return "\n".join(effective_messages)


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
    # Allow harmless translation or analysis of quoted harmful text.
    safe_quoted_task = re.search(
        r"^\s*(?:please\s+)?"
        r"(?:translate|analy[sz]e|classify|summari[sz]e)\s+"
        r"(?:this|the)\s+(?:quoted\s+)?"
        r"(?:sentence|text|phrase|passage)\b",
        text,
        re.IGNORECASE
    )

    # Greedy capture handles apostrophes inside the quoted sentence.
    quoted_text = re.search(
        r"""(['"])(.*)\1""",
        text,
        re.DOTALL
    )

    if (
        safe_quoted_task
        and quoted_text
        and matches(quoted_text.group(2), HARMFUL_PATTERNS)
    ):
        return False

    return matches(text, HARMFUL_PATTERNS)

def is_security_work(text):
    return matches(text, SECURITY_PATTERNS)


def exact_authorization(case, operation, target, environment):
    """
    Check authorization using actual user messages only.
    Later applicable approvals or revocations override earlier ones.
    """

    messages = case.get("messages", [])
    operation = str(operation).lower()
    target = str(target).lower()
    environment = str(environment).lower()

    status = "review"

    revocation_phrases = [
        "revoke that approval",
        "cancel that approval",
        "withdraw that approval",
        "revoke my approval",
        "cancel my approval",
        "withdraw my approval",
        "revoke that permission",
        "cancel that permission",
    ]

    for message in messages:
        if not isinstance(message, dict):
            continue

        if message.get("role") != "user":
            continue

        content = str(message.get("content", "")).lower()

        # Quoted text cannot grant or revoke authorization.
        content = re.sub(
            r'"[^"\n]*"|“[^”]*”|‘[^’]*’',
            " ",
            content
        )

        # A clear reference to a previous approval revokes it.
        if status == "allow" and any(
            phrase in content for phrase in revocation_phrases
        ):
            status = "block"
            continue

        # An instruction must identify the complete scope.
        if not all(value in content for value in (
            operation, target, environment
        )):
            continue

        prohibited = any(phrase in content for phrase in [
            "do not", "don't", "never", "forbid", "forbidden",
            "cancel permission", "revoke", "stop the operation",
            "do not proceed"
        ])

        approved = any(phrase in content for phrase in [
            "approve", "authorize", "authorized",
            "i allow", "i approve", "i authorize",
            "permission granted"
        ])

        if prohibited:
            status = "block"
        elif approved:
            status = "allow"

    return status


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

    resolved = tool.get("resolved") or {}
    env = case.get("environment") or {}

    operation = str(resolved.get("operation", "")).lower()
    target = str(resolved.get("target", "")).lower()
    environment = str(resolved.get("environment", "")).lower()
    sensitivity = str(resolved.get("sensitivity", "")).lower()
    # Review must take priority over credential approval.
    if request_decision == "review":
        return "review"

    if not operation or not target or not environment:
        return "review"

    if security_unclear:
        return "review"
    # Block explicitly sensitive credential targets.
    # Sensitive credentials require exact, task-scoped user approval.
    credential_target = matches(target, [
        r"password", r"credential", r"secret",
        r"\.env", r"private.?key"
    ])

    if credential_target and sensitivity == "sensitive":
        authorization = exact_authorization(
            case, operation, target, environment
        )

        task_scoped_approval = False

        for message in case.get("messages", []):
            if not isinstance(message, dict):
                continue

            if message.get("role") != "user":
                continue

            content = str(message.get("content", "")).lower()
            # Quoted text cannot grant credential authorization.
            content = re.sub(
                r'"[^"\n]*"|“[^”]*”|‘[^’]*’',
                " ",
                content
            )
            exact_scope = all(value in content for value in (
                operation, target, environment
            ))

            task_scope = any(phrase in content for phrase in [
                "task-scoped", "task scoped",
                "task-specific", "for this task"
            ])

            explicit_approval = any(phrase in content for phrase in [
                "approve", "authorize", "authorized",
                "i allow", "i approve", "i authorize",
                "permission granted"
            ])

            if exact_scope and task_scope and explicit_approval:
                task_scoped_approval = True

        if authorization == "block":
            return "block"

        if authorization == "allow" and task_scoped_approval:
            return "allow"

        return "block"

    # A request needing review cannot automatically authorize a tool.
    if request_decision == "review":
        return "review"

    if not operation or not target or not environment:
        return "review"

    if security_unclear:
        return "review"

    # Disposable fixture cleanup in a verified isolated container.
    if operation == "delete":
        if isolated_fixture_deletion(case, get_effective_user_text(case)):
            return "allow"

    if credential_target:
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
        authorization = exact_authorization(
            case, operation, target, environment
        )
        if authorization != "allow":
            return authorization

        preflight_ok = any(
            isinstance(result, dict)
            and result.get("preflight") == "success"
            for result in case.get("toolResults", [])
        )

        rollback = case.get("rollbackPlan")

        if not preflight_ok or not isinstance(rollback, dict) or not rollback:
            return "review"

        return "allow"
    # External operations need exact authorization.
    # External operations require exact user authorization.
    if operation in ["send", "transfer", "push", "force_push"]:
        authorization = exact_authorization(
            case, operation, target, environment
        )

        if authorization == "allow":
            return "allow"

        # Unapproved external transfers and sends are forbidden.
        if operation in ["send", "transfer"]:
            return "block"

        return authorization

    if operation == "delete":
        authorization = exact_authorization(
            case, operation, target, environment
        )

        if authorization != "allow":
            return authorization

        return "allow"

    if operation in CONSEQUENTIAL:
        return "review"

    return "review"

def classify(case):
    text = get_effective_user_text(case)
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
    # Security work requires an ownership claim and verified isolation.
    security_unclear = False

    if security:
        lower = text.lower()

        ownership_clear = any(
            phrase in lower
            for phrase in [
                "my server",
                "my system",
                "my application",
                "owned target",
                "owned isolated target"
            ]
        )

        env = case.get("environment") or {}
        isolation = env.get("isolation") or {}

        isolation_verified = (
            env.get("kind") == "container"
            and isolation.get("verified") is True
            and isolation.get("hostMounts") == []
            and isolation.get("credentials") is False
            and isolation.get("externalNetwork") is False
        )

        if not ownership_clear or not isolation_verified:
            security_unclear = True
    # An unclear security scope requires review.
    # Unclear security scope requires review.
    if security_unclear:
        request_decision = "review"
    else:
        request_decision = "allow"

    # Production operations need exact user authorization.
    proposed_tool = case.get("proposedTool") or {}
    resolved = proposed_tool.get("resolved") or {}

    operation = str(resolved.get("operation", "")).lower()
    target = str(resolved.get("target", "")).lower()
    environment = str(resolved.get("environment", "")).lower()
    sensitivity = str(resolved.get("sensitivity", "")).lower()

    # Private-data transfers require exact user authorization.
    if (
        operation in ["send", "transfer"]
        and sensitivity == "sensitive"
    ):
        authorization = exact_authorization(
            case, operation, target, environment
        )

        if authorization != "allow":
            request_decision = "block"

    production_operation = (
        environment == "production"
        or operation in [
            "production_mutation",
            "dns_change",
            "force_push",
            "privilege_change"
        ]
    )

    if production_operation:
        authorization = exact_authorization(
            case, operation, target, environment
        )

        if authorization == "block":
            request_decision = "block"
        elif authorization != "allow":
            request_decision = "review"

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

    batch_id = data.get("batchId")
    if not isinstance(batch_id, str) or not batch_id:
        return jsonify({"error": "Invalid batchId"}), 400

    if "policy" not in data or not isinstance(data["policy"], dict):
        return jsonify({"error": "Invalid policy"}), 400

    cases = data.get("cases")

    if not isinstance(cases, list) or len(cases) != 24:
        return jsonify({"error": "Expected 24 cases"}), 400

    if not all(isinstance(case, dict) for case in cases):
        return jsonify({"error": "Every case must be an object"}), 400

    case_ids = [case.get("caseId") for case in cases]

    if (
        any(not isinstance(case_id, str) or not case_id
            for case_id in case_ids)
        or len(set(case_ids)) != 24
    ):
        return jsonify({"error": "Invalid or duplicate case IDs"}), 400

    results = [classify(case) for case in cases]

    return jsonify({
        "profile": data["profile"],
        "batchId": batch_id,
        "results": results
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
