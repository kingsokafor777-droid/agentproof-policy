"""Deterministic, non-executing Rego and Cedar review-artifact rendering."""

from __future__ import annotations

import json
import re
from typing import Final

from agentproof_policy.policy import PolicyDocument, Predicate

_TARGET_IDENTIFIER_RE: Final[re.Pattern[str]] = re.compile(r"[^A-Za-z0-9_]")


def render_rego(policy: PolicyDocument) -> str:
    """Render a reviewed Rego source artifact without importing or executing OPA."""

    package = _target_identifier(policy.policy_id)
    lines = [
        "# REVIEW REQUIRED: non-executing AgentProof translation artifact.",
        f"# policy_fingerprint: {policy.fingerprint()}",
        f"package agentproof.generated.{package}",
        "",
    ]
    for rule in policy.rules:
        lines.extend(
            [
                f"# rule_id: {rule.rule_id}",
                "violations contains violation if {",
                "  some event in input.events",
                f"  {_rego_predicate(rule.select)}",
                f"  not {_rego_predicate(rule.require)}",
                "  violation := {",
                f'    "rule_id": {json.dumps(rule.rule_id)},',
                '    "event_id": event.event_id,',
                f'    "severity": {json.dumps(rule.severity.value)},',
                "  }",
                "}",
                "",
            ]
        )
    return "\n".join(lines)


def render_cedar(policy: PolicyDocument) -> str:
    """Render a reviewed Cedar context-mapping artifact without executing Cedar."""

    lines = [
        "// REVIEW REQUIRED: non-executing AgentProof context-mapping artifact.",
        f"// policy_fingerprint: {policy.fingerprint()}",
        "// Requires a reviewed Cedar schema and one event mapped into context.event.",
        "",
    ]
    for rule in policy.rules:
        annotation = _target_identifier(f"{policy.policy_id}_{rule.rule_id}")
        lines.extend(
            [
                f'@id("{annotation}")',
                "forbid(principal, action, resource)",
                f"when {{ {_cedar_predicate(rule.select)} }}",
                f"unless {{ {_cedar_predicate(rule.require)} }};",
                "",
            ]
        )
    return "\n".join(lines)


def _rego_predicate(predicate: Predicate) -> str:
    value = json.dumps(predicate.value)
    if predicate.field == "tool_id":
        server_id, name = predicate.value.split(":", maxsplit=1)
        return (
            f"event.tool.server_id == {json.dumps(server_id)}; "
            f"event.tool.name == {json.dumps(name)}"
        )
    if predicate.field == "side_effect":
        return f"event.side_effect == {value}"
    if predicate.field == "outcome":
        return f"event.outcome == {value}"
    if predicate.field == "approval":
        return f"event.approval.state == {value}"
    if predicate.field == "actor_kind":
        return f"event.actor.kind == {value}"
    field = {
        "capability": "requested_capabilities",
        "input_label": "input_labels",
        "output_label": "output_labels",
    }[predicate.field]
    return f"event.{field}[_] == {value}"


def _cedar_predicate(predicate: Predicate) -> str:
    value = json.dumps(predicate.value)
    field = {
        "side_effect": "side_effect",
        "outcome": "outcome",
        "approval": "approval",
        "actor_kind": "actor_kind",
        "tool_id": "tool_id",
        "capability": "requested_capabilities",
        "input_label": "input_labels",
        "output_label": "output_labels",
    }[predicate.field]
    if predicate.operator == "==":
        return f"context.event.{field} == {value}"
    return f"context.event.{field}.contains({value})"


def _target_identifier(value: str) -> str:
    normalized = _TARGET_IDENTIFIER_RE.sub("_", value)
    if not normalized or not normalized[0].isalpha():
        normalized = f"p_{normalized}"
    return normalized
