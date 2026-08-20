from __future__ import annotations

from datetime import datetime, timezone

import pytest
from agentproof_core import DataClassification, EventOutcome

import agentproof_policy.adapters as adapters
import agentproof_policy.policy as policy_module
from agentproof_policy import PolicyEvaluationError, PolicyParseError, Predicate, Rule, parse_policy


def _one_rule(rule_id: str = "rule") -> str:
    return "\n".join(
        [
            "policy one version 1.0",
            f"rule {rule_id}",
            "  select side_effect == write",
            "  require approval == approved",
            "  severity high",
            '  title "title"',
            '  description "description"',
            "end",
        ]
    )


@pytest.mark.parametrize(
    ("source", "match"),
    [
        ("\n".join(["policy one version " + "v" * 65, "rule r"]), "version may not exceed"),
        ("\n".join(["policy one version 1.0", "not-a-rule"]), "expected a rule"),
        ("x" * 1_025, "may not exceed 1024"),
        (_one_rule().replace("  severity high", "  severity impossible"), "severity must be"),
        (_one_rule().replace("side_effect == write", "side_effect != write"), "closed-vocabulary"),
        (_one_rule().replace('title "title"', 'title ""'), "non-empty string"),
        (
            _one_rule().replace('description "description"', 'description "' + "x" * 4_001 + '"'),
            "may not exceed 1024",
        ),
    ],
)
def test_parser_rejects_additional_bounded_invalid_sources(source: str, match: str) -> None:
    with pytest.raises(PolicyParseError, match=match):
        parse_policy(source)


def test_parser_rejects_line_count_and_rule_count_bounds() -> None:
    with pytest.raises(PolicyParseError, match="may not exceed 1000 lines"):
        parse_policy("\n".join("#" for _ in range(1_001)))

    rules = []
    for index in range(129):
        rules.extend(_one_rule(f"r{index}").splitlines()[1:])
    with pytest.raises(PolicyParseError, match="may not exceed 128 rules"):
        parse_policy("\n".join(["policy one version 1.0", *rules]))


def test_event_field_extraction_covers_closed_vocabulary(trace) -> None:
    event = trace.events[0].model_copy(
        update={
            "requested_capabilities": ("data.read",),
            "input_labels": (DataClassification.CONFIDENTIAL,),
            "output_labels": (DataClassification.RESTRICTED,),
            "outcome": EventOutcome.FAILED,
        }
    )

    assert policy_module._event_values(event, "capability") == ("data.read",)
    assert policy_module._event_values(event, "input_label") == ("confidential",)
    assert policy_module._event_values(event, "output_label") == ("restricted",)
    assert policy_module._event_values(event, "outcome") == ("failed",)
    assert policy_module._matches(Predicate("capability", "contains", "data.read"), event)
    assert policy_module._matches(Predicate("input_label", "contains", "confidential"), event)
    assert policy_module._matches(Predicate("output_label", "contains", "restricted"), event)


def test_policy_helpers_fail_closed_on_invalid_internal_values(trace) -> None:
    with pytest.raises(PolicyEvaluationError, match="Core ToolCall"):
        policy_module._event_values(object(), "side_effect")
    with pytest.raises(PolicyEvaluationError, match="Unsupported parsed policy field"):
        policy_module._event_values(trace.events[0], "unknown")
    with pytest.raises(PolicyParseError, match="Internal parser invariant"):
        policy_module._string(1, "string")
    with pytest.raises(PolicyParseError, match="Internal parser invariant"):
        policy_module._predicate("not-a-predicate", "predicate")
    with pytest.raises(PolicyParseError, match="Internal parser invariant"):
        policy_module._severity("not-a-severity")
    assert policy_module._optional_string(None, "optional") is None


def test_adapter_rendering_covers_tool_id_and_all_field_mappings() -> None:
    rules = (
        Rule(
            rule_id="tool",
            select=Predicate("tool_id", "==", "server:tool"),
            require=Predicate("outcome", "==", "succeeded"),
            severity=policy_module.FindingSeverity.HIGH,
            title="title",
            description="description",
        ),
        Rule(
            rule_id="actor",
            select=Predicate("actor_kind", "==", "agent"),
            require=Predicate("capability", "contains", "data.read"),
            severity=policy_module.FindingSeverity.LOW,
            title="title",
            description="description",
        ),
        Rule(
            rule_id="labels",
            select=Predicate("input_label", "contains", "internal"),
            require=Predicate("output_label", "contains", "public"),
            severity=policy_module.FindingSeverity.MEDIUM,
            title="title",
            description="description",
        ),
    )
    document = policy_module.PolicyDocument(policy_id="1.bad-name", version="1.0", rules=rules)

    rego = adapters.render_rego(document)
    cedar = adapters.render_cedar(document)

    assert "event.tool.server_id" in rego
    assert "event.outcome" in rego
    assert "event.actor.kind" in rego
    assert "requested_capabilities" in rego
    assert "input_labels" in rego
    assert "output_labels" in rego
    assert "p_1_bad_name" in rego
    assert "context.event.tool_id" in cedar
    assert "context.event.actor_kind" in cedar
    assert adapters._target_identifier("1.bad-name") == "p_1_bad_name"


def test_utc_timestamp_normalizes_offsets() -> None:
    offset = datetime(2026, 8, 20, 7, 30, tzinfo=timezone.utc)
    assert policy_module._utc_timestamp(offset) == offset
