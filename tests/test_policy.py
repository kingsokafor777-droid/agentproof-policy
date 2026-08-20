from __future__ import annotations

from datetime import datetime

import pytest
from agentproof_core import PolicyDecision, SideEffect

from agentproof_policy import (
    PolicyEvaluationError,
    PolicyParseError,
    evaluate_policy,
    evaluate_source,
    parse_policy,
)


def test_evaluates_source_ordered_stable_findings(policy, trace, evaluated_at) -> None:
    result = evaluate_policy(policy, trace, evaluated_at)

    assert result.decision == PolicyDecision.FAIL
    assert result.trace_id == trace.trace_id
    assert result.trace_fingerprint == trace.fingerprint()
    assert [finding.rule_id for finding in result.findings] == [
        "restricted-output-must-not-write",
        "irreversible-action-requires-approval",
    ]
    assert [finding.event_ids for finding in result.findings] == [
        ("event.restricted.write",),
        ("event.irreversible.pending",),
    ]
    assert result.findings[0].finding_id.startswith("apf-finding-")
    assert result == evaluate_source(
        "\n".join(
            [
                "policy restricted-output version 1.0",
                "rule restricted-output-must-not-write",
                "  select output_label contains restricted",
                "  require side_effect == none",
                "  severity high",
                '  title "Restricted output must not be written"',
                '  description "A tool call with restricted output used a side-effecting action."',
                (
                    '  remediation "Route restricted output only through a non-side-effecting '
                    'review step."'
                ),
                "end",
                "rule irreversible-action-requires-approval",
                "  select side_effect == irreversible",
                "  require approval == approved",
                "  severity critical",
                '  title "Irreversible action requires approval"',
                '  description "An irreversible tool call was observed without approved evidence."',
                '  remediation "Require approved human evidence before irreversible execution."',
                "end",
            ]
        ),
        trace,
        evaluated_at,
    )


def test_pass_result_has_no_findings(policy, trace, evaluated_at) -> None:
    safe_events = tuple(
        event.model_copy(update={"side_effect": SideEffect.NONE}) for event in trace.events
    )
    safe_trace = trace.model_copy(update={"events": safe_events})

    result = evaluate_policy(policy, safe_trace, evaluated_at)

    assert result.decision == PolicyDecision.PASS
    assert result.findings == ()


@pytest.mark.parametrize(
    ("source", "match"),
    [
        ("", "policy header"),
        ("policy one version 1.0", "at least one rule"),
        ("policy one version 1.0\nrule r\nend", "missing directives"),
        ("policy one version 1.0\nrule r\n  select side_effect contains write", "only supports =="),
        (
            "policy one version 1.0\nrule r\n  select output_label == restricted",
            "only supports contains",
        ),
        ("policy one version 1.0\nrule r\n  select unknown == value", "unknown policy field"),
        ("policy one version 1.0\nrule r\n  select approval == anything", "unsupported value"),
        ("policy one version 1.0\nrule r\n  title not-quoted", "must be one JSON string"),
        ("policy one version 1.0\nrule r\n  include remote", "unsupported rule directive"),
        (
            "\n".join(
                [
                    "policy one version 1.0",
                    "rule r",
                    "  select side_effect == write",
                    "  select side_effect == read",
                ]
            ),
            "duplicate",
        ),
        ("policy one version 1.0\nrule r", "missing its end"),
    ],
)
def test_rejects_unsafe_or_incomplete_dsl(source: str, match: str) -> None:
    with pytest.raises(PolicyParseError, match=match):
        parse_policy(source)


def test_parser_rejects_duplicate_rule_ids_and_explicit_bounds() -> None:
    duplicate = """policy one version 1.0
rule same
  select side_effect == write
  require approval == approved
  severity high
  title "one"
  description "one"
end
rule same
  select side_effect == write
  require approval == approved
  severity high
  title "two"
  description "two"
end"""
    with pytest.raises(PolicyParseError, match="duplicate rule IDs"):
        parse_policy(duplicate)
    with pytest.raises(PolicyParseError, match="UTF-8 bytes"):
        parse_policy("x" * 64_001)
    with pytest.raises(PolicyParseError, match="control character"):
        parse_policy("policy one version 1.0\x00")


def test_requires_explicit_timezone_aware_evaluation_time(policy, trace) -> None:
    with pytest.raises(PolicyEvaluationError, match="explicit UTC offset"):
        evaluate_policy(policy, trace, datetime(2026, 8, 20))


def test_policy_fingerprint_tracks_parsed_semantics(policy_source: str) -> None:
    original = parse_policy(policy_source)
    changed = parse_policy(policy_source.replace("severity high", "severity medium"))

    assert original.fingerprint() != changed.fingerprint()
    assert original.canonical_payload()["dsl_version"] == "1.0"


def test_private_event_guard_rejects_non_core_event(policy) -> None:
    with pytest.raises(PolicyEvaluationError, match="Core ToolCall"):
        from agentproof_policy import policy as policy_module

        policy_module._matches(policy.rules[0].select, object())
