"""Closed APF-Invariant DSL parsing and deterministic Core workflow evaluation."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Final, Literal

from agentproof_core import (
    Finding,
    FindingSeverity,
    PolicyDecision,
    PolicyRef,
    PolicyResult,
    WorkflowTrace,
    sha256_hexdigest,
)

_IDENTIFIER_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_HEADER_RE: Final[re.Pattern[str]] = re.compile(
    r"^policy\s+(?P<policy_id>[A-Za-z0-9][A-Za-z0-9._:-]{0,127})\s+version\s+(?P<version>\S+)$"
)
_RULE_RE: Final[re.Pattern[str]] = re.compile(
    r"^rule\s+(?P<rule_id>[A-Za-z0-9][A-Za-z0-9._:-]{0,127})$"
)
_PREDICATE_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?P<field>[a-z_]+)\s+(?P<operator>==|contains)\s+(?P<value>[A-Za-z0-9._:-]+)$"
)
_MAX_SOURCE_BYTES: Final[int] = 64_000
_MAX_LINES: Final[int] = 1_000
_MAX_RULES: Final[int] = 128
_MAX_LINE_LENGTH: Final[int] = 1_024
_SCALAR_FIELDS: Final[frozenset[str]] = frozenset(
    {"side_effect", "outcome", "approval", "actor_kind", "tool_id"}
)
_TUPLE_FIELDS: Final[frozenset[str]] = frozenset({"capability", "input_label", "output_label"})
_VALID_VALUES: Final[dict[str, frozenset[str] | None]] = {
    "side_effect": frozenset({"none", "read", "write", "irreversible"}),
    "outcome": frozenset({"succeeded", "failed", "blocked", "cancelled", "unknown"}),
    "approval": frozenset({"not_required", "pending", "approved", "denied", "expired"}),
    "actor_kind": frozenset({"agent", "human", "service", "system"}),
    "input_label": frozenset({"public", "internal", "confidential", "restricted"}),
    "output_label": frozenset({"public", "internal", "confidential", "restricted"}),
    "tool_id": None,
    "capability": None,
}


class PolicyParseError(ValueError):
    """Raised when untrusted DSL text does not meet the strict APF-Invariant grammar."""


class PolicyEvaluationError(ValueError):
    """Raised when a parsed policy cannot be evaluated against valid Core evidence."""


@dataclass(frozen=True)
class Predicate:
    """One closed-vocabulary condition against a single Core tool-call event."""

    field: str
    operator: Literal["==", "contains"]
    value: str

    def to_dict(self) -> dict[str, str]:
        """Return a canonical policy predicate representation."""

        return {"field": self.field, "operator": self.operator, "value": self.value}


@dataclass(frozen=True)
class Rule:
    """A single event-local invariant: selected events must satisfy a required predicate."""

    rule_id: str
    select: Predicate
    require: Predicate
    severity: FindingSeverity
    title: str
    description: str
    remediation: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Return the deterministic rule payload used for policy identity."""

        return {
            "rule_id": self.rule_id,
            "select": self.select.to_dict(),
            "require": self.require.to_dict(),
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class PolicyDocument:
    """An immutable APF-Invariant policy source parsed without executable extensions."""

    policy_id: str
    version: str
    rules: tuple[Rule, ...]

    @property
    def reference(self) -> PolicyRef:
        """Return the published Core policy identity."""

        return PolicyRef(policy_id=self.policy_id, version=self.version)

    def canonical_payload(self) -> dict[str, object]:
        """Return source-independent stable policy identity material."""

        return {
            "dsl_version": "1.0",
            "policy_id": self.policy_id,
            "version": self.version,
            "rules": [rule.to_dict() for rule in self.rules],
        }

    def fingerprint(self) -> str:
        """Return the SHA-256 identity of parsed policy semantics."""

        return sha256_hexdigest(self.canonical_payload())


def parse_policy(source: str) -> PolicyDocument:
    """Parse strict line-oriented APF-Invariant DSL source without imports or evaluation."""

    encoded = source.encode("utf-8")
    if len(encoded) > _MAX_SOURCE_BYTES:
        raise PolicyParseError(f"Policy source may not exceed {_MAX_SOURCE_BYTES} UTF-8 bytes.")
    lines = source.splitlines()
    if len(lines) > _MAX_LINES:
        raise PolicyParseError(f"Policy source may not exceed {_MAX_LINES} lines.")

    document: PolicyDocument | None = None
    active: dict[str, object] | None = None
    rules: list[Rule] = []
    for line_number, original in enumerate(lines, start=1):
        _validate_source_line(original, line_number)
        line = original.strip()
        if not line or line.startswith("#"):
            continue
        if document is None:
            header = _HEADER_RE.fullmatch(line)
            if header is None:
                raise PolicyParseError(
                    f"Line {line_number}: expected a policy <id> version <version> header."
                )
            policy_id = header.group("policy_id")
            version = header.group("version")
            if len(version) > 64:
                raise PolicyParseError(
                    f"Line {line_number}: policy version may not exceed 64 characters."
                )
            document = PolicyDocument(policy_id=policy_id, version=version, rules=())
            continue
        if active is None:
            rule_match = _RULE_RE.fullmatch(line)
            if rule_match is None:
                raise PolicyParseError(f"Line {line_number}: expected a rule <id> declaration.")
            if len(rules) >= _MAX_RULES:
                raise PolicyParseError(f"Policy may not exceed {_MAX_RULES} rules.")
            active = {"rule_id": rule_match.group("rule_id"), "line": line_number}
            continue
        if line == "end":
            rules.append(_build_rule(active))
            active = None
            continue
        _parse_directive(line, line_number, active)

    if document is None:
        raise PolicyParseError("Policy source must include a policy header.")
    if active is not None:
        raise PolicyParseError(f"Rule {active['rule_id']!r} is missing its end marker.")
    if not rules:
        raise PolicyParseError("Policy source must include at least one rule.")
    duplicate_ids = {
        rule.rule_id for rule in rules if sum(item.rule_id == rule.rule_id for item in rules) > 1
    }
    if duplicate_ids:
        raise PolicyParseError(f"Policy contains duplicate rule IDs: {sorted(duplicate_ids)}.")
    return PolicyDocument(
        policy_id=document.policy_id, version=document.version, rules=tuple(rules)
    )


def evaluate_source(source: str, trace: WorkflowTrace, evaluated_at: datetime) -> PolicyResult:
    """Parse and evaluate a policy in one explicit deterministic operation."""

    return evaluate_policy(parse_policy(source), trace, evaluated_at)


def evaluate_policy(
    policy: PolicyDocument, trace: WorkflowTrace, evaluated_at: datetime
) -> PolicyResult:
    """Evaluate every rule in source order and every event in trace order."""

    timestamp = _utc_timestamp(evaluated_at)
    findings: list[Finding] = []
    for rule in policy.rules:
        for event in trace.events:
            if _matches(rule.select, event) and not _matches(rule.require, event):
                findings.append(
                    Finding.from_violation(
                        trace_id=trace.trace_id,
                        policy=policy.reference,
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        title=rule.title,
                        description=rule.description,
                        remediation=rule.remediation,
                        event_ids=(event.event_id,),
                    )
                )
    decision = PolicyDecision.FAIL if findings else PolicyDecision.PASS
    summary = (
        f"Policy {policy.policy_id}@{policy.version} evaluated {len(policy.rules)} rule(s) over "
        f"{len(trace.events)} event(s): {decision.value}."
    )
    return PolicyResult(
        trace_id=trace.trace_id,
        trace_fingerprint=trace.fingerprint(),
        policy=policy.reference,
        decision=decision,
        evaluated_at=timestamp,
        findings=tuple(findings),
        summary=summary,
    )


def _validate_source_line(line: str, line_number: int) -> None:
    if len(line) > _MAX_LINE_LENGTH:
        raise PolicyParseError(f"Line {line_number} may not exceed {_MAX_LINE_LENGTH} characters.")
    if any(ord(character) < 32 and character not in {"\t"} for character in line):
        raise PolicyParseError(f"Line {line_number} contains a disallowed control character.")


def _parse_directive(line: str, line_number: int, active: dict[str, object]) -> None:
    directive, separator, remainder = line.partition(" ")
    if not separator or not remainder.strip():
        raise PolicyParseError(f"Line {line_number}: expected a directive and value.")
    if directive in active:
        raise PolicyParseError(
            f"Line {line_number}: duplicate {directive!r} directive in one rule."
        )
    value = remainder.strip()
    if directive in {"select", "require"}:
        active[directive] = _parse_predicate(value, line_number)
        return
    if directive == "severity":
        try:
            active[directive] = FindingSeverity(value)
        except ValueError as error:
            raise PolicyParseError(
                f"Line {line_number}: severity must be a Core severity value."
            ) from error
        return
    if directive in {"title", "description", "remediation"}:
        active[directive] = _quoted_text(value, directive, line_number)
        return
    raise PolicyParseError(f"Line {line_number}: unsupported rule directive {directive!r}.")


def _parse_predicate(value: str, line_number: int) -> Predicate:
    match = _PREDICATE_RE.fullmatch(value)
    if match is None:
        raise PolicyParseError(f"Line {line_number}: expected a closed-vocabulary predicate.")
    field = match.group("field")
    operator = match.group("operator")
    raw_value = match.group("value")
    if field in _SCALAR_FIELDS and operator != "==":
        raise PolicyParseError(f"Line {line_number}: {field} only supports ==.")
    if field in _TUPLE_FIELDS and operator != "contains":
        raise PolicyParseError(f"Line {line_number}: {field} only supports contains.")
    allowed_values = _VALID_VALUES.get(field)
    if field not in _VALID_VALUES:
        raise PolicyParseError(f"Line {line_number}: unknown policy field {field!r}.")
    if allowed_values is not None and raw_value not in allowed_values:
        raise PolicyParseError(f"Line {line_number}: unsupported value {raw_value!r} for {field}.")
    return Predicate(field=field, operator=operator, value=raw_value)  # type: ignore[arg-type]


def _quoted_text(value: str, directive: str, line_number: int) -> str:
    try:
        decoded = json.loads(value)
    except json.JSONDecodeError as error:
        raise PolicyParseError(
            f"Line {line_number}: {directive} must be one JSON string."
        ) from error
    if not isinstance(decoded, str) or not decoded.strip():
        raise PolicyParseError(f"Line {line_number}: {directive} must be a non-empty string.")
    maximum = 160 if directive == "title" else 4_000
    if len(decoded) > maximum:
        raise PolicyParseError(f"Line {line_number}: {directive} exceeds {maximum} characters.")
    return decoded


def _build_rule(active: dict[str, object]) -> Rule:
    required = {"rule_id", "select", "require", "severity", "title", "description"}
    missing = required - set(active)
    if missing:
        raise PolicyParseError(
            f"Rule {active['rule_id']!r} is missing directives: {sorted(missing)}."
        )
    return Rule(
        rule_id=_string(active["rule_id"], "rule_id"),
        select=_predicate(active["select"], "select"),
        require=_predicate(active["require"], "require"),
        severity=_severity(active["severity"]),
        title=_string(active["title"], "title"),
        description=_string(active["description"], "description"),
        remediation=_optional_string(active.get("remediation"), "remediation"),
    )


def _matches(predicate: Predicate, event: object) -> bool:
    from agentproof_core import ToolCall

    if not isinstance(event, ToolCall):
        raise PolicyEvaluationError("Policy evaluation requires Core ToolCall events.")
    values = _event_values(event, predicate.field)
    if predicate.operator == "==":
        return values == (predicate.value,)
    return predicate.value in values


def _event_values(event: object, field: str) -> tuple[str, ...]:
    from agentproof_core import ToolCall

    if not isinstance(event, ToolCall):
        raise PolicyEvaluationError("Policy evaluation requires Core ToolCall events.")
    scalar_values = {
        "side_effect": event.side_effect.value,
        "outcome": event.outcome.value,
        "approval": event.approval.state.value,
        "actor_kind": event.actor.kind.value,
        "tool_id": event.tool.tool_id,
    }
    if field in scalar_values:
        return (scalar_values[field],)
    if field == "capability":
        return event.requested_capabilities
    if field == "input_label":
        return tuple(label.value for label in event.input_labels)
    if field == "output_label":
        return tuple(label.value for label in event.output_labels)
    raise PolicyEvaluationError(f"Unsupported parsed policy field {field!r}.")


def _utc_timestamp(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise PolicyEvaluationError("evaluated_at must include an explicit UTC offset.")
    return value.astimezone(timezone.utc)


def _string(value: object, field_name: str) -> str:
    if not isinstance(value, str):
        raise PolicyParseError(f"Internal parser invariant failed for {field_name}.")
    return value


def _optional_string(value: object | None, field_name: str) -> str | None:
    if value is None:
        return None
    return _string(value, field_name)


def _predicate(value: object, field_name: str) -> Predicate:
    if not isinstance(value, Predicate):
        raise PolicyParseError(f"Internal parser invariant failed for {field_name}.")
    return value


def _severity(value: object) -> FindingSeverity:
    if not isinstance(value, FindingSeverity):
        raise PolicyParseError("Internal parser invariant failed for severity.")
    return value
