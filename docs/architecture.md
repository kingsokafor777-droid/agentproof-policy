# AgentProof Policy Architecture

## Purpose

`agentproof-policy` evaluates a small, readable invariant language over an immutable
`agentproof-core` `WorkflowTrace`. It produces deterministic `PolicyResult` and `Finding`
contracts without a network connection, wall-clock dependency, dynamic code evaluation, Rego
runtime, Cedar runtime, policy bundle download, or live tool invocation.

The project owns one policy language and one reference evaluator. Rego and Cedar outputs are
**review artifacts only**: they allow a security engineer to inspect how an AgentProof invariant
might be represented in another policy system, but they are not executed, compiled, fetched, or
claimed to be behaviorally equivalent outside the documented subset.

## The APF-Invariant DSL v1

Policy files are UTF-8 line documents. Blank lines and lines beginning with `#` are ignored.
Whitespace is structural; strings are double-quoted. The grammar intentionally avoids imports,
variables, interpolation, includes, user-defined functions, recursion, regular expressions, and
general expression evaluation.

```text
policy irreversible-actions version 1.0

rule irreversible-requires-approval
  select side_effect == irreversible
  require approval == approved
  severity critical
  title "Irreversible action requires approved human evidence"
  description "An irreversible tool call was observed without approved evidence."
  remediation "Require an approved human gate before irreversible execution."
end
```

The policy header is required once. Every rule requires exactly one `select`, exactly one `require`,
one severity, title, and description; remediation is optional. The parser rejects duplicate
directives, unknown directives, unknown fields/operators/values, unknown top-level text, missing
`end`, malformed quoting, non-finite values, and text outside a policy/rule block.

## Fields and predicates

Each predicate is `field operator value`. `==` is allowed for scalar evidence; `contains` is
allowed for tuple evidence. The following field vocabulary is closed in v1.

| Field | Operator | Core evidence source |
|---|---|---|
| `side_effect` | `==` | `ToolCall.side_effect` |
| `outcome` | `==` | `ToolCall.outcome` |
| `approval` | `==` | `ToolCall.approval.state` |
| `actor_kind` | `==` | `ToolCall.actor.kind` |
| `tool_id` | `==` | `ToolCall.tool.server_id:name` |
| `capability` | `contains` | `ToolCall.requested_capabilities` |
| `input_label` | `contains` | `ToolCall.input_labels` |
| `output_label` | `contains` | `ToolCall.output_labels` |

Values are exact, case-sensitive Core enum values or stable identifiers. There is no implicit
coercion. A rule applies to every event satisfying `select`. It produces one violation finding for
each selected event that does **not** satisfy `require`. A rule with no selected events passes; a
policy with no violations passes. Finding order is source rule order followed by trace event order.

## Deterministic evaluation and evidence

Evaluation receives an explicit timezone-aware `evaluated_at` timestamp; it never reads system time.
The evaluator binds output to the trace’s canonical fingerprint and the policy’s immutable ID/version.
Each violation is produced through `Finding.from_violation`, which derives stable finding/evidence
identities from the trace, policy, rule, and event IDs. The result uses the Core `PolicyResult`
consistency rules: a fail has findings; a pass has none; parser/evaluator faults do not silently turn
into a pass.

```text
for rule in source order:
  for event in trace order:
    if select(event) and not require(event): emit one stable finding
decision = fail if any finding exists else pass
```

The evaluator derives no approval, identity, side-effect, capability, label, authorization, or tool
result fact. It only consumes fields already present in the Core contract.

## Rego and Cedar artifact boundary

Rego is a declarative policy language for structured data; it is a separate query engine with its
own evaluation semantics.[1] Cedar policies have permit/forbid effects over principal, action, and
resource scope, optional conditions, and deny-overrides behavior.[2] Neither is embedded in this
package.

| Artifact | Output purpose | Boundaries |
|---|---|---|
| `render_rego` | A deterministic Rego source artifact showing event-local violation conditions over `input.events`. | No OPA dependency, build, bundle, data import, or execution. Tool IDs and tuple fields are rendered only within documented string/list shapes. |
| `render_cedar` | A deterministic Cedar **context-mapping template** showing how one event-local violation could become a `forbid` decision. | It is not a complete trace-policy translation, supplies no entity schema, is not executed, and must be reviewed before use. |

Both artifacts include the source policy fingerprint and explicit `REVIEW REQUIRED` warning. Adapter rendering fails closed for policy identifiers that cannot become safe package/annotation identifiers. A generated artifact is provenance evidence, **not** an attestation that OPA or Cedar accepts or enforces it.

## Security rules

> Policy text is configuration, not executable code. An artifact is a review aid, not a policy-runtime decision.

The parser caps policy file size, line count, line length, rule count, title/description/remediation
length, and identifier length. It rejects control characters and does not resolve paths, includes,
URLs, imports, references, templates, or environment variables. The CLI accepts a local policy and
trace JSON plus an explicit evaluation timestamp; it never contacts an external policy service.

## Public API

| Symbol | Responsibility |
|---|---|
| `parse_policy` | Parses APF-Invariant DSL source into immutable policy/rule objects. |
| `evaluate_policy` | Evaluates a parsed policy against a Core trace with explicit time. |
| `evaluate_source` | Parses and evaluates source in one deterministic call. |
| `render_rego` / `render_cedar` | Generates bounded, non-executing review artifacts. |
| `PolicyParseError` / `PolicyEvaluationError` | Fail-closed policy/input boundary errors. |

## Release acceptance criteria

1. Equivalent source and trace inputs always yield the same decision, findings, summary,
   policy fingerprint, and adapter artifact.
2. Every violation has a Core-valid stable finding tied to exactly one observed event.
3. A pass has no findings; a fail includes only source-order/event-order violations.
4. Unknown syntax, duplicate directives, unsafe identifiers, invalid enum values, unavailable
   fields, missing timestamps, unsupported operators, and malformed trace JSON fail closed.
5. Generated Rego/Cedar output is deterministic, marked as non-executing review material, and
   requires no OPA/Cedar package, network, credentials, or external runtime.
6. Strict formatting, linting, typing, deterministic offline tests, at least 95% branch coverage,
   source/wheel construction, metadata validation, and immutable-pinned CI pass.

## References

[1]: https://www.openpolicyagent.org/docs/policy-language "Open Policy Agent: Rego policy language"
[2]: https://docs.cedarpolicy.com/policies/syntax-policy.html "Cedar: basic policy construction"
