# Threat Model

| Threat | Control |
|---|---|
| Policy-text code execution | Closed line grammar; no imports, calls, variables, expressions, or includes. |
| Non-deterministic evidence | Explicit timestamp, ordered rule/event traversal, canonical policy fingerprint, and Core finding identity. |
| Overclaiming adapter equivalence | Rego/Cedar output is marked review-only and is never compiled or executed. |
| Secret/result leakage | DSL consumes only typed Core event fields; arbitrary attributes and raw payloads are inaccessible. |
| Resource exhaustion | Source, line, line-length, rule, identifier, and text bounds; no recursion or external resolution. |
| Implicit trust escalation | The evaluator never infers approval, capability, authorization, or side effect. |

The evaluator can report invariant violations only. It cannot verify a trace’s authenticity, decide
production authorization, confirm consent, replay a tool call, or substitute for a policy engine.
