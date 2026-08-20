# APF-Invariant DSL v1

## Grammar

```text
document     = header rule+
header       = "policy" identifier "version" version
rule         = "rule" identifier directives "end"
directives   = select require severity title description remediation?
select       = "select" predicate
require      = "require" predicate
predicate    = scalar-field "==" value | tuple-field "contains" value
severity     = "severity" core-severity
title        = "title" json-string
description  = "description" json-string
remediation  = "remediation" json-string
```

The source has strict byte, line, line-length, rule-count, identifier, and text-length limits.
Comments begin with `#`. Unknown/duplicate/missing directives and any text outside a valid block
fail closed.

## Evaluation

For every rule in source order, each trace event in sequence order is tested. When `select` matches
and `require` does not, one finding is emitted for that event. A trace with no violations passes.
The evaluator is event-local in v1; sequence/graph semantics belong to `agentproof-replay`.

## Explicit non-features

The language does not support arbitrary Core attributes, result text, tool arguments, output
payloads, regexes, negation, time arithmetic, external state, user-defined functions, variables,
imports, includes, schema references, calls to policy runtimes, or automatic remediation.
