# AgentProof Policy

> **Readable, deterministic workflow invariants for AgentProof traces.**

AgentProof Policy parses a deliberately small line-oriented invariant DSL and evaluates it over
immutable `agentproof-core` workflow traces. It emits Core-valid `PolicyResult` and stable
`Finding` contracts. Rego and Cedar outputs are deterministic **review artifacts**, not embedded
policy-engine decisions.

## The minimal DSL

```text
policy irreversible-actions version 1.0

rule irreversible-requires-approval
  select side_effect == irreversible
  require approval == approved
  severity critical
  title "Irreversible action requires approved human evidence"
  description "An irreversible tool call was observed without approved evidence."
end
```

Each rule selects an observed Core tool-call event and requires a second predicate to hold. A
selected event that fails its requirement produces exactly one stable finding. Rules and events are
evaluated in source/trace order. Read the complete [architecture](docs/architecture.md),
[DSL mapping](docs/dsl.md), [compatibility policy](docs/compatibility.md), and
[threat model](docs/threat-model.md) before integrating the evaluator into CI.

## Supported predicates

| Field | Operator | Evidence field |
|---|---|---|
| `side_effect`, `outcome`, `approval`, `actor_kind`, `tool_id` | `==` | Core event scalar evidence |
| `capability`, `input_label`, `output_label` | `contains` | Core event tuple evidence |

The vocabulary is closed. There are no imports, variables, interpolation, custom functions,
regular expressions, network fetches, dynamic evaluation, or policy bundle loading.

## Install and use

```bash
python -m pip install -e "../agentproof-core"
python -m pip install -e ".[dev]"

agentproof-policy evaluate fixtures/restricted-output.apf fixtures/restricted-output.trace.json \
  --evaluated-at 2026-08-20T12:30:00Z
agentproof-policy render rego fixtures/restricted-output.apf
agentproof-policy render cedar fixtures/restricted-output.apf
```

Evaluation requires an explicit timestamp; the package never reads system time. The local CLI
performs no network, runtime, transport, credential, or tool-execution action.

## Rego and Cedar boundary

| Output | What it is | What it is not |
|---|---|---|
| Rego | A reviewed source artifact illustrating event-local violation conditions over `input.events`. | An OPA dependency, build, bundle, download, query, or execution. |
| Cedar | A reviewed context-mapping template for an event-local `forbid` representation. | A complete trace-policy translation, Cedar entity schema, authorization request, or evaluation. |

Every artifact contains `REVIEW REQUIRED` and the parsed policy fingerprint. Artifact output is not
an attestation that another engine accepts or enforces it.

## Development

```bash
ruff check .
ruff format --check .
mypy
pytest
python -m build
twine check dist/*
```

All tests are deterministic, local, and use sealed synthetic policy/trace fixtures.

## License

Licensed under the [Apache License 2.0](LICENSE).
