# Compatibility Policy

AgentProof Policy v0.1 supports `agentproof-core >=0.1.0,<0.2.0` and APF-Invariant DSL v1.
Changing a field’s interpretation, predicate semantics, finding identity, severity, evaluation order,
or adapter-artifact content is a major release. Adding a closed-vocabulary predicate with sealed
tests is a minor release. Correcting implementation defects without intended evidence changes is a
patch release.

Rego/Cedar review artifacts are not runtime compatibility guarantees. Consumers must separately
validate generated material against their pinned OPA/Cedar versions, schemas, contexts, and
authorization model.
