# Contributing to AgentProof Policy

Contributions must retain the deterministic and offline policy boundary. Do not add dynamic code
evaluation, imports, includes, template interpolation, environment access, policy downloads, live
OPA/Cedar execution, credentials, tool invocation, or automatic side-effect/approval inference.

Any language, evaluation, identity, finding-order, or adapter-artifact change requires a sealed
fixture, deterministic contract test, documentation change, and compatibility classification.
