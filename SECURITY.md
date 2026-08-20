# Security Policy

## Reporting a vulnerability

Report vulnerabilities through the repository’s private security-advisory channel. Never include
real policy files, workflow traces, credentials, tool arguments/results, private schemas, customer
data, or production authorization details in a public report.

## Trust model

Policy text is untrusted configuration, not executable code. Generated Rego/Cedar material is a
review artifact, not an authorization decision or cross-engine equivalence proof. Fixtures must be
synthetic, sealed, deterministic, and free of sensitive workflow data.
