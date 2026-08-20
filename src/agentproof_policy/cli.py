"""Local-only CLI for deterministic AgentProof Policy evaluation and review artifacts."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from datetime import datetime
from pathlib import Path
from typing import cast

from agentproof_core import WorkflowTrace

from agentproof_policy.adapters import render_cedar, render_rego
from agentproof_policy.policy import (
    PolicyDocument,
    PolicyEvaluationError,
    PolicyParseError,
    evaluate_policy,
    parse_policy,
)


def _read_policy(path: str) -> PolicyDocument:
    return parse_policy(Path(path).read_text(encoding="utf-8"))


def _parse_evaluated_at(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _evaluate(args: argparse.Namespace) -> int:
    try:
        policy = _read_policy(args.policy)
        trace_data = json.loads(Path(args.trace).read_text(encoding="utf-8"))
        trace = WorkflowTrace.model_validate(trace_data)
        result = evaluate_policy(policy, trace, _parse_evaluated_at(args.evaluated_at))
    except (OSError, ValueError, PolicyParseError, PolicyEvaluationError) as error:
        print(f"INVALID: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result.model_dump(mode="json", exclude_none=True), indent=2, sort_keys=True))
    return 0


def _render(args: argparse.Namespace) -> int:
    try:
        policy = _read_policy(args.policy)
    except (OSError, PolicyParseError) as error:
        print(f"INVALID: {error}", file=sys.stderr)
        return 2
    renderer = render_rego if args.target == "rego" else render_cedar
    print(renderer(policy), end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build local CLI commands without any network or policy-engine operation."""

    parser = argparse.ArgumentParser(prog="agentproof-policy")
    commands = parser.add_subparsers(dest="command", required=True)
    evaluate = commands.add_parser(
        "evaluate", help="Evaluate an invariant policy over Core trace JSON."
    )
    evaluate.add_argument("policy")
    evaluate.add_argument("trace")
    evaluate.add_argument(
        "--evaluated-at", required=True, help="Explicit ISO-8601 evaluation timestamp."
    )
    evaluate.set_defaults(handler=_evaluate)
    render = commands.add_parser("render", help="Render a non-executing review artifact.")
    render.add_argument("target", choices=("rego", "cedar"))
    render.add_argument("policy")
    render.set_defaults(handler=_render)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process-style status code."""

    args = build_parser().parse_args(argv)
    handler = cast(Callable[[argparse.Namespace], int], args.handler)
    return handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
