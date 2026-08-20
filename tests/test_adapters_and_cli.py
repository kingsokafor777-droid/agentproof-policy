from __future__ import annotations

import json
from pathlib import Path

from agentproof_policy import render_cedar, render_rego
from agentproof_policy.cli import main


def test_review_artifacts_are_deterministic_and_non_executing(policy) -> None:
    rego = render_rego(policy)
    cedar = render_cedar(policy)

    assert rego == render_rego(policy)
    assert cedar == render_cedar(policy)
    assert "REVIEW REQUIRED" in rego
    assert "REVIEW REQUIRED" in cedar
    assert policy.fingerprint() in rego
    assert policy.fingerprint() in cedar
    assert "input.events" in rego
    assert "context.event" in cedar
    assert "restricted-output-must-not-write" in rego


def test_cli_evaluates_and_renders_sealed_fixture(capsys) -> None:
    root = Path(__file__).parents[1]
    policy_path = root / "fixtures" / "restricted-output.apf"
    trace_path = root / "fixtures" / "restricted-output.trace.json"

    assert (
        main(
            [
                "evaluate",
                str(policy_path),
                str(trace_path),
                "--evaluated-at",
                "2026-08-20T12:30:00Z",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["decision"] == "fail"
    assert len(result["findings"]) == 2

    assert main(["render", "rego", str(policy_path)]) == 0
    assert "REVIEW REQUIRED" in capsys.readouterr().out


def test_cli_reports_invalid_paths_and_timestamps(capsys, tmp_path: Path) -> None:
    missing = tmp_path / "missing.apf"
    assert main(["render", "cedar", str(missing)]) == 2
    assert "INVALID:" in capsys.readouterr().err

    root = Path(__file__).parents[1]
    policy_path = root / "fixtures" / "restricted-output.apf"
    trace_path = root / "fixtures" / "restricted-output.trace.json"
    assert (
        main(["evaluate", str(policy_path), str(trace_path), "--evaluated-at", "not-a-time"]) == 2
    )
    assert "INVALID:" in capsys.readouterr().err
