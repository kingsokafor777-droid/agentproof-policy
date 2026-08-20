from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from agentproof_core import WorkflowTrace

from agentproof_policy import PolicyDocument, parse_policy


@pytest.fixture
def policy_source() -> str:
    return (Path(__file__).parents[1] / "fixtures" / "restricted-output.apf").read_text(
        encoding="utf-8"
    )


@pytest.fixture
def policy(policy_source: str) -> PolicyDocument:
    return parse_policy(policy_source)


@pytest.fixture
def trace() -> WorkflowTrace:
    path = Path(__file__).parents[1] / "fixtures" / "restricted-output.trace.json"
    return WorkflowTrace.model_validate(json.loads(path.read_text(encoding="utf-8")))


@pytest.fixture
def evaluated_at() -> datetime:
    return datetime(2026, 8, 20, 12, 30, tzinfo=timezone.utc)
