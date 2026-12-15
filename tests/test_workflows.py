"""No workflow can publish, sign, tag or push: T1 of specs/release-from-release-repository.md."""

from pathlib import Path

import pytest
import yaml

WORKFLOWS = sorted((Path(__file__).resolve().parents[1] / ".github" / "workflows").glob("*.y*ml"))
FORBIDDEN_EVENTS = {"pull_request_target", "workflow_run"}


def load(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def permissions(workflow):
    """Yield every permissions value: the workflow's and each job's."""
    if "permissions" in workflow:
        yield workflow["permissions"]
    for job in (workflow.get("jobs") or {}).values():
        if "permissions" in job:
            yield job["permissions"]


def writes(value):
    if isinstance(value, str):
        return value != "read-all"
    if isinstance(value, dict):
        return [scope for scope, level in value.items() if level != "read" and level != "none"]
    return [value]


def events(workflow):
    # PyYAML reads an unquoted key `on` as True.
    on = workflow.get("on", workflow.get(True))
    if isinstance(on, str):
        return {on}
    return set(on or ())


def test_there_is_a_workflow():
    assert WORKFLOWS


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_no_workflow_declares_a_write_permission(path):
    workflow = load(path)
    found = [writes(value) for value in permissions(workflow)]
    assert found, f"{path.name}: no permissions block, so the default token scopes apply"
    assert not any(found), f"{path.name}: write permission {found}"


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_no_workflow_declares_an_environment(path):
    jobs = load(path).get("jobs") or {}
    assert [name for name, job in jobs.items() if "environment" in job] == []


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_no_workflow_runs_with_base_repository_privileges(path):
    assert not events(load(path)) & FORBIDDEN_EVENTS


def test_a_write_permission_is_detected():
    assert writes({"contents": "read", "id-token": "write"})
    assert writes("write-all")
    assert not writes({"contents": "read", "packages": "read"})
    assert not writes({})
