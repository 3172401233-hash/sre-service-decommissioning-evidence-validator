"""测试共用的场景构造器与流水线辅助。"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from decommission_validator import (  # noqa: E402
    Approval,
    execute_plan,
    issue_approval,
    parse_scenario,
    plan_scenario,
)

NOW = 10_000_000


def policy(**overrides: Any) -> Dict[str, Any]:
    result = {
        "rule_version": "decomm-evidence-rules-v1",
        "query_quota": 2000,
        "page_size": 50,
        "batch_size": 20,
        "max_workers": 4,
        "window_seconds": 100000,
        "memory_budget_mb": 512,
        "max_attempts": 2,
    }
    result.update(overrides)
    return result


class World:
    """流式构造场景世界。"""

    def __init__(
        self,
        now: int = NOW,
        incidents: Optional[list] = None,
        seeds=("svc",),
        policy_overrides: Optional[Dict[str, Any]] = None,
        name: str = "test-world",
    ):
        self.now = now
        self.incidents = incidents if incidents is not None else [
            {"epoch": 1, "started_at": now - 100000, "title": "incident-1"}
        ]
        self.seeds = list(seeds)
        self.policy = policy(**(policy_overrides or {}))
        self.name = name
        self.assets: list = []
        self.edges: list = []

    def add(self, **asset: Any) -> str:
        if "id" not in asset or "kind" not in asset:
            raise ValueError("asset 必须包含 id 与 kind")
        self.assets.append(asset)
        return str(asset["id"])

    def link(self, src: str, dst: str, relation: str) -> None:
        self.edges.append({"from": src, "to": dst, "relation": relation})

    def dict(self, now: Optional[int] = None) -> Dict[str, Any]:
        return {
            "schema_version": 1,
            "name": self.name,
            "now": self.now if now is None else now,
            "policy": self.policy,
            "incidents": self.incidents,
            "decommission_services": self.seeds,
            "assets": self.assets,
            "edges": self.edges,
        }

    def scenario(self, now: Optional[int] = None):
        return parse_scenario(self.dict(now=now))


def plan_world(world: World, **kwargs: Any):
    scenario = world.scenario()
    plan, discovery, graph = plan_scenario(scenario, **kwargs)
    return scenario, plan, discovery, graph


def run_world(
    world: World,
    tmp_path: Optional[Path] = None,
    approval: Optional[Approval] = None,
    plan=None,
    scenario=None,
    **execute_kwargs: Any,
):
    """规划 + 签发审批 + 执行的一站式辅助。"""
    if scenario is None:
        scenario = world.scenario()
    if plan is None:
        plan, _, _ = plan_scenario(scenario)
    if approval is None:
        approval = issue_approval(plan, approver="test-approver")
    state_dir = str(tmp_path) if tmp_path is not None else None
    report = execute_plan(
        scenario, plan, approval, state_dir=state_dir, **execute_kwargs
    )
    return report, plan, approval, scenario


def fresh_tmp() -> Path:
    return Path(tempfile.mkdtemp(prefix="decomm-test-"))


def clean_world() -> World:
    """一个覆盖主路径的干净小世界（所有动作都应成功）。"""
    world = World()
    world.add(id="svc", kind="service", name="pay", state="decommissioning",
              decommissioning=True, active=True)
    world.add(id="dns1", kind="dns_record", fqdn="pay.example.com",
              ttl=10, propagation_lag=10, state="resolving")
    world.add(id="alert1", kind="alert_rule", enabled=True, firing=False)
    world.add(id="bk1", kind="backup",
              retention={"retain_until": NOW - 1000, "legal_hold": False})
    world.add(id="cred1", kind="credential", accessible=True, revoked=False)
    world.add(id="job1", kind="batch_job", state="running", duration=1)
    world.add(id="ep1", kind="endpoint", state="running", active=True)
    world.add(id="ev_old", kind="audit_evidence",
              retention={"retain_until": NOW - 1000, "legal_hold": False})
    world.link("dns1", "svc", "routes_to")
    world.link("alert1", "svc", "monitors")
    world.link("bk1", "svc", "backup_of")
    world.link("svc", "cred1", "uses_credential")
    world.link("job1", "cred1", "uses_credential")
    world.link("job1", "svc", "runs_for")
    world.link("ep1", "svc", "serves")
    world.link("ev_old", "svc", "evidence_for")
    return world
