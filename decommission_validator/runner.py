"""高层编排门面：规划、审批执行、报告装配。

CLI 与测试都通过这里的函数驱动整个系统，保证两条路径语义一致。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from .approval import Approval, ApprovalGate, ApprovalError, ApprovalGrant
from .backend import SimulatedBackend
from .budget import MemoryGuard, QueryBudget, MaintenanceWindow
from .clock import FakeClock, FakeWaiter
from .executor import Executor
from .inventory import QueryGateway, ScenarioInventorySource, DiscoveryService
from .ledger import Ledger
from .model import RunStatus
from .planner import Planner, build_plan
from .report import RunReport
from .scenario import Scenario
from .verifier import Verifier


def plan_scenario(
    scenario: Scenario,
    query_quota: Optional[int] = None,
    page_size: Optional[int] = None,
    batch_size: Optional[int] = None,
) -> tuple:
    """有界发现 + 规划，返回 ``(plan, discovery, graph)``。"""
    budget = QueryBudget(query_quota if query_quota is not None else scenario.policy.query_quota)
    gateway = QueryGateway(
        ScenarioInventorySource(scenario),
        budget,
        batch_size=batch_size or scenario.policy.batch_size,
        page_size=page_size or scenario.policy.page_size,
    )
    discovery = DiscoveryService(gateway).discover(scenario.seeds)
    planner = Planner(scenario.policy)
    epoch = scenario.active_incident_epoch()
    plan = planner.plan(
        discovery.graph,
        now=scenario.now,
        active_epoch=epoch,
        seeds=scenario.seeds,
        discovery=discovery,
    )
    return plan, discovery, discovery.graph


def _load_or_create_backend(scenario: Scenario, state_dir: Optional[Path]) -> SimulatedBackend:
    if state_dir is not None:
        backend_path = state_dir / "backend.json"
        if backend_path.exists():
            return SimulatedBackend.load(backend_path, scenario)
    return SimulatedBackend(scenario)


def execute_plan(
    scenario: Scenario,
    plan,
    approval: Optional[Approval],
    *,
    state_dir: Optional[str | Path] = None,
    workers: Optional[int] = None,
    window_seconds: Optional[int] = None,
    memory_budget_mb: Optional[int] = None,
    clock: Optional[FakeClock] = None,
    save_state: bool = True,
    executed: bool = True,
) -> RunReport:
    """用冻结计划 + 审批执行（或在 ``executed=False`` 时仅做审批 / 安全预检）。"""
    persist_state = bool(save_state and executed and state_dir is not None)
    state_path = Path(state_dir) if persist_state else None
    if state_path is not None:
        state_path.mkdir(parents=True, exist_ok=True)

    current_epoch = scenario.active_incident_epoch()
    run_clock = clock or FakeClock(scenario.now)
    now = run_clock.now()

    # 审批门先于任何台账 / 后端写入：拒绝时不产生副作用。
    gate = ApprovalGate()
    grant: Optional[ApprovalGrant] = None
    approval_error: Optional[ApprovalError] = None
    if executed:
        try:
            grant = gate.validate(approval, plan, now=scenario.now, current_epoch=current_epoch)
        except ApprovalError as exc:
            approval_error = exc

    if approval_error is not None:
        return RunReport(
            status=RunStatus.APPROVAL_REJECTED,
            scenario_name=scenario.name,
            now=scenario.now,
            plan_id=plan.plan_id,
            fingerprint=plan.fingerprint,
            approval_id=approval.approval_id if approval else None,
            approval_epoch=approval.incident_epoch if approval else None,
            approval_valid=False,
            current_incident_epoch=current_epoch,
            executed=False,
            budget=dict(plan.query_metrics),
            blockers=[{"code": approval_error.code, "message": approval_error.message,
                       "severity": "block"}],
            error=approval_error.message,
            state_dir=str(state_path) if state_path else None,
        )

    backend = _load_or_create_backend(scenario, state_path)
    ledger = Ledger.open_or_create(
        state_path, plan.fingerprint, set(plan.action_asset_scope())
    ) if state_path is not None else Ledger(
        fingerprint=plan.fingerprint, scope=set(plan.action_asset_scope())
    )

    existing_receipts = ledger.all_receipts()
    rerun = any(r.status in ("done", "already_done", "blocked", "failed") for r in existing_receipts)

    window_limit = window_seconds if window_seconds is not None else scenario.policy.window_seconds
    window = MaintenanceWindow(window_limit)
    memory_guard: Optional[MemoryGuard] = None
    if memory_budget_mb is not None or scenario.policy.memory_budget_mb:
        memory_guard = MemoryGuard(memory_budget_mb or scenario.policy.memory_budget_mb)
        memory_guard.start()

    outcome = None
    fatal_error = ""
    if executed:
        executor = Executor(
            plan=plan,
            grant=grant,
            backend=backend,
            ledger=ledger,
            clock=run_clock,
            window=window,
            waiter=FakeWaiter(run_clock),
            workers=workers or scenario.policy.max_workers,
            max_attempts=scenario.policy.max_attempts,
            memory_guard=memory_guard,
        )
        try:
            outcome = executor.run()
        except Exception as exc:  # noqa: BLE001 - 顶层兜底，报告化
            fatal_error = f"{type(exc).__name__}: {exc}"
            ledger.flush()

    if save_state and state_path is not None:
        ledger.flush()
        backend.save(state_path / "backend.json")

    verification = None
    if executed and not fatal_error:
        verifier = Verifier(plan, backend, ledger, scope=grant.scope if grant else None)
        verification = verifier.verify().to_dict()

    if memory_guard is not None:
        try:
            memory_guard.check("final")
        except Exception as exc:  # noqa: BLE001
            fatal_error = f"{type(exc).__name__}: {exc}"
        memory_peak_mb = round(memory_guard.peak_mb(), 2)
    else:
        memory_peak_mb = None

    counts = _build_counts(plan, ledger, backend, outcome)
    blockers = _collect_blockers(plan, ledger)
    new_out_of_scope = [
        aid for aid in sorted(scenario.assets)
        if aid not in plan.decisions and aid not in plan.action_asset_scope()
    ]

    if fatal_error:
        status = RunStatus.FAILED
    elif verification is not None and not verification["ok"]:
        status = RunStatus.SAFETY_VIOLATION
    elif not plan.discovery_complete:
        status = RunStatus.DISCOVERY_INCOMPLETE
    elif outcome is not None and outcome.window_exhausted:
        status = RunStatus.WINDOW_EXHAUSTED
    elif any(b["severity"] == "block" for b in blockers):
        status = RunStatus.COMPLETED_WITH_BLOCKERS
    else:
        status = RunStatus.COMPLETED

    report = RunReport(
        status=status,
        scenario_name=scenario.name,
        now=scenario.now,
        plan_id=plan.plan_id,
        fingerprint=plan.fingerprint,
        approval_id=approval.approval_id if approval else None,
        approval_epoch=approval.incident_epoch if approval else None,
        approval_valid=grant is not None,
        current_incident_epoch=current_epoch,
        executed=executed,
        rerun=rerun,
        counts=counts,
        budget={
            **dict(plan.query_metrics),
            **window.metrics(),
            "clock_now": run_clock.now(),
            "memory_peak_mb": memory_peak_mb,
        },
        decisions=[decision.to_dict() for _, decision in sorted(plan.decisions.items())],
        blockers=blockers,
        receipts=[receipt.to_dict() for receipt in ledger.all_receipts()],
        newly_discovered_out_of_scope=new_out_of_scope,
        verification=verification,
        error=fatal_error,
        state_dir=str(state_path) if state_path else None,
    )
    return report


def run_validation(
    scenario: Scenario,
    plan: Optional[Any] = None,
    approval: Optional[Approval] = None,
    *,
    state_dir: Optional[str | Path] = None,
    execute: bool = False,
    **kwargs: Any,
) -> RunReport:
    """一次性便捷入口：缺省先规划；``execute=True`` 时要求审批并执行。"""
    if plan is None:
        plan, _, _ = plan_scenario(scenario, query_quota=kwargs.pop("query_quota", None))
    return execute_plan(
        scenario, plan, approval,
        state_dir=state_dir, executed=execute, **kwargs,
    )


def write_report(report: RunReport, path: str | Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report.to_json(), encoding="utf-8")


def _build_counts(plan, ledger: Ledger, backend: SimulatedBackend, outcome) -> Dict[str, int]:
    disposition_counts: Dict[str, int] = {}
    for decision in plan.decisions.values():
        disposition_counts[decision.disposition] = disposition_counts.get(decision.disposition, 0) + 1
    receipt_counts = ledger.status_counts()
    counts: Dict[str, int] = {
        "assets_in_graph": len(plan.decisions),
        "planned_actions": len(plan.actions),
        "deleted_assets_confirmed": len(backend.delete_performed),
        "backend_delete_calls_actual": sum(backend.delete_performed.values()),
    }
    for key, value in disposition_counts.items():
        counts[f"decision_{key}"] = value
    for key, value in receipt_counts.items():
        counts[f"receipt_{key}"] = value
    if outcome is not None:
        counts["new_receipts_this_run"] = len(outcome.new_receipts)
    return counts


def _collect_blockers(plan, ledger: Ledger) -> List[Dict[str, Any]]:
    seen = set()
    result: List[Dict[str, Any]] = []

    def add(blocker) -> None:
        key = (blocker.code, blocker.asset_id, ",".join(blocker.refs))
        if key in seen:
            return
        seen.add(key)
        result.append(blocker.to_dict())

    for blocker in plan.blockers:
        add(blocker)
    for receipt in ledger.all_receipts():
        if receipt.status in ("blocked", "failed"):
            from .model import Blocker
            add(Blocker(
                code=receipt.codes[0] if receipt.codes else f"action_{receipt.status}",
                message=receipt.detail,
                asset_id=receipt.asset_id,
                refs=receipt.codes[1:],
                severity="block" if receipt.status == "blocked" else "block",
            ))
    return result
