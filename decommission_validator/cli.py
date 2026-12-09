"""命令行入口：plan / approve / run / verify / generate。"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .approval import Approval, issue_approval
from .generate import generate_scenario_dict, write_generated_scenario
from .model import RunStatus
from .report import RunReport
from .runner import execute_plan, plan_scenario, write_report
from .scenario import ScenarioFormatError, load_scenario


def _load_json(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _cmd_plan(args: argparse.Namespace) -> int:
    scenario = load_scenario(args.scenario)
    plan, discovery, _ = plan_scenario(
        scenario,
        query_quota=args.query_quota,
        page_size=args.page_size,
        batch_size=args.batch_size,
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(plan.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"计划已写入 {out}")
    print(f"  plan_id={plan.plan_id} fingerprint={plan.fingerprint}")
    print(f"  资产={len(plan.decisions)} 动作={len(plan.actions)} "
          f"查询={discovery.queries_used}/{discovery.query_quota} "
          f"发现完整={discovery.complete}")
    blocked = [b for b in plan.blockers if b.severity == "block"]
    retained = [d for d in plan.decisions.values() if d.disposition == "retain"]
    print(f"  阻塞原因={len(blocked)} 保留资产={len(retained)}")
    if not discovery.complete:
        print("  警告: 引用闭包不完整，计划未包含删除动作", file=sys.stderr)
        return 4
    return 0


def _cmd_approve(args: argparse.Namespace) -> int:
    from .model import Plan

    plan = Plan.from_dict(_load_json(args.plan))
    approval = issue_approval(
        plan=plan,
        approver=args.approver,
        issued_at=args.issued_at,
        incident_epoch=args.incident_epoch,
        expires_at=args.expires_at,
        approval_id=args.approval_id,
        note=args.note or "",
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(approval.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"审批已写入 {out}")
    print(f"  approval_id={approval.approval_id} epoch={approval.incident_epoch} "
          f"fingerprint={approval.plan_fingerprint[:16]}… scope={len(approval.scope_asset_ids)}")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    try:
        scenario = load_scenario(args.scenario)
    except ScenarioFormatError as exc:
        print(f"场景错误: {exc}", file=sys.stderr)
        return 1

    from .model import Plan

    plan = Plan.from_dict(_load_json(args.plan))
    approval = Approval.from_dict(_load_json(args.approval)) if args.approval else None

    report = execute_plan(
        scenario,
        plan,
        approval,
        state_dir=args.state_dir,
        workers=args.workers,
        window_seconds=args.window_seconds,
        memory_budget_mb=args.memory_mb,
        executed=not args.dry_run,
    )

    if args.out:
        write_report(report, args.out)

    if args.json:
        print(report.to_json())
    else:
        print(report.human_text())
        if args.out:
            print(f"\n报告已写入 {args.out}")
    return report.exit_code()


def _cmd_verify(args: argparse.Namespace) -> int:
    from .model import Plan
    from .backend import SimulatedBackend
    from .ledger import Ledger
    from .verifier import Verifier

    scenario = load_scenario(args.scenario)
    plan = Plan.from_dict(_load_json(args.plan))
    state_dir = Path(args.state_dir)
    backend_path = state_dir / "backend.json"
    if backend_path.exists():
        backend = SimulatedBackend.load(backend_path, scenario)
    else:
        backend = SimulatedBackend(scenario)
    ledger = Ledger.open_or_create(state_dir, plan.fingerprint, set(plan.action_asset_scope()))
    result = Verifier(plan, backend, ledger).verify()
    report = RunReport(
        status=RunStatus.COMPLETED if result.ok else RunStatus.SAFETY_VIOLATION,
        scenario_name=scenario.name,
        now=scenario.now,
        plan_id=plan.plan_id,
        fingerprint=plan.fingerprint,
        verification=result.to_dict(),
        counts={"deleted_assets_confirmed": len(backend.delete_performed)},
    )
    if args.json:
        print(report.to_json())
    else:
        print(report.human_text())
    return 0 if result.ok else 2


def _cmd_generate(args: argparse.Namespace) -> int:
    data = generate_scenario_dict(
        n_endpoints=args.endpoints,
        n_jobs=args.jobs,
        n_dns=args.dns,
        n_alerts=args.alerts,
        n_backups=args.backups,
        n_credentials=args.credentials,
        n_evidence_eligible=args.evidence,
        n_evidence_held=args.held,
        query_quota=args.query_quota,
        page_size=args.page_size,
        workers=args.workers,
        memory_budget_mb=args.memory_mb,
        shared_backups=args.shared_backups,
        stale_incident=args.stale_incident,
    )
    path = write_generated_scenario(args.out)
    print(f"规模场景已写入 {path}: assets={len(data['assets'])} edges={len(data['edges'])}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m decommission_validator",
        description="服务下线引用清理与证据保全验证系统（离线纯逻辑）",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_plan = sub.add_parser("plan", help="有界发现引用并生成冻结计划")
    p_plan.add_argument("scenario")
    p_plan.add_argument("--out", default="plan.json")
    p_plan.add_argument("--query-quota", type=int, default=None)
    p_plan.add_argument("--page-size", type=int, default=None)
    p_plan.add_argument("--batch-size", type=int, default=None)
    p_plan.set_defaults(func=_cmd_plan)

    p_approve = sub.add_parser("approve", help="针对计划签发纪元绑定审批")
    p_approve.add_argument("plan")
    p_approve.add_argument("--approver", required=True)
    p_approve.add_argument("--out", default="approval.json")
    p_approve.add_argument("--approval-id", default=None)
    p_approve.add_argument("--incident-epoch", type=int, default=None)
    p_approve.add_argument("--issued-at", type=int, default=None)
    p_approve.add_argument("--expires-at", type=int, default=None)
    p_approve.add_argument("--note", default=None)
    p_approve.set_defaults(func=_cmd_approve)

    p_run = sub.add_parser("run", help="校验审批并按计划并发执行清理")
    p_run.add_argument("scenario")
    p_run.add_argument("--plan", required=True)
    p_run.add_argument("--approval", default=None, help="审批 JSON；--dry-run 时可省略")
    p_run.add_argument("--state-dir", default=".decomm-state")
    p_run.add_argument("--out", default=None, help="报告 JSON 输出路径")
    p_run.add_argument("--workers", type=int, default=None)
    p_run.add_argument("--window-seconds", type=int, default=None)
    p_run.add_argument("--memory-mb", type=int, default=None)
    p_run.add_argument("--dry-run", action="store_true", help="只规划 / 校验，不变更")
    p_run.add_argument("--json", action="store_true", help="输出 JSON 报告")
    p_run.set_defaults(func=_cmd_run)

    p_verify = sub.add_parser("verify", help="基于 state 台账与后端快照做不变量校验")
    p_verify.add_argument("scenario")
    p_verify.add_argument("--plan", required=True)
    p_verify.add_argument("--state-dir", default=".decomm-state")
    p_verify.add_argument("--json", action="store_true")
    p_verify.set_defaults(func=_cmd_verify)

    p_gen = sub.add_parser("generate", help="生成大规模压测场景 JSON")
    p_gen.add_argument("--out", default="large_scenario.json")
    p_gen.add_argument("--endpoints", type=int, default=16000)
    p_gen.add_argument("--jobs", type=int, default=2000)
    p_gen.add_argument("--dns", type=int, default=500)
    p_gen.add_argument("--alerts", type=int, default=500)
    p_gen.add_argument("--backups", type=int, default=500)
    p_gen.add_argument("--credentials", type=int, default=500)
    p_gen.add_argument("--evidence", type=int, default=500)
    p_gen.add_argument("--held", type=int, default=10)
    p_gen.add_argument("--query-quota", type=int, default=5000)
    p_gen.add_argument("--page-size", type=int, default=200)
    p_gen.add_argument("--workers", type=int, default=16)
    p_gen.add_argument("--memory-mb", type=int, default=512)
    p_gen.add_argument("--shared-backups", action="store_true")
    p_gen.add_argument("--stale-incident", action="store_true")
    p_gen.set_defaults(func=_cmd_generate)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ScenarioFormatError as exc:
        print(f"场景错误: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
