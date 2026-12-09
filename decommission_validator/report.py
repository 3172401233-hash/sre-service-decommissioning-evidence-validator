"""运行报告的结构与人类可读输出。"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .model import RunStatus


@dataclass
class RunReport:
    status: str
    scenario_name: str
    now: int
    plan_id: str = ""
    fingerprint: str = ""
    approval_id: Optional[str] = None
    approval_epoch: Optional[int] = None
    approval_valid: bool = False
    current_incident_epoch: int = 0
    executed: bool = False
    rerun: bool = False
    counts: Dict[str, int] = field(default_factory=dict)
    budget: Dict[str, Any] = field(default_factory=dict)
    decisions: List[Dict[str, Any]] = field(default_factory=list)
    blockers: List[Dict[str, Any]] = field(default_factory=list)
    receipts: List[Dict[str, Any]] = field(default_factory=list)
    newly_discovered_out_of_scope: List[str] = field(default_factory=list)
    verification: Optional[Dict[str, Any]] = None
    error: str = ""
    state_dir: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "scenario_name": self.scenario_name,
            "now": self.now,
            "plan_id": self.plan_id,
            "fingerprint": self.fingerprint,
            "approval_id": self.approval_id,
            "approval_epoch": self.approval_epoch,
            "approval_valid": self.approval_valid,
            "current_incident_epoch": self.current_incident_epoch,
            "executed": self.executed,
            "rerun": self.rerun,
            "counts": dict(self.counts),
            "budget": dict(self.budget),
            "decisions": self.decisions,
            "blockers": self.blockers,
            "receipts": self.receipts,
            "newly_discovered_out_of_scope": list(self.newly_discovered_out_of_scope),
            "verification": self.verification,
            "error": self.error,
            "state_dir": self.state_dir,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent, sort_keys=False)

    def human_text(self) -> str:
        lines: List[str] = []
        lines.append(f"场景: {self.scenario_name}  (逻辑时间 now={self.now})")
        lines.append(f"状态: {self.status}")
        if self.plan_id:
            lines.append(f"计划: {self.plan_id}  指纹 {self.fingerprint[:16]}…")
        if self.approval_id:
            lines.append(
                f"审批: {self.approval_id} 纪元 {self.approval_epoch} "
                f"校验={'通过' if self.approval_valid else '拒绝'}"
            )
        if self.current_incident_epoch:
            lines.append(f"当前事故纪元: {self.current_incident_epoch}")
        if self.error:
            lines.append(f"错误: {self.error}")
        if self.counts:
            lines.append("计数: " + "  ".join(f"{k}={v}" for k, v in sorted(self.counts.items())))
        if self.budget:
            budget_bits = [f"{k}={v}" for k, v in sorted(self.budget.items()) if isinstance(v, (int, float, str))]
            if budget_bits:
                lines.append("预算: " + "  ".join(budget_bits))
        if self.newly_discovered_out_of_scope:
            lines.append(
                "计划外新发现（不动作）: " + ", ".join(self.newly_discovered_out_of_scope[:20])
            )
        if self.blockers:
            lines.append(f"明确阻塞 / 保留 ({len(self.blockers)}):")
            for blocker in self.blockers[:50]:
                refs = f" -> {','.join(blocker.get('refs', [])[:5])}" if blocker.get("refs") else ""
                lines.append(f"  [{blocker.get('severity', 'block')}] {blocker.get('code')}: "
                             f"{blocker.get('message')}{refs}")
        if self.verification is not None:
            if self.verification.get("ok"):
                lines.append("不变量校验: 通过")
            else:
                lines.append("不变量校验: 失败")
                for violation in self.verification.get("violations", []):
                    lines.append(f"  VIOLATION {violation.get('code')}: {violation.get('message')}")
        return "\n".join(lines)

    def exit_code(self) -> int:
        if self.status == RunStatus.APPROVAL_REJECTED:
            return 3
        if self.status == RunStatus.DISCOVERY_INCOMPLETE:
            return 4
        if self.verification is not None and not self.verification.get("ok", False):
            return 2
        if self.status == RunStatus.FAILED:
            return 1
        return 0
