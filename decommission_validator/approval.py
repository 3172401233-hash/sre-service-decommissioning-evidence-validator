"""审批门：把审批绑定到“事故纪元 + 计划指纹 + 作用域”。

防范两类审批事故：

* 另一场事故开始后（``incident_epoch`` 前进），旧审批即使仍在有效期内
  也必须被拒绝（``incident_epoch_mismatch``），必须针对新事故重新审批；
* 审批只能授权指纹对应的冻结动作集合；篡改 / 扩大动作范围会触发
  ``plan_fingerprint_mismatch`` / ``approval_scope_mismatch``。

同一 ``approval_id`` 的重复提交按幂等重复处理；同 id 但内容冲突
报 ``duplicate_approval_conflict``。
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional

from .model import BlockCode, Plan


class ApprovalError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class Approval:
    approval_id: str
    plan_fingerprint: str
    incident_epoch: int
    approver: str
    issued_at: int
    expires_at: Optional[int] = None
    status: str = "approved"
    scope_asset_ids: List[str] = field(default_factory=list)
    note: str = ""

    @classmethod
    def from_dict(cls, data: dict) -> "Approval":
        return cls(
            approval_id=str(data["approval_id"]),
            plan_fingerprint=str(data["plan_fingerprint"]),
            incident_epoch=int(data.get("incident_epoch", 0)),
            approver=str(data.get("approver", "")),
            issued_at=int(data.get("issued_at", 0)),
            expires_at=data.get("expires_at"),
            status=str(data.get("status", "approved")),
            scope_asset_ids=list(data.get("scope_asset_ids", [])),
            note=str(data.get("note", "")),
        )

    def to_dict(self) -> dict:
        return asdict(self)


def issue_approval(
    plan: Plan,
    approver: str,
    issued_at: Optional[int] = None,
    incident_epoch: Optional[int] = None,
    expires_at: Optional[int] = None,
    approval_id: Optional[str] = None,
    note: str = "",
) -> Approval:
    """针对冻结计划签发审批；纪元默认取计划创建时的活跃事故纪元。"""
    timestamp = int(plan.created_at if issued_at is None else issued_at)
    epoch = plan.active_incident_epoch if incident_epoch is None else int(incident_epoch)
    return Approval(
        approval_id=approval_id or f"apv-{secrets.token_hex(8)}",
        plan_fingerprint=plan.fingerprint,
        incident_epoch=epoch,
        approver=approver,
        issued_at=timestamp,
        expires_at=expires_at,
        status="approved",
        scope_asset_ids=plan.action_asset_scope(),
        note=note,
    )


@dataclass
class ApprovalGrant:
    approval: Approval
    scope: frozenset
    fingerprint: str
    incident_epoch: int


class ApprovalGate:
    """校验审批是否可用于本次执行。"""

    def validate(
        self,
        approval: Optional[Approval],
        plan: Plan,
        now: int,
        current_epoch: Optional[int] = None,
    ) -> ApprovalGrant:
        if approval is None:
            raise ApprovalError(
                BlockCode.APPROVAL_NOT_FOUND,
                "执行清理必须提供审批；无审批不得执行任何变更",
            )
        if approval.status != "approved":
            raise ApprovalError(
                BlockCode.APPROVAL_REVOKED,
                f"审批 {approval.approval_id} 状态为 {approval.status}，不可使用",
            )
        if approval.expires_at is not None and now > int(approval.expires_at):
            raise ApprovalError(
                BlockCode.APPROVAL_EXPIRED,
                f"审批 {approval.approval_id} 已于 {approval.expires_at} 过期（当前 {now}）",
            )
        epoch = plan.active_incident_epoch if current_epoch is None else int(current_epoch)
        if int(approval.incident_epoch) != epoch:
            raise ApprovalError(
                BlockCode.APPROVAL_EPOCH_MISMATCH,
                f"审批 {approval.approval_id} 属于事故纪元 {approval.incident_epoch}，"
                f"当前活跃纪元为 {epoch}：另一场事故后旧审批不得继续使用，须重新审批",
            )
        if approval.plan_fingerprint != plan.fingerprint:
            raise ApprovalError(
                BlockCode.APPROVAL_FINGERPRINT_MISMATCH,
                "审批绑定的计划指纹与当前冻结计划不一致：动作范围被改动或计划已重新生成",
            )
        plan_scope = set(plan.action_asset_scope())
        approval_scope = set(approval.scope_asset_ids or [])
        if approval_scope and approval_scope != plan_scope:
            raise ApprovalError(
                BlockCode.APPROVAL_SCOPE_MISMATCH,
                "审批作用域资产集合与计划动作作用域不一致，拒绝执行",
            )
        return ApprovalGrant(
            approval=approval,
            scope=frozenset(plan_scope),
            fingerprint=plan.fingerprint,
            incident_epoch=epoch,
        )


class ApprovalRegistry:
    """审批记录去重登记：重复提交同一审批幂等，冲突 id 报错。"""

    def __init__(self, approvals: Optional[List[Approval]] = None):
        self._by_id: Dict[str, Approval] = {}
        if approvals:
            for approval in approvals:
                self.register(approval)

    def register(self, approval: Approval) -> Approval:
        existing = self._by_id.get(approval.approval_id)
        if existing is None:
            self._by_id[approval.approval_id] = approval
            return approval
        if existing.to_dict() != approval.to_dict():
            raise ApprovalError(
                BlockCode.APPROVAL_CONFLICT,
                f"审批 id {approval.approval_id} 出现内容冲突的重复提交",
            )
        return existing

    def get(self, approval_id: str) -> Optional[Approval]:
        return self._by_id.get(approval_id)

    def all(self) -> List[Approval]:
        return list(self._by_id.values())
