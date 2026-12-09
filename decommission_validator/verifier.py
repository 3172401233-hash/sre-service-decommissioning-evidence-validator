"""执行后的独立不变量校验。

校验不依赖执行器的自我报告，而是直接对照冻结计划、台账回执与
后端最终状态，确认三条硬底线：

* 删除集合始终是审批作用域的子集，且每个资产只发生一次实际删除；
* 计划内凭据吊销后必须回读为不可访问；
* 被删除的审计证据在删除时刻必须已过保留期且无法律保全。

失败项构成 ``violations``，由运行报告映射为非零退出码 /
``safety_violation`` 状态。``blocked`` 回执是预期的显式阻塞，
不算违规；``deferred`` 表示窗口用尽、可续跑。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from .model import ActionType, Blocker, BlockCode, Plan, ReceiptStatus


@dataclass
class VerificationResult:
    ok: bool
    violations: List[Blocker] = field(default_factory=list)
    checks: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "violations": [v.to_dict() for v in self.violations],
            "checks": dict(self.checks),
        }


class Verifier:
    def __init__(self, plan: Plan, backend, ledger, scope: Optional[frozenset] = None):
        self.plan = plan
        self.backend = backend
        self.ledger = ledger
        self.scope: Set[str] = set(scope or plan.action_asset_scope())

    def verify(self) -> VerificationResult:
        violations: List[Blocker] = []
        checks: Dict[str, int] = {}

        # 1. 删除范围与幂等
        out_of_scope = [
            aid for aid in self.backend.delete_performed
            if aid not in self.scope
        ]
        checks["deleted_assets"] = len(self.backend.delete_performed)
        checks["scope_assets"] = len(self.scope)
        if out_of_scope:
            violations.append(Blocker(
                code=BlockCode.APPROVAL_SCOPE_MISMATCH,
                message=f"检测到计划 / 审批作用域之外的资产被删除: {sorted(out_of_scope)[:20]}",
                refs=sorted(out_of_scope),
                severity="block",
            ))
        doubles = {aid: count for aid, count in self.backend.delete_performed.items() if count > 1}
        if doubles:
            violations.append(Blocker(
                code="double_delete",
                message=f"资产发生超过一次实际删除: {doubles}",
                refs=sorted(doubles),
            ))

        # 2. 台账与计划指纹一致
        if self.ledger.fingerprint != self.plan.fingerprint:
            violations.append(Blocker(
                code=BlockCode.LEDGER_FINGERPRINT_MISMATCH,
                message="台账指纹与冻结计划不一致",
            ))

        receipts = self.ledger.all_receipts()
        checks["receipts"] = len(receipts)
        failed = [r for r in receipts if r.status == ReceiptStatus.FAILED]
        checks["failed_actions"] = len(failed)
        for receipt in failed:
            violations.append(Blocker(
                code="action_failed",
                message=f"动作 {receipt.action_key} 失败: {receipt.detail}",
                asset_id=receipt.asset_id,
                refs=receipt.codes,
            ))

        # 3. 凭据不可继续访问
        credential_revokes = [a for a in self.plan.actions if a.action_type == ActionType.REVOKE_CREDENTIAL]
        checks["credential_revokes"] = len(credential_revokes)
        for action in credential_revokes:
            receipt = self.ledger.receipt_for(action.key)
            asset = self.backend.assets.get(action.asset_id)
            if receipt is not None and receipt.status == ReceiptStatus.DONE and asset is not None:
                if asset.accessible:
                    violations.append(Blocker(
                        code=BlockCode.CREDENTIAL_STILL_ACCESSIBLE,
                        message=f"凭据 {action.asset_id} 吊销回执完成但回读仍可访问",
                        asset_id=action.asset_id,
                    ))

        # 4. 证据保留期保护
        evidence_deletes = [a for a in self.plan.actions if a.action_type == ActionType.DELETE_EVIDENCE]
        checks["evidence_deletes"] = len(evidence_deletes)
        for action in evidence_deletes:
            receipt = self.ledger.receipt_for(action.key)
            asset = self.backend.assets.get(action.asset_id)
            if receipt is None or receipt.status not in (ReceiptStatus.DONE, ReceiptStatus.ALREADY_DONE):
                continue
            retention = asset.retention if asset is not None else None
            if retention is not None:
                if retention.legal_hold:
                    violations.append(Blocker(
                        code=BlockCode.LEGAL_HOLD,
                        message=f"法律保全证据 {action.asset_id} 被删除",
                        asset_id=action.asset_id,
                    ))
                elif retention.retain_until is not None and receipt.at < int(retention.retain_until):
                    violations.append(Blocker(
                        code=BlockCode.RETENTION_NOT_ELAPSED,
                        message=(
                            f"证据 {action.asset_id} 在保留期届满前被删除 "
                            f"(deleted_at={receipt.at}, retain_until={retention.retain_until})"
                        ),
                        asset_id=action.asset_id,
                    ))

        # 5. 已完成删除动作与后端墓碑一致（防止回执与状态脱节）
        for action in self.plan.actions:
            if action.action_type not in {
                ActionType.DELETE_JOB, ActionType.DELETE_DNS, ActionType.DELETE_ALERT,
                ActionType.DELETE_CREDENTIAL, ActionType.DELETE_BACKUP,
                ActionType.DELETE_ENDPOINT, ActionType.DELETE_EVIDENCE,
                ActionType.DELETE_SERVICE, ActionType.DELETE_ASSET,
            }:
                continue
            receipt = self.ledger.receipt_for(action.key)
            if receipt is not None and receipt.status in (ReceiptStatus.DONE, ReceiptStatus.ALREADY_DONE):
                if action.asset_id not in self.backend.tombstones:
                    violations.append(Blocker(
                        code="deletion_not_confirmed",
                        message=f"删除动作 {action.key} 回执完成但后端无删除墓碑",
                        asset_id=action.asset_id,
                    ))

        blocked = [r for r in receipts if r.status == ReceiptStatus.BLOCKED]
        deferred = [r for r in receipts if r.status == ReceiptStatus.DEFERRED]
        checks["blocked_actions"] = len(blocked)
        checks["deferred_actions"] = len(deferred)
        return VerificationResult(ok=not violations, violations=violations, checks=checks)
