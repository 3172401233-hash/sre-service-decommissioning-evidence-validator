"""执行前的实时安全复检。

规划阶段的结论基于加载时的图状态；执行阶段在每个动作真正落库前，
用后端当前状态再检一次，保证并发 / 跨进程重跑 / 状态变化后
仍然满足“不删除仍被有效业务使用的资产”等不变量。
"""

from __future__ import annotations

from typing import Dict, List, Optional

from .model import (
    Action,
    ActionType,
    Blocker,
    BlockCode,
    Asset,
    DnsState,
    Relation,
)


def block(code: str, message: str, asset_id: str = "", refs: Optional[List[str]] = None) -> Blocker:
    return Blocker(code=code, message=message, asset_id=asset_id, refs=list(refs or []))


class PreconditionChecker:
    def __init__(self, backend):
        self.backend = backend
        self._out: Dict[str, list] = {}
        self._inn: Dict[str, list] = {}
        for edge in backend.edges:
            self._out.setdefault(edge.src, []).append(edge)
            self._inn.setdefault(edge.dst, []).append(edge)

    def asset(self, asset_id: str) -> Optional[Asset]:
        return self.backend.assets.get(asset_id)

    def incoming(self, asset_id: str, relation: str) -> list:
        return [e for e in self._inn.get(asset_id, []) if e.relation == relation]

    def outgoing(self, asset_id: str, relation: str) -> list:
        return [e for e in self._out.get(asset_id, []) if e.relation == relation]

    def check(self, action: Action, now: int, epoch: int) -> List[Blocker]:
        checker = {
            ActionType.STOP_JOB: self._check_stop_job,
            ActionType.DELETE_JOB: self._check_delete_job,
            ActionType.STOP_ENDPOINT: self._check_stop_endpoint,
            ActionType.DRAIN_DNS: self._check_drain_dns,
            ActionType.AWAIT_DNS: self._check_await_dns,
            ActionType.DELETE_DNS: self._check_delete_dns,
            ActionType.DISABLE_ALERT: self._check_disable_alert,
            ActionType.DELETE_ALERT: self._check_delete_alert,
            ActionType.REVOKE_CREDENTIAL: self._check_revoke_credential,
            ActionType.DELETE_CREDENTIAL: self._check_delete_credential,
            ActionType.DELETE_BACKUP: self._check_delete_backup,
            ActionType.DELETE_EVIDENCE: self._check_delete_evidence,
            ActionType.DELETE_SERVICE: self._check_delete_service,
            ActionType.DELETE_ENDPOINT: self._check_delete_endpoint,
            ActionType.DELETE_ASSET: self._check_generic,
        }.get(action.action_type, self._check_generic)
        return checker(action, now, epoch)

    # ------------------------------------------------------------------

    def _missing(self, action: Action) -> List[Blocker]:
        return [block("asset_not_found", f"后端中不存在资产 {action.asset_id}", action.asset_id)]

    def _check_stop_job(self, action: Action, now: int, epoch: int) -> List[Blocker]:
        asset = self.asset(action.asset_id)
        if asset is None:
            return self._missing(action)
        if asset.protected and asset.is_live_job:
            return [block(BlockCode.JOB_PROTECTED, "受保护批任务不能自动停止", action.asset_id)]
        return []

    def _check_delete_job(self, action: Action, now: int, epoch: int) -> List[Blocker]:
        asset = self.asset(action.asset_id)
        if asset is None:
            return self._missing(action)
        if not asset.is_terminal_job:
            return [block(
                BlockCode.JOB_STILL_RUNNING,
                f"批任务仍处于 {asset.job_state}，停止完成前不得删除",
                action.asset_id,
            )]
        return []

    def _check_stop_endpoint(self, action: Action, now: int, epoch: int) -> List[Blocker]:
        return []

    def _check_drain_dns(self, action: Action, now: int, epoch: int) -> List[Blocker]:
        return []

    def _check_await_dns(self, action: Action, now: int, epoch: int) -> List[Blocker]:
        return []

    def _check_delete_dns(self, action: Action, now: int, epoch: int) -> List[Blocker]:
        asset = self.asset(action.asset_id)
        if asset is None:
            return self._missing(action)
        blockers: List[Blocker] = []
        if asset.remove_requested_at is None:
            blockers.append(block(
                BlockCode.DNS_NOT_DRAINED,
                "尚未请求 DNS 摘除，不能直接删除记录",
                action.asset_id,
            ))
        else:
            effective = asset.dns_effective_at()
            if effective is not None and now < effective:
                blockers.append(block(
                    BlockCode.DNS_PROPAGATION_PENDING,
                    f"DNS 传播尚未生效（effective_at={effective}, now={now}）",
                    action.asset_id,
                ))
        active_referrers = []
        for edge in self.incoming(action.asset_id, Relation.QUERIES_DNS):
            consumer = self.asset(edge.src)
            if consumer is None or self.backend.is_tombstoned(consumer.id):
                continue
            if consumer.is_live_job or consumer.is_live_endpoint or consumer.is_active_external_service:
                active_referrers.append(consumer.id)
            elif consumer.active and consumer.state in ("running", "active"):
                active_referrers.append(consumer.id)
        if active_referrers:
            blockers.append(block(
                BlockCode.DNS_ACTIVE_REFERRER,
                "仍有活动客户端引用该 DNS 记录",
                action.asset_id,
                sorted(set(active_referrers)),
            ))
        return blockers

    def _check_disable_alert(self, action: Action, now: int, epoch: int) -> List[Blocker]:
        return self._alert_blocks(action)

    def _check_delete_alert(self, action: Action, now: int, epoch: int) -> List[Blocker]:
        return self._alert_blocks(action)

    def _alert_blocks(self, action: Action) -> List[Blocker]:
        asset = self.asset(action.asset_id)
        if asset is None:
            return self._missing(action)
        blockers: List[Blocker] = []
        if asset.firing:
            blockers.append(block(BlockCode.ALERT_FIRING, "告警触发中，禁止删除", action.asset_id))
        if asset.incident_epoch is not None and asset.incident_epoch == epoch and epoch > 0:
            blockers.append(block(
                BlockCode.ALERT_ACTIVE_INCIDENT,
                f"告警关联活跃事故纪元 {epoch}",
                action.asset_id,
            ))
        return blockers

    def _consumer_blocks(self, action: Action) -> List[Blocker]:
        asset = self.asset(action.asset_id)
        if asset is None:
            return self._missing(action)
        blockers: List[Blocker] = []
        external, live_jobs, live_endpoints = [], [], []
        for edge in self.incoming(action.asset_id, Relation.USES_CREDENTIAL):
            consumer = self.asset(edge.src)
            if consumer is None or self.backend.is_tombstoned(consumer.id):
                continue
            if consumer.is_active_external_service:
                external.append(consumer.id)
            elif consumer.is_live_job:
                live_jobs.append(consumer.id)
            elif consumer.is_live_endpoint:
                live_endpoints.append(consumer.id)
        if external:
            blockers.append(block(
                BlockCode.SHARED_CREDENTIAL_ACTIVE_OWNER,
                "凭据仍被在营外部服务使用，禁止吊销 / 删除",
                action.asset_id, sorted(set(external)),
            ))
        if live_jobs:
            blockers.append(block(
                BlockCode.ACTIVE_BATCH_JOB,
                "仍有运行中的批任务使用该凭据",
                action.asset_id, sorted(set(live_jobs)),
            ))
        if live_endpoints:
            blockers.append(block(
                BlockCode.ACTIVE_ENDPOINT,
                "仍有运行中的端点使用该凭据",
                action.asset_id, sorted(set(live_endpoints)),
            ))
        return blockers

    def _check_revoke_credential(self, action: Action, now: int, epoch: int) -> List[Blocker]:
        return self._consumer_blocks(action)

    def _check_delete_credential(self, action: Action, now: int, epoch: int) -> List[Blocker]:
        blockers = self._consumer_blocks(action)
        asset = self.asset(action.asset_id)
        if asset is not None and (asset.accessible or not asset.revoked):
            blockers.append(block(
                BlockCode.CREDENTIAL_STILL_ACCESSIBLE,
                "凭据吊销尚未回读确认不可访问，禁止删除凭据记录",
                action.asset_id,
            ))
        return blockers

    def _check_delete_backup(self, action: Action, now: int, epoch: int) -> List[Blocker]:
        asset = self.asset(action.asset_id)
        if asset is None:
            return self._missing(action)
        blockers: List[Blocker] = []
        if asset.retention is not None and asset.retention.is_protected_at(now):
            blockers.append(block(
                BlockCode.LEGAL_HOLD if asset.retention.legal_hold else BlockCode.RETENTION_NOT_ELAPSED,
                "备份仍在保留 / 保全期内",
                action.asset_id,
            ))
        active_owners = []
        for edge in self.outgoing(action.asset_id, Relation.BACKUP_OF):
            owner = self.asset(edge.dst)
            if owner is not None and not self.backend.is_tombstoned(owner.id) and owner.is_active_external_service:
                active_owners.append(owner.id)
        if active_owners:
            blockers.append(block(
                BlockCode.SHARED_BACKUP_ACTIVE_OWNER,
                "共享备份仍有在营所有者",
                action.asset_id, sorted(set(active_owners)),
            ))
        return blockers

    def _check_delete_evidence(self, action: Action, now: int, epoch: int) -> List[Blocker]:
        asset = self.asset(action.asset_id)
        if asset is None:
            return self._missing(action)
        if asset.retention is not None and asset.retention.is_protected_at(now):
            return [block(
                BlockCode.LEGAL_HOLD if asset.retention.legal_hold else BlockCode.RETENTION_NOT_ELAPSED,
                "审计证据保留期未满或处于保全期，禁止提前清理",
                action.asset_id,
            )]
        return []

    def _check_delete_endpoint(self, action: Action, now: int, epoch: int) -> List[Blocker]:
        asset = self.asset(action.asset_id)
        if asset is None:
            return self._missing(action)
        if asset.is_live_endpoint:
            return [block(BlockCode.ACTIVE_ENDPOINT, "端点仍在运行，须先停止", action.asset_id)]
        return []

    def _check_delete_service(self, action: Action, now: int, epoch: int) -> List[Blocker]:
        asset = self.asset(action.asset_id)
        if asset is None:
            return self._missing(action)
        blockers: List[Blocker] = []
        for edge in self.incoming(action.asset_id, Relation.ROUTES_TO):
            dns = self.asset(edge.src)
            if dns is not None and not self.backend.is_tombstoned(dns.id) and dns.dns_state != DnsState.REMOVED:
                blockers.append(block(
                    BlockCode.DNS_ACTIVE_REFERRER, "仍有 DNS 记录路由到该服务",
                    action.asset_id, [dns.id],
                ))
        for edge in self.incoming(action.asset_id, Relation.MONITORS):
            alert = self.asset(edge.src)
            if alert is not None and not self.backend.is_tombstoned(alert.id) and (alert.enabled or alert.firing):
                blockers.append(block(
                    BlockCode.ALERT_FIRING if alert.firing else "alert_still_enabled",
                    "仍有启用 / 触发中的告警监控该服务",
                    action.asset_id, [alert.id],
                ))
        for edge in self.incoming(action.asset_id, Relation.SERVES):
            endpoint = self.asset(edge.src)
            if endpoint is not None and not self.backend.is_tombstoned(endpoint.id) and endpoint.is_live_endpoint:
                blockers.append(block(
                    BlockCode.ACTIVE_ENDPOINT, "仍有运行中的端点承载该服务",
                    action.asset_id, [endpoint.id],
                ))
        for edge in self.incoming(action.asset_id, Relation.RUNS_FOR):
            job = self.asset(edge.src)
            if job is not None and not self.backend.is_tombstoned(job.id) and job.is_live_job:
                blockers.append(block(
                    BlockCode.ACTIVE_BATCH_JOB, "仍有运行中的批任务属于该服务",
                    action.asset_id, [job.id],
                ))
        return blockers

    def _check_generic(self, action: Action, now: int, epoch: int) -> List[Blocker]:
        if self.asset(action.asset_id) is None:
            return self._missing(action)
        return []
