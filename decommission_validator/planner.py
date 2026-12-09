"""安全规划器：把引用图 + 时间 + 策略转成带结论的冻结计划。

两遍判定：

1. 逐资产按自身状态 / 保留期 / 引用关系生成候选动作与硬性阻塞
   （共享备份 / 共享凭据的外部在营所有者、触发中的告警、受保护
   批任务、证据保留期、DNS 传播计时等）；
2. 依赖传播：若某个操作型引用的对端最终结论是 ``blocked``，
   则依赖它的资产同样转为 ``blocked``，绝不把“等不到的动作”
   放进可执行计划。

计划动作集合经规范化指纹绑定审批；规划器不执行任何变更。
"""

from __future__ import annotations

from typing import Dict, List, Optional

from .canonical import content_fingerprint
from .inventory import DiscoveryResult, Graph
from .model import (
    Action,
    ActionType,
    Asset,
    AssetDecision,
    AssetKind,
    Blocker,
    BlockCode,
    Disposition,
    DnsState,
    JobState,
    Plan,
    Policy,
    Relation,
)

DEFAULT_CLEANUP_WINDOW_SECONDS = 30 * 24 * 3600

# 这些关系代表“仍然存在的业务依赖”；evidence_for 是历史关系，不阻塞删除。
OPERATIONAL_RELATIONS = {
    Relation.ROUTES_TO,
    Relation.MONITORS,
    Relation.BACKUP_OF,
    Relation.USES_CREDENTIAL,
    Relation.QUERIES_DNS,
    Relation.RUNS_FOR,
    Relation.SERVES,
    Relation.DEPENDS_ON,
}

# 依赖传播只沿“删除本资产前必须先解决对端”的关系进行。
# 共享备份 / 共享凭据与根服务之间的关联不阻塞根服务记录删除
# （共享资源是为其他在营所有者保留的，其阻塞在各自资产上显式上报）。
DEPENDENCY_RELATIONS_BY_KIND = {
    AssetKind.SERVICE: {
        Relation.ROUTES_TO, Relation.MONITORS, Relation.SERVES, Relation.RUNS_FOR,
    },
    AssetKind.DNS_RECORD: {Relation.QUERIES_DNS},
    AssetKind.CREDENTIAL: {Relation.USES_CREDENTIAL},
    AssetKind.BACKUP: {Relation.BACKUP_OF},
}


def blocker(code: str, message: str, asset_id: str = "",
            refs: Optional[List[str]] = None, severity: str = "block") -> Blocker:
    return Blocker(
        code=code,
        message=message,
        asset_id=asset_id,
        refs=list(refs or []),
        severity=severity,
    )


class Planner:
    def __init__(self, policy: Optional[Policy] = None):
        self.policy = policy or Policy()

    def plan(
        self,
        graph: Graph,
        now: int,
        active_epoch: int,
        seeds: Optional[List[str]] = None,
        discovery: Optional[DiscoveryResult] = None,
    ) -> Plan:
        seeds = list(seeds or [])
        discovery_complete = True if discovery is None else discovery.complete
        if discovery is not None:
            query_metrics = {
                "queries_used": discovery.queries_used,
                "query_quota": discovery.query_quota,
                "nodes": graph.node_count(),
                "edges": graph.edge_count(),
            }
        else:
            query_metrics = {}

        decisions: Dict[str, AssetDecision] = {}
        for asset_id in sorted(graph.nodes):
            asset = graph.nodes[asset_id]
            decisions[asset_id] = self._assess(asset, graph, now, active_epoch)

        global_blockers: List[Blocker] = []
        if not discovery_complete:
            pending = discovery.pending_seed_ids if discovery else []
            global_blockers.append(blocker(
                BlockCode.DISCOVERY_INCOMPLETE,
                "引用闭包未在查询额度内探明，存在未知引用，禁止生成删除动作",
                refs=pending[:50],
                severity="block",
            ))
            for decision in decisions.values():
                if decision.disposition == Disposition.DELETE:
                    decision.disposition = Disposition.BLOCKED
                    decision.actions = []
                    decision.blockers.append(global_blockers[-1])

        self._propagate_dependencies(graph, decisions)

        actions: List[Action] = []
        all_blockers: List[Blocker] = list(global_blockers)
        for asset_id in sorted(decisions):
            decision = decisions[asset_id]
            all_blockers.extend(decision.blockers)
            if decision.disposition == Disposition.DELETE:
                actions.extend(decision.actions)

        actions.sort(key=lambda a: (a.stage, a.seq, a.asset_id, a.action_type))
        fingerprint_payload = {
            "rule_version": self.policy.rule_version,
            "seeds": sorted(seeds),
            "actions": [
                [action.asset_id, action.action_type, action.stage, action.seq]
                for action in actions
            ],
            "scope": sorted({action.asset_id for action in actions}),
        }
        fingerprint = content_fingerprint(fingerprint_payload)
        plan = Plan(
            plan_id=f"plan-{fingerprint[:16]}",
            fingerprint=fingerprint,
            rule_version=self.policy.rule_version,
            created_at=int(now),
            seeds=sorted(seeds),
            active_incident_epoch=int(active_epoch),
            policy=self.policy.to_dict(),
            decisions=decisions,
            actions=actions,
            blockers=all_blockers,
            discovery_complete=discovery_complete,
            query_metrics=query_metrics,
        )
        return plan

    # ------------------------------------------------------------------
    # 第一遍：单资产判定
    # ------------------------------------------------------------------

    def _assess(self, asset: Asset, graph: Graph, now: int, active_epoch: int) -> AssetDecision:
        decision = AssetDecision(asset_id=asset.id, kind=asset.kind, disposition=Disposition.DELETE)

        deadline = self._deadline(asset)
        if deadline is not None and now > deadline:
            decision.overdue = True
            decision.blockers.append(blocker(
                BlockCode.OVERDUE_CLEANUP,
                f"已超过数据清理期限 {deadline}（当前 {now}），应尽快安全清理并升级",
                asset_id=asset.id,
                severity="warn",
            ))

        retention = asset.retention
        if retention is not None and retention.is_protected_at(now):
            if retention.legal_hold:
                code, message, severity = (
                    BlockCode.LEGAL_HOLD,
                    "资产处于法律保全 / 审计冻结期，禁止删除",
                    "retain",
                )
            else:
                code, message, severity = (
                    BlockCode.RETENTION_NOT_ELAPSED,
                    f"保留期未届满（retain_until={retention.retain_until}，当前 {now}），提前删除会丢失审计证据",
                    "retain",
                )
            decision.disposition = Disposition.RETAIN
            decision.blockers.append(blocker(code, message, asset_id=asset.id, severity=severity))
            decision.reasons.append("retention_protected")
            return decision

        handler = {
            AssetKind.SERVICE: self._assess_service,
            AssetKind.DNS_RECORD: self._assess_dns,
            AssetKind.ALERT_RULE: self._assess_alert,
            AssetKind.BACKUP: self._assess_backup,
            AssetKind.CREDENTIAL: self._assess_credential,
            AssetKind.BATCH_JOB: self._assess_job,
            AssetKind.EVIDENCE: self._assess_evidence,
            AssetKind.ENDPOINT: self._assess_endpoint,
            AssetKind.GENERIC: self._assess_generic,
        }.get(asset.kind, self._assess_generic)
        handler(asset, graph, now, active_epoch, decision)
        return decision

    @staticmethod
    def _deadline(asset: Asset) -> Optional[int]:
        if asset.cleanup_deadline is not None:
            return int(asset.cleanup_deadline)
        if asset.decommissioned_at is not None:
            return int(asset.decommissioned_at) + DEFAULT_CLEANUP_WINDOW_SECONDS
        return None

    def _assess_service(self, asset: Asset, graph: Graph, now: int,
                        epoch: int, decision: AssetDecision) -> None:
        if asset.is_active_external_service:
            decision.disposition = Disposition.EXTERNAL
            decision.blockers.append(blocker(
                BlockCode.EXTERNAL_ACTIVE_SERVICE,
                "该服务仍在营且不在本次下线根集合内，其资产 / 引用不得清理",
                asset_id=asset.id,
                severity="info",
            ))
            decision.reasons.append("external_active_business")
            return
        decision.actions.append(Action.create(asset.id, ActionType.DELETE_SERVICE))
        decision.reasons.append("decommissioning_service")

    def _assess_dns(self, asset: Asset, graph: Graph, now: int,
                    epoch: int, decision: AssetDecision) -> None:
        planned_wait = 0
        if asset.dns_state == DnsState.RESOLVING and asset.remove_requested_at is None:
            decision.actions.append(Action.create(
                asset.id, ActionType.DRAIN_DNS,
                reason="先摘除 DNS 并启动 TTL/传播计时",
            ))
            #  drain 在执行时刻（= 计划逻辑时间 now）落库，生效时间为
            #  now + ttl + propagation_lag，因此计划必须包含等待步。
            planned_wait = int(asset.ttl) + int(asset.propagation_lag)
        effective = asset.dns_effective_at()
        if asset.remove_requested_at is not None and effective is not None and now < effective:
            wait_seconds = effective - now
            planned_wait = wait_seconds
        if planned_wait > 0:
            decision.actions.append(Action(
                asset_id=asset.id,
                action_type=ActionType.AWAIT_DNS,
                stage=ActionType.STAGE[ActionType.AWAIT_DNS],
                seq=ActionType.SEQ[ActionType.AWAIT_DNS],
                cost=planned_wait,
                reason=f"延迟 DNS 传播未完成，需等待 {planned_wait}s",
            ))
            decision.blockers.append(blocker(
                BlockCode.DNS_PROPAGATION_PENDING,
                f"DNS 摘除需等待 TTL+传播延迟 {planned_wait}s 后对所有解析器生效",
                asset_id=asset.id,
                severity="info",
            ))
        decision.actions.append(Action.create(
            asset.id, ActionType.DELETE_DNS,
            reason="传播生效且无活动引用后删除 DNS 记录",
        ))
        active_jobs = [
            edge.src for edge in graph.incoming(asset.id, Relation.QUERIES_DNS)
            if (consumer := graph.get(edge.src)) is not None and consumer.is_live_job
        ]
        if active_jobs:
            decision.reasons.append("waits_for_jobs_stage10:" + ",".join(sorted(active_jobs)))

    def _assess_alert(self, asset: Asset, graph: Graph, now: int,
                      epoch: int, decision: AssetDecision) -> None:
        if asset.firing:
            decision.disposition = Disposition.BLOCKED
            decision.blockers.append(blocker(
                BlockCode.ALERT_FIRING,
                "告警正在触发：删除会销毁事故信号与处置线索，须先恢复 / 转证据",
                asset_id=asset.id,
            ))
            return
        if asset.incident_epoch is not None and epoch > 0 and asset.incident_epoch == epoch:
            decision.disposition = Disposition.BLOCKED
            decision.blockers.append(blocker(
                BlockCode.ALERT_ACTIVE_INCIDENT,
                f"告警关联当前活跃事故纪元 {epoch}，事故结束前不得删除",
                asset_id=asset.id,
                refs=[f"incident-epoch-{epoch}"],
            ))
            return
        if asset.enabled:
            decision.actions.append(Action.create(asset.id, ActionType.DISABLE_ALERT))
        decision.actions.append(Action.create(asset.id, ActionType.DELETE_ALERT))

    def _assess_backup(self, asset: Asset, graph: Graph, now: int,
                       epoch: int, decision: AssetDecision) -> None:
        owners = [
            edge.dst for edge in graph.outgoing(asset.id, Relation.BACKUP_OF)
        ]
        active_owners = []
        for owner_id in owners:
            owner = graph.get(owner_id)
            if owner is not None and owner.is_active_external_service:
                active_owners.append(owner_id)
        if active_owners:
            decision.disposition = Disposition.BLOCKED
            decision.blockers.append(blocker(
                BlockCode.SHARED_BACKUP_ACTIVE_OWNER,
                "共享备份仍被其他在营服务引用，引用计数 > 0，禁止删除",
                asset_id=asset.id,
                refs=sorted(set(active_owners)),
            ))
            return
        decision.actions.append(Action.create(
            asset.id, ActionType.DELETE_BACKUP,
            reason=f"备份所有者均已下线或终止（owners={sorted(set(owners))}）",
        ))

    def _assess_credential(self, asset: Asset, graph: Graph, now: int,
                           epoch: int, decision: AssetDecision) -> None:
        consumers = [
            edge.src for edge in graph.incoming(asset.id, Relation.USES_CREDENTIAL)
        ]
        external_consumers = []
        for consumer_id in consumers:
            consumer = graph.get(consumer_id)
            if consumer is not None and consumer.is_active_external_service:
                external_consumers.append(consumer_id)
        if external_consumers:
            decision.disposition = Disposition.BLOCKED
            decision.blockers.append(blocker(
                BlockCode.SHARED_CREDENTIAL_ACTIVE_OWNER,
                "凭据仍被其他在营业务使用：不能随本次下线吊销 / 删除，须显式阻塞并升级",
                asset_id=asset.id,
                refs=sorted(set(external_consumers)),
            ))
            return
        if asset.accessible or not asset.revoked:
            decision.actions.append(Action.create(
                asset.id, ActionType.REVOKE_CREDENTIAL,
                reason="吊销并回读确认不可访问",
            ))
        decision.actions.append(Action.create(asset.id, ActionType.DELETE_CREDENTIAL))

    def _assess_job(self, asset: Asset, graph: Graph, now: int,
                    epoch: int, decision: AssetDecision) -> None:
        if asset.is_live_job:
            if asset.protected:
                decision.disposition = Disposition.BLOCKED
                decision.blockers.append(blocker(
                    BlockCode.JOB_PROTECTED,
                    "批任务被标记为受保护 / 关键任务，不能自动停止，须人工处置",
                    asset_id=asset.id,
                ))
                return
            decision.actions.append(Action(
                asset_id=asset.id,
                action_type=ActionType.STOP_JOB,
                stage=ActionType.STAGE[ActionType.STOP_JOB],
                seq=ActionType.SEQ[ActionType.STOP_JOB],
                cost=max(1, int(asset.duration)),
                reason="先排空 / 停止仍在运行的批任务",
            ))
            decision.actions.append(Action.create(asset.id, ActionType.DELETE_JOB))
        else:
            decision.actions.append(Action.create(asset.id, ActionType.DELETE_JOB))

    def _assess_endpoint(self, asset: Asset, graph: Graph, now: int,
                         epoch: int, decision: AssetDecision) -> None:
        if asset.is_live_endpoint:
            decision.actions.append(Action.create(asset.id, ActionType.STOP_ENDPOINT))
        decision.actions.append(Action.create(asset.id, ActionType.DELETE_ENDPOINT))

    def _assess_evidence(self, asset: Asset, graph: Graph, now: int,
                         epoch: int, decision: AssetDecision) -> None:
        decision.actions.append(Action.create(
            asset.id, ActionType.DELETE_EVIDENCE,
            reason="保留期已届满且无法律保全，按期清理",
        ))

    def _assess_generic(self, asset: Asset, graph: Graph, now: int,
                        epoch: int, decision: AssetDecision) -> None:
        decision.actions.append(Action.create(asset.id, ActionType.DELETE_ASSET))

    # ------------------------------------------------------------------
    # 第二遍：阻塞依赖传播
    # ------------------------------------------------------------------

    def _propagate_dependencies(self, graph: Graph, decisions: Dict[str, AssetDecision]) -> None:
        for asset_id, decision in list(decisions.items()):
            if decision.disposition != Disposition.DELETE:
                continue
            dependency_relations = DEPENDENCY_RELATIONS_BY_KIND.get(decision.kind)
            if not dependency_relations:
                continue
            hard_refs: List[Blocker] = []
            seen_counterparts = set()
            for edge in graph.edges:
                if edge.relation not in dependency_relations:
                    continue
                if edge.src != asset_id and edge.dst != asset_id:
                    continue
                counterpart = edge.dst if edge.src == asset_id else edge.src
                if counterpart in seen_counterparts:
                    continue
                counterpart_decision = decisions.get(counterpart)
                if counterpart_decision is None:
                    continue
                if counterpart_decision.disposition != Disposition.BLOCKED:
                    continue
                seen_counterparts.add(counterpart)
                source_codes = [b.code for b in counterpart_decision.blockers if b.severity == "block"]
                hard_refs.append(blocker(
                    BlockCode.DEPENDENCY_BLOCKED,
                    f"操作型引用对端 {counterpart} 被阻塞（{', '.join(source_codes) or 'unknown'}），"
                    f"本资产不能安全删除",
                    asset_id=asset_id,
                    refs=[counterpart],
                ))
            if hard_refs:
                decision.disposition = Disposition.BLOCKED
                decision.actions = []
                decision.blockers.extend(hard_refs)


def build_plan(scenario, query_budget=None, gateway=None) -> tuple:
    """便捷入口：对场景做有界发现并规划，返回 ``(plan, discovery, graph)``。"""
    from .budget import QueryBudget
    from .inventory import QueryGateway, ScenarioInventorySource, DiscoveryService

    budget = query_budget or QueryBudget(scenario.policy.query_quota)
    if gateway is None:
        gateway = QueryGateway(
            ScenarioInventorySource(scenario),
            budget,
            batch_size=scenario.policy.batch_size,
            page_size=scenario.policy.page_size,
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
