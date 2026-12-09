"""下线验证系统的领域模型。

所有时间均为整数逻辑秒（与场景文件中的 ``now`` 同一时间轴），
便于确定性测试与跨进程复现。资产只保留引用判定所需的字段，
不是任何真实云资源的完整表示。
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


class AssetKind:
    """资产类型。"""

    SERVICE = "service"
    DNS_RECORD = "dns_record"
    ALERT_RULE = "alert_rule"
    BACKUP = "backup"
    CREDENTIAL = "credential"
    BATCH_JOB = "batch_job"
    EVIDENCE = "audit_evidence"
    ENDPOINT = "endpoint"
    GENERIC = "asset"

    ALL = (
        SERVICE,
        DNS_RECORD,
        ALERT_RULE,
        BACKUP,
        CREDENTIAL,
        BATCH_JOB,
        EVIDENCE,
        ENDPOINT,
        GENERIC,
    )


class Relation:
    """资产引用关系（边的语义）。

    约定边为 ``src -> dst``：

    * ``routes_to``：DNS 记录 -> 服务/端点（DNS 把流量路由到服务）；
    * ``monitors``：告警规则 -> 服务；
    * ``backup_of``：备份 -> 被备份的服务（一条备份可有多条边，即共享）；
    * ``uses_credential``：消费者（服务/批任务/端点）-> 凭据；
    * ``queries_dns``：客户端/批任务 -> DNS 记录；
    * ``runs_for``：批任务 -> 服务；
    * ``evidence_for``：审计证据 -> 服务/事故（历史关系，不阻塞服务删除）；
    * ``serves``：端点 -> 服务；
    * ``depends_on``：通用依赖。
    """

    ROUTES_TO = "routes_to"
    MONITORS = "monitors"
    BACKUP_OF = "backup_of"
    USES_CREDENTIAL = "uses_credential"
    QUERIES_DNS = "queries_dns"
    RUNS_FOR = "runs_for"
    EVIDENCE_FOR = "evidence_for"
    SERVES = "serves"
    DEPENDS_ON = "depends_on"

    ALL = {
        ROUTES_TO,
        MONITORS,
        BACKUP_OF,
        USES_CREDENTIAL,
        QUERIES_DNS,
        RUNS_FOR,
        EVIDENCE_FOR,
        SERVES,
        DEPENDS_ON,
    }


class JobState:
    RUNNING = "running"
    STOPPING = "stopping"
    STOPPED = "stopped"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"

    ACTIVE = (RUNNING, STOPPING)
    TERMINAL = (STOPPED, SUCCEEDED, FAILED, CANCELLED)


class DnsState:
    RESOLVING = "resolving"
    DRAINING = "draining"
    REMOVED = "removed"


class Disposition:
    """规划结论。"""

    DELETE = "delete"        # 进入冻结计划的动作集
    RETAIN = "retain"        # 按保留策略必须继续保留（如审计证据）
    BLOCKED = "blocked"      # 存在无法安全删除的硬阻塞，明确上报
    EXTERNAL = "external"    # 属于其他在营业务，不在本次下线范围


class ActionType:
    """清理动作类型，``stage`` 决定跨资产的阶段先后。"""

    STOP_JOB = "stop_batch_job"
    DELETE_JOB = "delete_batch_job"
    DRAIN_DNS = "drain_dns"
    AWAIT_DNS = "await_dns_propagation"
    DELETE_DNS = "delete_dns_record"
    DISABLE_ALERT = "disable_alert"
    DELETE_ALERT = "delete_alert_rule"
    REVOKE_CREDENTIAL = "revoke_credential"
    DELETE_CREDENTIAL = "delete_credential"
    DELETE_BACKUP = "delete_backup"
    STOP_ENDPOINT = "stop_endpoint"
    DELETE_ENDPOINT = "delete_endpoint"
    DELETE_EVIDENCE = "delete_evidence"
    DELETE_SERVICE = "delete_service"
    DELETE_ASSET = "delete_asset"

    STAGE = {
        STOP_JOB: 10,
        DELETE_JOB: 10,
        STOP_ENDPOINT: 10,
        DRAIN_DNS: 20,
        AWAIT_DNS: 20,
        DELETE_DNS: 20,
        DISABLE_ALERT: 30,
        DELETE_ALERT: 30,
        REVOKE_CREDENTIAL: 40,
        DELETE_CREDENTIAL: 40,
        DELETE_ENDPOINT: 50,
        DELETE_ASSET: 50,
        DELETE_BACKUP: 60,
        DELETE_SERVICE: 70,
        DELETE_EVIDENCE: 80,
    }

    SEQ = {
        STOP_JOB: 0,
        DELETE_JOB: 1,
        STOP_ENDPOINT: 0,
        DRAIN_DNS: 0,
        AWAIT_DNS: 1,
        DELETE_DNS: 2,
        DISABLE_ALERT: 0,
        DELETE_ALERT: 1,
        REVOKE_CREDENTIAL: 0,
        DELETE_CREDENTIAL: 1,
        DELETE_BACKUP: 0,
        DELETE_ENDPOINT: 0,
        DELETE_EVIDENCE: 0,
        DELETE_SERVICE: 0,
        DELETE_ASSET: 0,
    }


class ReceiptStatus:
    DONE = "done"
    ALREADY_DONE = "already_done"
    BLOCKED = "blocked"
    FAILED = "failed"
    DEFERRED = "deferred"
    SKIPPED = "skipped"
    IN_PROGRESS = "in_progress"


class RunStatus:
    COMPLETED = "completed"
    COMPLETED_WITH_BLOCKERS = "completed_with_blockers"
    WINDOW_EXHAUSTED = "window_exhausted"
    APPROVAL_REJECTED = "approval_rejected"
    DISCOVERY_INCOMPLETE = "discovery_incomplete"
    SAFETY_VIOLATION = "safety_violation"
    FAILED = "failed"


class BlockCode:
    """稳定的阻塞 / 原因码，测试与外部判定依赖这些字符串。"""

    LEGAL_HOLD = "legal_hold"
    RETENTION_NOT_ELAPSED = "retention_not_elapsed"
    EVIDENCE_RETENTION = "evidence_retention"
    SHARED_BACKUP_ACTIVE_OWNER = "shared_backup_active_owner"
    SHARED_CREDENTIAL_ACTIVE_OWNER = "shared_credential_active_owner"
    ACTIVE_BATCH_JOB = "active_batch_job"
    ACTIVE_ENDPOINT = "active_endpoint"
    JOB_PROTECTED = "batch_job_protected"
    JOB_STILL_RUNNING = "batch_job_still_running"
    DNS_PROPAGATION_PENDING = "dns_propagation_pending"
    DNS_NOT_DRAINED = "dns_not_drained"
    DNS_ACTIVE_REFERRER = "dns_active_referrer"
    ALERT_FIRING = "alert_firing"
    ALERT_ACTIVE_INCIDENT = "alert_tied_to_active_incident"
    DEPENDENCY_BLOCKED = "dependency_blocked"
    EXTERNAL_ACTIVE_SERVICE = "external_active_service"
    DISCOVERY_INCOMPLETE = "discovery_incomplete"
    QUOTA_EXHAUSTED = "query_quota_exhausted"
    MEMORY_LIMIT = "memory_limit_exceeded"
    WINDOW_CLOSED = "maintenance_window_closed"
    CREDENTIAL_STILL_ACCESSIBLE = "credential_still_accessible"
    OVERDUE_CLEANUP = "cleanup_deadline_exceeded"
    APPROVAL_NOT_FOUND = "approval_not_found"
    APPROVAL_EXPIRED = "approval_expired"
    APPROVAL_EPOCH_MISMATCH = "incident_epoch_mismatch"
    APPROVAL_FINGERPRINT_MISMATCH = "plan_fingerprint_mismatch"
    APPROVAL_SCOPE_MISMATCH = "approval_scope_mismatch"
    APPROVAL_REVOKED = "approval_revoked"
    APPROVAL_CONFLICT = "duplicate_approval_conflict"
    LEDGER_FINGERPRINT_MISMATCH = "ledger_fingerprint_mismatch"


@dataclass
class Retention:
    """保留策略。``retain_until`` 为绝对逻辑时间戳。"""

    retain_until: Optional[int] = None
    legal_hold: bool = False
    evidence: bool = False

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> Optional["Retention"]:
        if not data:
            return None
        return cls(
            retain_until=data.get("retain_until"),
            legal_hold=bool(data.get("legal_hold", False)),
            evidence=bool(data.get("evidence", False)),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def is_protected_at(self, now: int) -> bool:
        return self.legal_hold or (
            self.retain_until is not None and now < int(self.retain_until)
        )


@dataclass
class Asset:
    """一个可被引用、可被清理的资产。"""

    id: str
    kind: str
    name: str = ""
    state: str = ""
    active: bool = True
    decommissioning: bool = False
    owner_team: str = ""
    # DNS
    fqdn: Optional[str] = None
    ttl: int = 300
    propagation_lag: int = 0
    dns_state: str = DnsState.RESOLVING
    remove_requested_at: Optional[int] = None
    last_lookup_at: Optional[int] = None
    # 告警
    enabled: bool = True
    firing: bool = False
    incident_epoch: Optional[int] = None
    # 凭据
    credential_type: str = ""
    accessible: bool = True
    revoked: bool = False
    # 批任务 / 端点
    job_state: Optional[str] = None
    protected: bool = False
    duration: int = 1
    # 备份
    shared: bool = False
    # 保留与期限
    retention: Optional[Retention] = None
    cleanup_deadline: Optional[int] = None
    decommissioned_at: Optional[int] = None
    deleted: bool = False
    extra: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Asset":
        asset_id = data["id"]
        kind = data["kind"]
        state = str(data.get("state", ""))
        asset = cls(
            id=asset_id,
            kind=kind,
            name=str(data.get("name", "")),
            state=state,
            active=bool(data.get("active", True)),
            decommissioning=bool(data.get("decommissioning", False)),
            owner_team=str(data.get("owner_team", "")),
            fqdn=data.get("fqdn"),
            ttl=int(data.get("ttl", 300)),
            propagation_lag=int(data.get("propagation_lag", 0)),
            remove_requested_at=data.get("remove_requested_at"),
            last_lookup_at=data.get("last_lookup_at"),
            enabled=bool(data.get("enabled", True)),
            firing=bool(data.get("firing", False)),
            incident_epoch=data.get("incident_epoch"),
            credential_type=str(data.get("credential_type", "")),
            accessible=bool(data.get("accessible", True)),
            revoked=bool(data.get("revoked", False)),
            protected=bool(data.get("protected", False)),
            duration=int(data.get("duration", 1)),
            shared=bool(data.get("shared", False)),
            retention=Retention.from_dict(data.get("retention")),
            cleanup_deadline=data.get("cleanup_deadline"),
            decommissioned_at=data.get("decommissioned_at"),
            deleted=bool(data.get("deleted", False)),
            extra={
                k: v
                for k, v in data.items()
                if k
                not in {
                    "id", "kind", "name", "state", "active", "decommissioning",
                    "owner_team", "fqdn", "ttl", "propagation_lag",
                    "remove_requested_at", "last_lookup_at", "enabled", "firing",
                    "incident_epoch", "credential_type", "accessible", "revoked",
                    "protected", "duration", "shared", "retention",
                    "cleanup_deadline", "decommissioned_at", "deleted",
                }
            },
        )
        if kind == AssetKind.BATCH_JOB:
            asset.job_state = state or JobState.RUNNING
        elif kind == AssetKind.DNS_RECORD:
            asset.dns_state = state if state in (
                DnsState.RESOLVING, DnsState.DRAINING, DnsState.REMOVED
            ) else (
                DnsState.DRAINING if asset.remove_requested_at is not None
                else DnsState.RESOLVING
            )
        elif kind == AssetKind.EVIDENCE:
            asset.retention = asset.retention or Retention(evidence=True)
        return asset

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        if self.retention is not None:
            data["retention"] = self.retention.to_dict()
        data.update(self.extra)
        return data

    @property
    def is_live_job(self) -> bool:
        return self.kind == AssetKind.BATCH_JOB and self.job_state in JobState.ACTIVE

    @property
    def is_terminal_job(self) -> bool:
        return self.kind == AssetKind.BATCH_JOB and self.job_state in JobState.TERMINAL

    @property
    def is_live_endpoint(self) -> bool:
        return self.kind == AssetKind.ENDPOINT and self.state in ("running", "active")

    @property
    def is_active_external_service(self) -> bool:
        return (
            self.kind == AssetKind.SERVICE
            and self.active
            and not self.decommissioning
            and self.state not in ("decommissioned", "retired", "stopped")
        )

    def dns_effective_at(self) -> Optional[int]:
        """DNS 摘除在传播延迟 + TTL 之后才对所有解析器生效。"""
        if self.remove_requested_at is None:
            return None
        return int(self.remove_requested_at) + int(self.ttl) + int(self.propagation_lag)


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    relation: str
    edge_id: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Edge":
        return cls(
            src=str(data["from"] if "from" in data else data["src"]),
            dst=str(data["to"] if "to" in data else data["dst"]),
            relation=str(data["relation"]),
            edge_id=data.get("id") or data.get("edge_id"),
        )

    def to_dict(self) -> Dict[str, Any]:
        result = {"from": self.src, "to": self.dst, "relation": self.relation}
        if self.edge_id is not None:
            result["id"] = self.edge_id
        return result

    @property
    def key(self) -> tuple:
        return (self.src, self.dst, self.relation)


@dataclass
class Incident:
    epoch: int
    started_at: int
    title: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Incident":
        return cls(
            epoch=int(data["epoch"]),
            started_at=int(data["started_at"]),
            title=str(data.get("title", "")),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Policy:
    """运行策略与资源预算默认值（可被场景 / CLI 覆盖）。"""

    rule_version: str = "decomm-evidence-rules-v1"
    query_quota: int = 5000
    page_size: int = 200
    batch_size: int = 100
    max_workers: int = 4
    window_seconds: int = 3600
    memory_budget_mb: int = 512
    max_attempts: int = 2

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "Policy":
        if not data:
            return cls()
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Blocker:
    """一个明确的阻塞 / 保留原因。"""

    code: str
    message: str
    asset_id: str = ""
    refs: List[str] = field(default_factory=list)
    severity: str = "block"  # block | retain | warn | info

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Blocker":
        return cls(
            code=str(data["code"]),
            message=str(data.get("message", "")),
            asset_id=str(data.get("asset_id", "")),
            refs=list(data.get("refs", [])),
            severity=str(data.get("severity", "block")),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Action:
    """冻结计划中的一个动作。"""

    asset_id: str
    action_type: str
    stage: int
    seq: int
    cost: int = 1
    reason: str = ""

    @classmethod
    def create(cls, asset_id: str, action_type: str, cost: int = 1, reason: str = "") -> "Action":
        return cls(
            asset_id=asset_id,
            action_type=action_type,
            stage=ActionType.STAGE[action_type],
            seq=ActionType.SEQ[action_type],
            cost=cost,
            reason=reason,
        )

    @property
    def key(self) -> str:
        return f"{self.asset_id}:{self.action_type}"

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Action":
        return cls(
            asset_id=str(data["asset_id"]),
            action_type=str(data["action_type"]),
            stage=int(data["stage"]),
            seq=int(data["seq"]),
            cost=int(data.get("cost", 1)),
            reason=str(data.get("reason", "")),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AssetDecision:
    asset_id: str
    kind: str
    disposition: str
    actions: List[Action] = field(default_factory=list)
    blockers: List[Blocker] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    overdue: bool = False

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AssetDecision":
        return cls(
            asset_id=str(data["asset_id"]),
            kind=str(data.get("kind", "")),
            disposition=str(data["disposition"]),
            actions=[Action.from_dict(a) for a in data.get("actions", [])],
            blockers=[Blocker.from_dict(b) for b in data.get("blockers", [])],
            reasons=list(data.get("reasons", [])),
            overdue=bool(data.get("overdue", False)),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "kind": self.kind,
            "disposition": self.disposition,
            "actions": [a.to_dict() for a in self.actions],
            "blockers": [b.to_dict() for b in self.blockers],
            "reasons": list(self.reasons),
            "overdue": self.overdue,
        }


@dataclass
class Plan:
    """一次规划的冻结结果。指纹覆盖规则版本与动作范围。"""

    plan_id: str
    fingerprint: str
    rule_version: str
    created_at: int
    seeds: List[str]
    active_incident_epoch: int
    policy: Dict[str, Any]
    decisions: Dict[str, AssetDecision]
    actions: List[Action]
    blockers: List[Blocker]
    discovery_complete: bool = True
    query_metrics: Dict[str, Any] = field(default_factory=dict)

    def action_asset_scope(self) -> List[str]:
        return sorted({action.asset_id for action in self.actions})

    def action_keys(self) -> set:
        return {action.key for action in self.actions}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "fingerprint": self.fingerprint,
            "rule_version": self.rule_version,
            "created_at": self.created_at,
            "seeds": list(self.seeds),
            "active_incident_epoch": self.active_incident_epoch,
            "policy": dict(self.policy),
            "discovery_complete": self.discovery_complete,
            "query_metrics": dict(self.query_metrics),
            "decisions": {
                asset_id: decision.to_dict()
                for asset_id, decision in sorted(self.decisions.items())
            },
            "actions": [a.to_dict() for a in self.actions],
            "blockers": [b.to_dict() for b in self.blockers],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Plan":
        return cls(
            plan_id=str(data["plan_id"]),
            fingerprint=str(data["fingerprint"]),
            rule_version=str(data.get("rule_version", "")),
            created_at=int(data.get("created_at", 0)),
            seeds=list(data.get("seeds", [])),
            active_incident_epoch=int(data.get("active_incident_epoch", 0)),
            policy=dict(data.get("policy", {})),
            decisions={
                key: AssetDecision.from_dict(value)
                for key, value in data.get("decisions", {}).items()
            },
            actions=[Action.from_dict(a) for a in data.get("actions", [])],
            blockers=[Blocker.from_dict(b) for b in data.get("blockers", [])],
            discovery_complete=bool(data.get("discovery_complete", True)),
            query_metrics=dict(data.get("query_metrics", {})),
        )
