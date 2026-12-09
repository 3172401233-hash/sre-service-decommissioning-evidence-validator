"""服务下线证据验证系统（离线、纯逻辑、仅依赖 Python 标准库）。

本包把“服务下线清理”建模为一张带类型引用的资产图，在资源预算
（查询额度 / 内存 / 维护窗口）内完成：

* 有界分页的引用发现（不做全量重扫）；
* 安全决策（删除 / 保留 / 显式阻塞）与阶段化动作计划；
* 绑定事故纪元与计划指纹的审批门（旧事故审批不可复用、重复审批不扩范围）；
* 带持久化台账的并发执行器（重复执行只续做、不扩大删除集合）；
* 延迟 DNS、共享备份 / 凭据引用计数、凭据吊销回读、证据保留期；
* 执行后的独立不变量校验。

它不连接任何真实云 / DNS / 凭据系统：``backend`` 是可注入的模拟后端，
生产中可用同样的接口替换为真实客户端。
"""

from .model import (
    Action,
    Asset,
    AssetDecision,
    Blocker,
    Edge,
    Incident,
    Policy,
    Plan,
    Retention,
    AssetKind,
    Relation,
    Disposition,
    RunStatus,
    BlockCode,
)
from .canonical import canonical_json, content_fingerprint
from .clock import Clock, SystemClock, FixedClock, FakeClock
from .budget import QueryBudget, MaintenanceWindow, MemoryGuard
from .scenario import Scenario, load_scenario, parse_scenario, ScenarioFormatError
from .inventory import (
    ScenarioInventorySource,
    BackendInventorySource,
    QueryGateway,
    Graph,
    DiscoveryService,
    DiscoveryResult,
)
from .planner import Planner, build_plan
from .approval import (
    Approval,
    ApprovalGate,
    ApprovalError,
    ApprovalRegistry,
    ApprovalGrant,
    issue_approval,
)
from .ledger import Ledger
from .backend import SimulatedBackend, BackendError, TransientBackendError
from .executor import Executor, FakeWaiter
from .verifier import Verifier, VerificationResult
from .runner import plan_scenario, execute_plan, run_validation
from .report import RunReport

__version__ = "1.0.0"

__all__ = [
    "Action",
    "Asset",
    "AssetDecision",
    "Blocker",
    "Edge",
    "Incident",
    "Policy",
    "Plan",
    "Retention",
    "AssetKind",
    "Relation",
    "Disposition",
    "RunStatus",
    "BlockCode",
    "canonical_json",
    "content_fingerprint",
    "Clock",
    "SystemClock",
    "FixedClock",
    "FakeClock",
    "QueryBudget",
    "MaintenanceWindow",
    "MemoryGuard",
    "Scenario",
    "load_scenario",
    "parse_scenario",
    "ScenarioFormatError",
    "ScenarioInventorySource",
    "BackendInventorySource",
    "QueryGateway",
    "Graph",
    "DiscoveryService",
    "DiscoveryResult",
    "Planner",
    "build_plan",
    "Approval",
    "ApprovalGate",
    "ApprovalError",
    "ApprovalRegistry",
    "ApprovalGrant",
    "issue_approval",
    "Ledger",
    "SimulatedBackend",
    "BackendError",
    "TransientBackendError",
    "Executor",
    "FakeWaiter",
    "Verifier",
    "VerificationResult",
    "plan_scenario",
    "execute_plan",
    "run_validation",
    "RunReport",
    "__version__",
]
