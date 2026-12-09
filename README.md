# sre-service-decommissioning-evidence-validator

服务下线阶段的**引用清理与证据保全验证系统**（离线、纯逻辑、仅依赖
Python 3.8+ 标准库）。它把 DNS、告警、共享备份、访问凭据、仍在运行的
批任务与审计证据之间的引用建成一张带类型的资产图，在查询额度、内存
和维护窗口约束内完成“规划 → 审批 → 并发清理 → 独立校验”的闭环。

它面向的正是这些相互牵制的风险：

- 服务已下线，但 DNS 仍在传播、告警仍在触发、批任务仍在跑、凭据仍可访问；
- 备份是多个服务共享的，删早了会毁掉其他在营业务的数据；
- 审计证据有保留期限 / 法律保全，删早了丢证据，留过久又违反数据清理期限；
- 另一场事故发生后，上一轮审批被错误地继续使用；
- 重复执行、并发清理、中断续跑导致重复删除或扩大删除范围；
- 资产量很大，不能靠全量重扫或永久保留全部资产来“规避”问题。

## 这是什么 / 不是什么

本工具**只做离线逻辑推演与可复现的编排**，不连接任何真实 DNS、云、
Kubernetes、凭据或备份系统，不发起网络请求：

- 输入是描述资产、引用边、事故纪元、保留策略与预算的 JSON 场景；
- “查询 API”是带分页 / 批量 / 额度计费的模拟网关（`ScenarioInventorySource`），
  接口与真实客户端同构，可替换；
- “清理执行”作用在可快照持久化的模拟后端（`SimulatedBackend`）上，
  忠实地模拟 DNS 传播延迟、凭据吊销回读、任务停止、删除幂等与瞬时故障；
- 所有时间都是整数逻辑秒，可用 `FakeClock` 快进，测试确定性可复现。

因此它用于下线前的计划安全验证、复盘时的阻塞定位，以及清理编排逻辑本身；
不能替代对真实系统的操作与审计。

## 四条不可破坏的底线

1. **不删除仍被有效业务使用的资产**：删除前对操作型引用做规划期 +
   执行期双重复检；共享备份存在在营所有者、凭据仍被外部业务使用、
   批任务 / 端点仍活动、DNS 未完成传播、告警在触发或关联活跃事故时，
   资产一律 `blocked` 并给出原因码与引用方。
2. **不留下可继续访问的凭据**：计划内凭据必须先 `revoke_credential`
   并回读 `accessible=false` 才能删除；吊销未生效会使动作失败并被
   独立校验判为违规；仍被在营业务共享的凭据显式阻塞、升级，绝不静默保留。
3. **不提前清理要求保留的证据**：`legal_hold=true` 或
   `now < retain_until` 的资产结论为 `retain`，不会进入动作集；
   执行期与校验器再次核对删除时刻 vs 保留期。
4. **无法安全删除就明确阻塞**：每个资产都有
   `delete / retain / blocked / external` 四种结论之一，阻塞带稳定原因码、
   消息和关联资产；系统从不“强制删除”。

另外两条工程保证：

- **重复执行不扩大范围**：审批绑定计划指纹与动作作用域；台账持久化每个
  动作的回执，重跑只跳过已完成动作、重新评估阻塞项；计划生成后新发现的
  资产只进入 `newly_discovered_out_of_scope`，永远不会被动作。
- **预算内完成**：有界闭包遍历（只沿种子的索引边）、分页 / 批量查询计费、
  紧凑邻接表、台账原子落盘、维护窗口按动作成本预留并可跨多次运行续做；
  额度 / 内存不足时整体显式阻塞或优雅中断，而不是全量重扫。

## 资产与引用模型

资产类型（`kind`）：

| kind | 含义 | 关键状态 |
| --- | --- | --- |
| `service` | 下线根服务 / 其他在营服务 | `state`、`active`、`decommissioning` |
| `dns_record` | DNS 记录 | `fqdn`、`ttl`、`propagation_lag`、`state`（resolving/draining/removed）、`remove_requested_at` |
| `alert_rule` | 告警规则 | `enabled`、`firing`、`incident_epoch` |
| `backup` | 备份（可共享） | `shared`、`retention` |
| `credential` | 访问凭据 | `credential_type`、`accessible`、`revoked` |
| `batch_job` | 批任务 | `state`（running/stopping/stopped/succeeded/failed/cancelled）、`protected`、`duration` |
| `audit_evidence` | 审计证据 | `retention.retain_until`、`retention.legal_hold` |
| `endpoint` | 服务端点 / 副本 | `state`（running/stopped） |
| `asset` | 其他通用资产 | — |

引用关系（边 `{"from": src, "to": dst, "relation": ...}`）：

| relation | 方向语义 | 安全作用 |
| --- | --- | --- |
| `routes_to` | DNS 记录 → 服务/端点 | DNS 未摘除传播完则服务 / DNS 不可删 |
| `monitors` | 告警 → 服务 | 触发中 / 关联活跃事故的告警阻塞服务删除 |
| `backup_of` | 备份 → 被备份服务 | 一条备份多条边即共享；存在在营所有者则阻塞 |
| `uses_credential` | 消费者（服务/任务/端点）→ 凭据 | 仍活动的消费者阻塞凭据吊销 |
| `queries_dns` | 批任务/客户端 → DNS | 活动查询方阻塞 DNS 删除 |
| `runs_for` | 批任务 → 服务 | 运行中 / 受保护任务阻塞服务 |
| `serves` | 端点 → 服务 | 运行中端点评阻塞服务删除 |
| `evidence_for` | 证据 → 服务/事故 | 历史关系，不阻塞服务删除（证据按保留期独立管理） |
| `depends_on` | 通用依赖 | 纳入操作型依赖传播 |

## 判定规则与原因码

规划分两遍：先逐资产判定，再把 `blocked` 对端沿操作型关系传播给依赖方。
稳定原因码（测试与外部判定依赖这些字符串）：

| 原因码 | 触发条件 | 结论 |
| --- | --- | --- |
| `legal_hold` | 法律保全冻结 | `retain` |
| `retention_not_elapsed` | `now < retain_until` | `retain` |
| `cleanup_deadline_exceeded` | 超过 `cleanup_deadline`（或下线时间 +30 天）仍存在 | 警告 / 逾期升级，不改变安全性结论 |
| `shared_backup_active_owner` | 备份仍被非下线的在营服务引用（引用计数 >0） | `blocked` |
| `shared_credential_active_owner` | 凭据仍被外部在营服务使用 | `blocked` |
| `active_batch_job` / `batch_job_still_running` | 任务未停止就要求删除其依赖 / 自身 | `blocked` |
| `batch_job_protected` | 受保护关键任务不能自动停止 | `blocked` 并传播 |
| `dns_propagation_pending` / `dns_not_drained` / `dns_active_referrer` | DNS 摘除未过 `ttl+propagation_lag`、未先摘除、仍有活动引用 | `blocked` / 计划含等待步 |
| `alert_firing` / `alert_tied_to_active_incident` | 告警触发中或关联当前事故纪元 | `blocked` 并传播 |
| `dependency_blocked` | 操作型引用对端被阻塞 | `blocked` |
| `external_active_service` | 闭包内的其他在营服务 | `external`，永不动作 |
| `discovery_incomplete` / `query_quota_exhausted` | 引用闭包未在额度内探明 | 全局 `blocked`，计划零删除动作 |
| `credential_still_accessible` | 吊销回执完成但回读仍可访问 / 未确认吊销就删凭据 | 执行失败 / 校验违规 |
| `incident_epoch_mismatch` | 审批事故纪元 ≠ 当前活跃纪元 | 审批拒绝（退出码 3） |
| `plan_fingerprint_mismatch` / `approval_scope_mismatch` / `ledger_fingerprint_mismatch` | 计划 / 作用域 / 台账不一致 | 拒绝执行 |

时间窗口语义：每个可清理资产有“最早可删时间”（保留期届满 + 安全
条件满足）与“最晚应删时间”（清理期限）。`now` 落在窗口内才进入删除；
过早 → 保留 / 阻塞；过晚 → 标记逾期并要求尽快安全清理。

## 审批、事故纪元与重复审批

审批对象 `Approval` 绑定四件事：

- `plan_fingerprint`：对 `rule_version + 种子 + 全部动作(资产,类型,阶段,序号)
  + 作用域资产集合` 的 SHA-256；
- `incident_epoch`：审批时的事故纪元（场景 `incidents` 按 `started_at`
  推导当前活跃纪元，无事故为 0）；
- `scope_asset_ids`：动作作用域；
- `issued_at` / `expires_at` / `approver` / `status`。

审批门 `ApprovalGate` 依次校验状态、有效期、**当前事故纪元**、计划指纹、
作用域。第二场事故使纪元前进后，旧审批即使未过期也会因
`incident_epoch_mismatch` 被拒，且拒绝发生在任何台账 / 后端写入之前；
必须针对新纪元重新 `approve`（同一冻结计划可被新审批授权）。

重复审批：`ApprovalRegistry` 按 `approval_id` 去重，相同内容重复提交
幂等返回，同 id 不同内容报 `duplicate_approval_conflict`；执行层每个动作
键还有台账认领与后端幂等删除，双重保证重复提交 / 重复执行不会产生第二次
实际删除或扩大范围。

## 并发执行、阶段顺序与续跑

动作按 `(stage, seq)` 分组，组间屏障、组内用有界线程池
（`--workers`，默认取策略 `max_workers=4`）并发；每个动作经过：

台账认领（已完成则跳过）→ 实时前置复检（`PreconditionChecker`）→
后端调用（瞬时错误按 `max_attempts` 重试）→ 凭据回读 / 回执落账。

阶段顺序保证依赖方向：

| stage | 动作 | 为什么是这个顺序 |
| --- | --- | --- |
| 10 | 停止批任务 / 端点 | 先止住仍在使用凭据、DNS、服务的负载 |
| 20 | 摘除 DNS → 等待传播（逻辑时钟快进 `ttl+lag`，计入窗口成本）→ 删除 DNS | 延迟 DNS 必须等所有解析器生效 |
| 30 | 禁用 → 删除告警 | 先停通知再删规则；触发中 / 关联事故则阻塞 |
| 40 | 吊销凭据并回读 → 删除凭据 | 消费者已停止；确认不可访问后才删记录 |
| 50 | 删除端点 / 通用资产 | 流量与依赖已摘除 |
| 60 | 删除备份 | 共享引用计数与保留期复检 |
| 70 | 删除下线服务记录 | 所有操作型引用已清除（证据历史链接不阻塞） |
| 80 | 删除已届满保留期的证据 | 最后清理，且严格受保留期约束 |

维护窗口是逻辑“工时秒”预算：调度每个动作前原子预留成本（停止任务取
`duration`，DNS 等待取实际等待秒数，其余为 1）；预留失败时剩余动作保持
`pending`，运行状态为 `window_exhausted`，台账已落盘。用同一 `--state-dir`
重跑即可从断点继续，每次运行都获得新的窗口预算，直到全部完成。

持久化：`state-dir/ledger.json`（计划指纹、作用域、每动作回执，临时文件 +
`os.replace` 原子写，阶段末刷盘）与 `state-dir/backend.json`（模拟后端
实时状态、墓碑、实际删除计数、调用日志）。进程中断时 `in_progress` 回执
在下次装载时回收为可重试（后端动作本身幂等）。

## 资源约束与规模实测

- **查询额度**：`QueryBudget` 对每次批量取资产 / 每一页边计费；网关按
  `batch_size` 分块、按 `page_size` 分页；发现只做种子闭包 BFS，不列举
  全量资产。额度耗尽 → 发现不完整 → 计划零删除动作并上报。
- **内存**：不保留原始分页响应；边直接汇入紧凑邻接表；`MemoryGuard`
  基于 `tracemalloc` 观测峰值并可按 `memory_budget_mb` 熔断；报告回传
  `memory_peak_mb`。
- **维护窗口**：见上节。

规模实测（`decommission_validator/generate.py` 默认生成器，
20,511 资产 / 22,010 边 / 40,501 动作，16 并发，标准容器内）：

- 发现 + 规划约 2 秒，**仅 519 次查询**（额度 5000）；
- 执行约 24–33 秒，40,501 个回执全部 `done`，20,501 个资产各删除一次，
  10 个法律保全证据保留；独立校验通过；
- 执行期 Python 分配峰值约 81 MiB。

测试中的中型压测（约 4.9k 资产）默认随 `python -m unittest` 运行；
2 万资产全量用例默认跳过，设置 `DECOMM_FULL_SCALE=1` 启用。

## 输入场景格式

顶层字段：

- `now`（必填，整数逻辑秒）：规划 / 判定的当前时间；
- `name`、`schema_version`；
- `policy`：`rule_version`、`query_quota`、`page_size`、`batch_size`、
  `max_workers`、`window_seconds`、`memory_budget_mb`、`max_attempts`；
- `incidents`：`[{"epoch": 1, "started_at": 1729000000, "title": "..."}]`，
  纪元唯一、按时间排序；
- `decommission_services`：下线根服务 id 列表（必须是 `kind=service`）；
- `assets`：资产数组（`id` 唯一、`kind` 合法）；
- `edges`：引用边数组（端点必须存在、`relation` 合法、重复边去重）。

资产常用字段见上表；保留策略统一为
`"retention": {"retain_until": <秒>, "legal_hold": false, "evidence": true}`，
清理期限可用 `cleanup_deadline` 绝对时间，或由 `decommissioned_at + 30 天`
推导。完整可运行示例见 [`examples/decommission_scenario.json`](examples/decommission_scenario.json)
（22 个资产、23 条边，覆盖延迟 DNS、触发中告警 + 活跃事故、共享备份、
共享凭据、受保护批任务、保留证据与外部在营服务）。

## 命令行用法

仅依赖标准库，在仓库根目录执行：

```bash
# 1. 有界发现 + 规划，产出冻结计划（含指纹、动作、阻塞、预算用量）
python -m decommission_validator plan examples/decommission_scenario.json \
  --out /tmp/plan.json

# 2. 针对计划签发审批（纪元默认取计划的活跃事故纪元）
python -m decommission_validator approve /tmp/plan.json \
  --approver sre-oncall --approval-id apv-2026-001 --out /tmp/approval.json

# 3. 校验审批并并发执行清理（状态持久化，可重复重跑）
python -m decommission_validator run examples/decommission_scenario.json \
  --plan /tmp/plan.json --approval /tmp/approval.json \
  --state-dir /tmp/decomm-state --out /tmp/report.json --json

# 4. 事后独立不变量校验
python -m decommission_validator verify examples/decommission_scenario.json \
  --plan /tmp/plan.json --state-dir /tmp/decomm-state --json

# 5. 生成大规模压测场景
python -m decommission_validator generate --out /tmp/large.json \
  --endpoints 16000 --jobs 2000 --workers 16
```

仓库已附带与当前代码指纹一致的 `examples/plan.json` 与
`examples/approval.json`（审批纪元 2），可直接：

```bash
python -m decommission_validator run examples/decommission_scenario.json \
  --plan examples/plan.json --approval examples/approval.json \
  --state-dir /tmp/decomm-demo --out /tmp/report.json
```

示例的预期结论：20 个动作全部成功、11 个资产确认删除、3 个证据保留；
`alert-pay-incident`（触发中 + 纪元 2）、`bk-shared-ledger`（共享备份）、
`cred-shared-sms`（共享凭据）、`job-pay-critical`（受保护）及其依赖
`cred-critical-pay`、根服务 `svc-payments` 被明确阻塞；2 个外部在营服务
标记 `external`。报告 `verification.ok=true`，进程退出码 0
（存在阻塞是预期的安全结果）。

退出码：`0` 成功（可能含阻塞 / 窗口用尽）；`1` 用法 / 场景错误；
`2` 独立校验发现安全不变量违规；`3` 审批被拒绝（纪元 / 指纹 / 作用域 /
过期）；`4` 发现不完整（`plan` 命令）。

`run --dry-run` 只做规划语义展示，不创建 state 目录、不写任何状态。

## 输出报告

`RunReport`（JSON）包含：`status`、`plan_id/fingerprint`、
`approval_id/approval_epoch/approval_valid`、`current_incident_epoch`、
`rerun`、`counts`（各结论 / 回执计数、确认删除数）、`budget`
（查询用量 / 配额、窗口用量、逻辑时钟、内存峰值、图规模）、
`decisions`（每资产结论与动作）、`blockers`（去重后的原因列表）、
`receipts`（每动作回执：状态、尝试次数、时间、明细、原因码）、
`newly_discovered_out_of_scope`、`verification`（`ok` + 违规列表 + 检查计数）、
`error`。

## 测试

```bash
python -m unittest                 # 发现并运行全部 52 个用例
python -m unittest discover -s tests -v
DECOMM_FULL_SCALE=1 python -m unittest tests.test_scale
```

测试覆盖：场景加载与引用校验、指纹确定性、审批门全部拒绝路径、
第二事故纪元旧审批失效与新审批恢复、重复审批去重 / 冲突、分页与查询
额度、闭包有界性、全部规划规则（保留期 / 法律保全 / 逾期 / 共享备份 /
共享凭据 / 受保护任务 / 延迟 DNS / 触发告警 / 事故纪元）、并发执行、
瞬时故障重试、执行期状态变化阻塞、吊销失败保护、重跑幂等与作用域不扩张、
计划后新增资产不被动作、维护窗口跨多次运行续做、约 5k 资产中型压测、
2 万资产全量压测（可选）、CLI 端到端（plan/approve/run/rerun/stale/
verify/generate 子进程）以及随仓示例产物的指纹一致性。

## 代码结构

```
decommission_validator/
  model.py        # 领域模型、常量、原因码、动作阶段表
  canonical.py    # 确定性 JSON 与 SHA-256 指纹
  clock.py        # Clock / FakeClock / FakeWaiter
  budget.py       # QueryBudget / MaintenanceWindow / MemoryGuard
  scenario.py     # 场景 JSON 加载与引用完整性校验
  inventory.py    # 分页批量查询网关、紧凑 Graph、有界 BFS 发现
  planner.py      # 两遍安全规划与依赖传播、计划指纹
  approval.py     # Approval / ApprovalGate / ApprovalRegistry
  ledger.py       # 持久化动作台账与作用域守卫
  backend.py      # 模拟后端（DNS/吊销/删除幂等/故障注入/快照）
  preconditions.py# 执行前实时安全复检
  executor.py     # 阶段化并发执行器与重试 / 窗口预留
  verifier.py     # 执行后独立不变量校验
  runner.py       # 编排门面与报告装配
  report.py       # RunReport / JSON / 人类可读输出 / 退出码
  generate.py     # 大规模确定性场景生成器
  cli.py          # plan / approve / run / verify / generate
  __main__.py     # python -m decommission_validator
tests/            # unittest 套件与场景构造器
examples/         # 富特性示例场景 + 与代码一致的 plan/approval 产物
```

## 接入真实环境

系统的安全逻辑与后端解耦：实现 `InventorySource`（`get_assets` /
`query_edges`，返回分页边）对接真实 CMDB / DNS / 告警 / 备份 / IAM /
调度系统，并实现与 `SimulatedBackend` 同构的变更方法（停止任务、
摘除 DNS、禁用告警、吊销凭据并回读、删除资产等）与状态快照，即可把
同一套规划 / 审批 / 台账 / 校验逻辑用于真实下线；建议把查询预算、窗口与
并发数先按真实 API 限额收紧，并保留 `verifier` 的独立复核。

本项目不包含、也不会执行任何真实凭据或网络调用。
