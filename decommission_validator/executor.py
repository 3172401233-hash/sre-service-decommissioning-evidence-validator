"""阶段化并发执行器。

执行顺序由动作的 ``stage`` / ``seq`` 决定（停任务 -> 摘 DNS 并等传播
-> 关告警 -> 吊销凭据 -> 删计算资产 -> 删备份 -> 删服务 -> 删到期证据）。
同一 ``(stage, seq)`` 组内的独立动作在线程池中并发，组间屏障，保证
跨资产的阶段依赖。

每个动作：台账认领（已完成则跳过）-> 实时前置复检 -> 后端调用
（瞬时错误重试）-> 回读 / 回执落账。维护窗口成本在调度前原子预留，
不足时剩余动作保持 pending，运行状态为 window_exhausted，可直接重跑续做。
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
import threading
from typing import Any, Dict, List, Optional

from .backend import BackendError, SimulatedBackend, TransientBackendError
from .budget import MaintenanceWindow, MemoryGuard
from .clock import Clock, FakeClock, FakeWaiter, Waiter
from .ledger import Ledger, Receipt
from .model import Action, ActionType, ReceiptStatus, RunStatus
from .preconditions import PreconditionChecker


@dataclass
class ExecutionOutcome:
    status: str
    new_receipts: List[Receipt] = field(default_factory=list)
    window_exhausted: bool = False
    error: str = ""


class Executor:
    def __init__(
        self,
        plan,
        grant,
        backend: SimulatedBackend,
        ledger: Ledger,
        clock: Clock,
        window: MaintenanceWindow,
        waiter: Optional[Waiter] = None,
        workers: int = 4,
        max_attempts: int = 2,
        memory_guard: Optional[MemoryGuard] = None,
    ):
        self.plan = plan
        self.grant = grant
        self.backend = backend
        self.ledger = ledger
        self.clock = clock
        self.window = window
        self.waiter = waiter or FakeWaiter(clock if isinstance(clock, FakeClock) else FakeClock(clock.now()))
        self.workers = max(1, int(workers))
        self.max_attempts = max(1, int(max_attempts))
        self.memory_guard = memory_guard
        self.checker = PreconditionChecker(backend)
        self.epoch = grant.incident_epoch if grant is not None else plan.active_incident_epoch
        self.new_receipts: List[Receipt] = []
        self._receipt_lock = threading.Lock()

    def run(self) -> ExecutionOutcome:
        window_closed = False
        stages = sorted({action.stage for action in self.plan.actions})
        for stage in stages:
            stage_actions = [a for a in self.plan.actions if a.stage == stage]
            seqs = sorted({action.seq for action in stage_actions})
            for seq in seqs:
                group = sorted(
                    (a for a in stage_actions if a.seq == seq),
                    key=lambda a: (a.asset_id, a.action_type),
                )
                runnable: List[tuple] = []
                for action in group:
                    if self.ledger.is_done(action.key):
                        continue
                    cost = self._estimated_cost(action)
                    if not self.window.reserve(cost):
                        window_closed = True
                        break
                    runnable.append((action, cost))

                if runnable:
                    self._run_group(runnable)
                self.ledger.flush()
                if self.memory_guard is not None:
                    self.memory_guard.check(f"stage-{stage}-seq-{seq}")

            if window_closed:
                break

        self.ledger.flush()
        if window_closed:
            return ExecutionOutcome(
                status=RunStatus.WINDOW_EXHAUSTED,
                new_receipts=list(self.new_receipts),
                window_exhausted=True,
            )
        return ExecutionOutcome(
            status=RunStatus.COMPLETED,
            new_receipts=list(self.new_receipts),
        )

    # ------------------------------------------------------------------

    def _estimated_cost(self, action: Action) -> int:
        if action.action_type == ActionType.AWAIT_DNS:
            return self.backend.dns_wait_seconds(action.asset_id, self.clock.now())
        return max(1, int(action.cost))

    def _run_group(self, runnable: List[tuple]) -> None:
        if self.workers == 1 or len(runnable) == 1:
            for action, cost in runnable:
                self._execute(action, cost)
            return
        with ThreadPoolExecutor(max_workers=min(self.workers, len(runnable))) as pool:
            futures = [pool.submit(self._execute, action, cost) for action, cost in runnable]
            for future in as_completed(futures):
                future.result()

    def _execute(self, action: Action, cost: int) -> None:
        key = action.key
        if not self.ledger.claim(key, action.asset_id, action.action_type):
            return
        now = self.clock.now()
        blockers = self.checker.check(action, now, self.epoch)
        if blockers:
            receipt = Receipt(
                action_key=key,
                asset_id=action.asset_id,
                action_type=action.action_type,
                status=ReceiptStatus.BLOCKED,
                at=now,
                attempts=1,
                detail="; ".join(f"{b.code}: {b.message}" for b in blockers),
                codes=[b.code for b in blockers],
            )
            self.ledger.record(receipt)
            with self._receipt_lock:
                self.new_receipts.append(receipt)
            return

        attempts = 0
        last_error = ""
        while attempts < self.max_attempts:
            attempts += 1
            try:
                detail = self._perform(action)
                if action.action_type == ActionType.REVOKE_CREDENTIAL:
                    credential = self.backend.get(action.asset_id)
                    if credential.accessible:
                        raise BackendError("吊销已执行但回读凭据仍可访问")
                receipt = Receipt(
                    action_key=key,
                    asset_id=action.asset_id,
                    action_type=action.action_type,
                    status=ReceiptStatus.DONE,
                    at=self.clock.now(),
                    attempts=attempts,
                    detail=detail,
                )
                self.ledger.record(receipt)
                with self._receipt_lock:
                    self.new_receipts.append(receipt)
                return
            except TransientBackendError as exc:
                last_error = str(exc)
                continue
            except BackendError as exc:
                last_error = str(exc)
                break
            except Exception as exc:  # noqa: BLE001 - 任何意外都落账为失败，绝不静默
                last_error = f"{type(exc).__name__}: {exc}"
                break

        receipt = Receipt(
            action_key=key,
            asset_id=action.asset_id,
            action_type=action.action_type,
            status=ReceiptStatus.FAILED,
            at=self.clock.now(),
            attempts=attempts,
            detail=last_error,
        )
        self.ledger.record(receipt)
        with self._receipt_lock:
            self.new_receipts.append(receipt)

    def _perform(self, action: Action) -> str:
        aid = action.asset_id
        atype = action.action_type
        if atype == ActionType.STOP_JOB:
            result = self.backend.stop_job(aid)
        elif atype == ActionType.DELETE_JOB:
            result = self.backend.delete_asset(aid, atype)
        elif atype == ActionType.STOP_ENDPOINT:
            result = self.backend.stop_endpoint(aid)
        elif atype == ActionType.DRAIN_DNS:
            result = self.backend.drain_dns(aid, self.clock.now())
        elif atype == ActionType.AWAIT_DNS:
            wait_seconds = self.backend.dns_wait_seconds(aid, self.clock.now())
            self.waiter.wait(wait_seconds)
            result = {"outcome": "propagated", "waited_seconds": wait_seconds}
        elif atype == ActionType.DELETE_DNS:
            result = self.backend.delete_asset(aid, atype)
        elif atype == ActionType.DISABLE_ALERT:
            result = self.backend.disable_alert(aid)
        elif atype == ActionType.DELETE_ALERT:
            result = self.backend.delete_asset(aid, atype)
        elif atype == ActionType.REVOKE_CREDENTIAL:
            result = self.backend.revoke_credential(aid)
        elif atype == ActionType.DELETE_CREDENTIAL:
            result = self.backend.delete_asset(aid, atype)
        elif atype == ActionType.DELETE_BACKUP:
            result = self.backend.delete_asset(aid, atype)
        elif atype == ActionType.DELETE_EVIDENCE:
            result = self.backend.delete_asset(aid, atype)
        elif atype == ActionType.DELETE_SERVICE:
            result = self.backend.delete_asset(aid, atype)
        elif atype == ActionType.DELETE_ENDPOINT:
            result = self.backend.delete_asset(aid, atype)
        elif atype == ActionType.DELETE_ASSET:
            result = self.backend.delete_asset(aid, atype)
        else:  # pragma: no cover - 规划器保证不会出现
            raise BackendError(f"未知动作类型: {atype}")
        return self._format_detail(result)

    @staticmethod
    def _format_detail(result: Dict[str, Any]) -> str:
        return ",".join(f"{key}={value}" for key, value in result.items())
