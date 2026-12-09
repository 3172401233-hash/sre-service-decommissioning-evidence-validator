"""资源预算：查询额度、维护窗口、内存护栏。

三类预算都是进程内、线程安全的计数器 / 检查器：

* ``QueryBudget`` 限制分页 / 批量查询次数，超限时抛出
  :class:`QueryQuotaExhausted`，发现层据此把闭包标记为不完整，
  规划层不得删除引用未探明的资产；
* ``MaintenanceWindow`` 以逻辑“工时秒”预留动作成本，窗口关闭后
  剩余动作保持 pending，台账保证下次续做；
* ``MemoryGuard`` 基于 ``tracemalloc`` 观测峰值，超过预算抛出
  :class:`MemoryLimitExceeded`。
"""

from __future__ import annotations

import threading
import tracemalloc
from typing import Dict, List, Optional

from .model import BlockCode


class BudgetExceeded(RuntimeError):
    code = "budget_exceeded"


class QueryQuotaExhausted(BudgetExceeded):
    code = BlockCode.QUOTA_EXHAUSTED

    def __init__(self, limit: int, used: int):
        super().__init__(f"查询额度耗尽: used={used}, limit={limit}")
        self.limit = limit
        self.used = used


class MemoryLimitExceeded(BudgetExceeded):
    code = BlockCode.MEMORY_LIMIT

    def __init__(self, limit_mb: int, peak_mb: float):
        super().__init__(f"内存预算超限: peak={peak_mb:.1f}MiB, limit={limit_mb}MiB")
        self.limit_mb = limit_mb
        self.peak_mb = peak_mb


class QueryBudget:
    """查询调用计数（一次批量 / 一页 = 一次查询）。"""

    def __init__(self, max_queries: int):
        self.max_queries = int(max_queries)
        self.used = 0
        self._lock = threading.RLock()
        self.calls: List[Dict[str, str]] = []

    def charge(self, kind: str = "query", detail: str = "") -> None:
        with self._lock:
            if self.used >= self.max_queries:
                raise QueryQuotaExhausted(self.max_queries, self.used)
            self.used += 1
            if len(self.calls) < 20000:
                self.calls.append({"n": str(self.used), "kind": kind, "detail": detail[:120]})

    @property
    def remaining(self) -> int:
        with self._lock:
            return max(0, self.max_queries - self.used)

    def metrics(self) -> Dict[str, int]:
        with self._lock:
            return {"queries_used": self.used, "query_quota": self.max_queries}


class MaintenanceWindow:
    """维护窗口预算（逻辑工时秒）。"""

    def __init__(self, limit_seconds: int):
        self.limit_seconds = int(limit_seconds)
        self.used_seconds = 0
        self._lock = threading.RLock()

    def reserve(self, cost: int) -> bool:
        cost = max(0, int(cost))
        with self._lock:
            if self.used_seconds + cost > self.limit_seconds:
                return False
            self.used_seconds += cost
            return True

    @property
    def remaining_seconds(self) -> int:
        with self._lock:
            return max(0, self.limit_seconds - self.used_seconds)

    def metrics(self) -> Dict[str, int]:
        with self._lock:
            return {
                "window_limit_seconds": self.limit_seconds,
                "window_used_seconds": self.used_seconds,
                "window_remaining_seconds": self.remaining_seconds,
            }


class MemoryGuard:
    """基于 tracemalloc 的内存峰值护栏。"""

    def __init__(self, limit_mb: int):
        self.limit_bytes = int(limit_mb) * 1024 * 1024
        self._started_here = False

    def start(self) -> None:
        if not tracemalloc.is_tracing():
            tracemalloc.start()
            self._started_here = True

    def peak_mb(self) -> float:
        _, peak = tracemalloc.get_traced_memory()
        return peak / (1024 * 1024)

    def check(self, label: str = "") -> None:
        current, peak = tracemalloc.get_traced_memory()
        if peak > self.limit_bytes:
            raise MemoryLimitExceeded(self.limit_bytes // (1024 * 1024), peak / (1024 * 1024))

    def stop(self) -> None:
        if self._started_here and tracemalloc.is_tracing():
            tracemalloc.stop()
