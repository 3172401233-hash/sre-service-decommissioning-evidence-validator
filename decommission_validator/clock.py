"""时间抽象。

离线推演默认使用可手动推进的 ``FakeClock``，这样 DNS 传播等待、
保留期判定都可以在测试中确定性地快进；CLI 对场景运行同样使用
场景内的逻辑时间轴，不进行真实 sleep。
"""

from __future__ import annotations

import threading
import time


class Clock:
    """返回整数逻辑秒的时钟协议。"""

    def now(self) -> int:  # pragma: no cover - 协议
        raise NotImplementedError


class SystemClock(Clock):
    """真实墙上时钟（秒）。"""

    def now(self) -> int:
        return int(time.time())


class FixedClock(Clock):
    """固定不变的时钟。"""

    def __init__(self, timestamp: int):
        self._timestamp = int(timestamp)

    def now(self) -> int:
        return self._timestamp


class FakeClock(Clock):
    """可在并发下安全推进的逻辑时钟。"""

    def __init__(self, timestamp: int = 0):
        self._timestamp = int(timestamp)
        self._lock = threading.RLock()

    def now(self) -> int:
        with self._lock:
            return self._timestamp

    def advance(self, seconds: int) -> int:
        seconds = max(0, int(seconds))
        with self._lock:
            self._timestamp += seconds
            return self._timestamp


class Waiter:
    """等待协议：把“等待传播”映射为时间推进或真实睡眠。"""

    def wait(self, seconds: int) -> None:  # pragma: no cover - 协议
        raise NotImplementedError


class FakeWaiter(Waiter):
    """立即把逻辑时钟快进 ``seconds``（离线推演 / 测试）。"""

    def __init__(self, clock: FakeClock):
        self.clock = clock
        self.waited = 0

    def wait(self, seconds: int) -> None:
        seconds = max(0, int(seconds))
        self.waited += seconds
        self.clock.advance(seconds)


class SleepingWaiter(Waiter):
    """真实睡眠等待（仅在明确要求真实时钟的运行中使用，受窗口约束）。"""

    def __init__(self, max_wait: int = 300):
        self.max_wait = int(max_wait)

    def wait(self, seconds: int) -> None:
        time.sleep(min(max(0, int(seconds)), self.max_wait))
