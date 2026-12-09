"""持久化执行台账。

台账是“重复执行不扩大删除范围”的落点：

* 首次执行绑定计划指纹与动作作用域；之后同一 state 目录只能续做同一计划；
* 每个动作键 ``asset_id:action_type`` 有独立状态与回执，已完成动作在
  重跑时跳过（后端操作本身也幂等）；
* 所有状态变更在锁内更新，阶段结束 / 运行结束时原子落盘
  （临时文件 + ``os.replace``），进程中断后 ``in_progress`` 可被安全回收；
* 台账绝不记录计划外资产的任何动作——执行器在 claim 前还有作用域断言。
"""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .model import BlockCode, ReceiptStatus


@dataclass
class Receipt:
    action_key: str
    asset_id: str
    action_type: str
    status: str
    at: int = 0
    attempts: int = 1
    detail: str = ""
    codes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Receipt":
        return cls(
            action_key=str(data["action_key"]),
            asset_id=str(data["asset_id"]),
            action_type=str(data["action_type"]),
            status=str(data["status"]),
            at=int(data.get("at", 0)),
            attempts=int(data.get("attempts", 1)),
            detail=str(data.get("detail", "")),
            codes=list(data.get("codes", [])),
        )


class LedgerScopeError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class Ledger:
    def __init__(
        self,
        path: Optional[Path] = None,
        fingerprint: Optional[str] = None,
        scope: Optional[Set[str]] = None,
    ):
        self.path = Path(path) if path else None
        self.fingerprint = fingerprint
        self.scope: Set[str] = set(scope or [])
        self.entries: Dict[str, Dict[str, Any]] = {}
        self.receipts: Dict[str, Receipt] = {}
        self._lock = threading.RLock()
        self._loaded = False

    # ------------------------------------------------------------------
    # 装载 / 落盘
    # ------------------------------------------------------------------

    @classmethod
    def open_or_create(
        cls,
        state_dir: Optional[str | Path],
        fingerprint: str,
        scope: Set[str],
    ) -> "Ledger":
        path = None
        if state_dir is not None:
            directory = Path(state_dir)
            directory.mkdir(parents=True, exist_ok=True)
            path = directory / "ledger.json"
        ledger = cls(path=path, fingerprint=fingerprint, scope=set(scope))
        if path is not None and path.exists():
            ledger._load(fingerprint, scope)
        else:
            ledger._loaded = True
            ledger.flush()
        return ledger

    def _load(self, fingerprint: str, scope: Set[str]) -> None:
        assert self.path is not None
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            # 台账损坏不静默：交由上层决定（这里抛出以避免重复删除）。
            raise
        stored_fp = data.get("fingerprint")
        if stored_fp != fingerprint:
            raise LedgerScopeError(
                BlockCode.LEDGER_FINGERPRINT_MISMATCH,
                f"state 目录中的台账属于计划 {stored_fp}，当前计划为 {fingerprint}；"
                "重复执行只能续做同一冻结计划，请勿混用 state 目录",
            )
        self.fingerprint = stored_fp
        self.scope = set(data.get("scope", [])) | set(scope)
        self.entries = dict(data.get("entries", {}))
        self.receipts = {
            key: Receipt.from_dict(value)
            for key, value in data.get("receipts", {}).items()
        }
        # 崩溃在 in_progress 的动作可以安全回收（后端动作幂等）。
        for key, entry in self.entries.items():
            if entry.get("status") == ReceiptStatus.IN_PROGRESS:
                entry["status"] = ReceiptStatus.PENDING
        self._loaded = True

    def flush(self) -> None:
        if self.path is None:
            return
        with self._lock:
            payload = {
                "version": 1,
                "fingerprint": self.fingerprint,
                "scope": sorted(self.scope),
                "entries": self.entries,
                "receipts": {key: receipt.to_dict() for key, receipt in self.receipts.items()},
            }
            tmp = self.path.with_suffix(".json.tmp")
            tmp.write_text(
                json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2),
                encoding="utf-8",
            )
            os.replace(tmp, self.path)

    # ------------------------------------------------------------------
    # 作用域与状态
    # ------------------------------------------------------------------

    def assert_in_scope(self, asset_id: str) -> None:
        if asset_id not in self.scope:
            raise LedgerScopeError(
                BlockCode.APPROVAL_SCOPE_MISMATCH,
                f"资产 {asset_id} 不在冻结计划作用域 {len(self.scope)} 个资产内，"
                "台账拒绝记录任何变更",
            )

    def is_done(self, action_key: str) -> bool:
        with self._lock:
            receipt = self.receipts.get(action_key)
            return receipt is not None and receipt.status in (
                ReceiptStatus.DONE, ReceiptStatus.ALREADY_DONE,
            )

    def receipt_for(self, action_key: str) -> Optional[Receipt]:
        with self._lock:
            return self.receipts.get(action_key)

    def status_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        with self._lock:
            for receipt in self.receipts.values():
                counts[receipt.status] = counts.get(receipt.status, 0) + 1
        return counts

    def claim(self, action_key: str, asset_id: str, action_type: str) -> bool:
        """尝试认领动作。已完成返回 False；否则标记 in_progress。"""
        with self._lock:
            self.assert_in_scope(asset_id)
            existing = self.receipts.get(action_key)
            if existing is not None and existing.status in (
                ReceiptStatus.DONE, ReceiptStatus.ALREADY_DONE,
            ):
                return False
            self.entries.setdefault(asset_id, {})[action_type] = ReceiptStatus.IN_PROGRESS
            return True

    def record(self, receipt: Receipt) -> None:
        with self._lock:
            self.assert_in_scope(receipt.asset_id)
            self.receipts[receipt.action_key] = receipt
            self.entries.setdefault(receipt.asset_id, {})[receipt.action_type] = receipt.status

    def all_receipts(self) -> List[Receipt]:
        with self._lock:
            return list(self.receipts.values())

    def done_asset_ids(self) -> Set[str]:
        result: Set[str] = set()
        with self._lock:
            for receipt in self.receipts.values():
                if receipt.status in (ReceiptStatus.DONE, ReceiptStatus.ALREADY_DONE):
                    result.add(receipt.asset_id)
        return result
