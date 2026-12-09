"""可注入的模拟云后端（离线推演用）。

它忠实模拟清理流程中需要回读确认的关键状态机：

* 批任务 / 端点停止（running -> stopped）；
* DNS 摘除请求与 TTL + 传播延迟后的生效时间；
* 凭据吊销后的可访问性回读（可注入“吊销未生效”故障）；
* 资产删除的幂等性与实际删除计数（重复调用不会产生第二次删除）；
* 瞬时故障注入（用于验证重试）。

状态可快照到 JSON，使 CLI 跨进程重跑时台账与后端状态一致。
真实部署时可用实现同一组方法的客户端替换本类。
"""

from __future__ import annotations

import json
import threading
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Set

from .model import Asset, AssetKind, DnsState, Edge, JobState


class BackendError(RuntimeError):
    """后端操作失败（执行器可重试）。"""


class TransientBackendError(BackendError):
    """可重试的瞬时后端错误。"""


class SimulatedBackend:
    def __init__(self, scenario):
        self.scenario = scenario
        self.assets: Dict[str, Asset] = {
            asset_id: Asset.from_dict(asset.to_dict())
            for asset_id, asset in scenario.assets.items()
        }
        self.edges: List[Edge] = [Edge(src=e.src, dst=e.dst, relation=e.relation, edge_id=e.edge_id)
                                 for e in scenario.edges]
        self.tombstones: Set[str] = set()
        self.delete_performed: Counter = Counter()
        self.call_log: List[Dict[str, Any]] = []
        self._transient_failures: Dict[str, int] = {}
        self.force_accessible_after_revoke: Set[str] = set()
        self._lock = threading.RLock()

    # ------------------------------------------------------------------
    # 持久化
    # ------------------------------------------------------------------

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "version": 1,
                "scenario": getattr(self.scenario, "name", "unknown"),
                "assets": {aid: asset.to_dict() for aid, asset in self.assets.items()},
                "edges": [edge.to_dict() for edge in self.edges],
                "tombstones": sorted(self.tombstones),
                "delete_performed": dict(self.delete_performed),
                "call_log": list(self.call_log),
                "force_accessible_after_revoke": sorted(self.force_accessible_after_revoke),
            }

    def save(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self.snapshot(), ensure_ascii=False, sort_keys=True, indent=2),
                       encoding="utf-8")
        tmp.replace(path)

    @classmethod
    def load(cls, path: str | Path, scenario) -> "SimulatedBackend":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        backend = cls(scenario)
        with backend._lock:
            # 以当前场景为基底（保留场景新增资产），用快照中的实时状态覆盖。
            for aid, row in data.get("assets", {}).items():
                backend.assets[aid] = Asset.from_dict(row)
            if data.get("edges"):
                backend.edges = [Edge.from_dict(row) for row in data["edges"]]
            backend.tombstones = set(data.get("tombstones", []))
            backend.delete_performed = Counter(data.get("delete_performed", {}))
            backend.call_log = list(data.get("call_log", []))
            backend.force_accessible_after_revoke = set(
                data.get("force_accessible_after_revoke", [])
            )
        return backend

    def world_view(self):
        """供 InventorySource 使用的最小世界视图。"""
        return SimpleNamespace(assets=self.assets, edges=self.edges)

    # ------------------------------------------------------------------
    # 故障注入 / 观测
    # ------------------------------------------------------------------

    def fail_transient(self, action_key: str, times: int = 1) -> None:
        self._transient_failures[action_key] = int(times)

    def _maybe_fail(self, action_key: str) -> None:
        remaining = self._transient_failures.get(action_key, 0)
        if remaining > 0:
            self._transient_failures[action_key] = remaining - 1
            raise TransientBackendError(f"模拟瞬时故障: {action_key}")

    def _log(self, action_key: str, outcome: str, detail: str = "") -> None:
        self.call_log.append({"key": action_key, "outcome": outcome, "detail": detail})

    def get(self, asset_id: str) -> Asset:
        return self.assets[asset_id]

    def is_tombstoned(self, asset_id: str) -> bool:
        return asset_id in self.tombstones

    # ------------------------------------------------------------------
    # 状态变更操作（均幂等、线程安全）
    # ------------------------------------------------------------------

    def stop_job(self, asset_id: str) -> Dict[str, str]:
        key = f"{asset_id}:stop_batch_job"
        with self._lock:
            self._maybe_fail(key)
            asset = self.assets[asset_id]
            if asset.is_terminal_job:
                self._log(key, "already_terminal", asset.job_state or "")
                return {"outcome": "already_terminal", "state": asset.job_state or ""}
            asset.job_state = JobState.STOPPED
            asset.state = JobState.STOPPED
            self._log(key, "stopped")
            return {"outcome": "stopped", "state": JobState.STOPPED}

    def stop_endpoint(self, asset_id: str) -> Dict[str, str]:
        key = f"{asset_id}:stop_endpoint"
        with self._lock:
            self._maybe_fail(key)
            asset = self.assets[asset_id]
            if asset.state in ("stopped", "inactive"):
                self._log(key, "already_stopped")
                return {"outcome": "already_stopped"}
            asset.state = "stopped"
            asset.active = False
            self._log(key, "stopped")
            return {"outcome": "stopped"}

    def drain_dns(self, asset_id: str, now: int) -> Dict[str, Any]:
        key = f"{asset_id}:drain_dns"
        with self._lock:
            self._maybe_fail(key)
            asset = self.assets[asset_id]
            if asset.dns_state == DnsState.REMOVED:
                self._log(key, "already_removed")
                return {"outcome": "already_removed", "effective_at": None}
            if asset.remove_requested_at is not None:
                self._log(key, "already_draining", f"requested_at={asset.remove_requested_at}")
                return {
                    "outcome": "already_draining",
                    "effective_at": asset.dns_effective_at(),
                }
            asset.dns_state = DnsState.DRAINING
            asset.remove_requested_at = int(now)
            effective = asset.dns_effective_at()
            self._log(key, "drain_requested", f"effective_at={effective}")
            return {"outcome": "drain_requested", "effective_at": effective}

    def dns_wait_seconds(self, asset_id: str, now: int) -> int:
        asset = self.assets[asset_id]
        effective = asset.dns_effective_at()
        if effective is None:
            return 0
        return max(0, int(effective) - int(now))

    def disable_alert(self, asset_id: str) -> Dict[str, str]:
        key = f"{asset_id}:disable_alert"
        with self._lock:
            self._maybe_fail(key)
            asset = self.assets[asset_id]
            asset.enabled = False
            self._log(key, "disabled")
            return {"outcome": "disabled"}

    def revoke_credential(self, asset_id: str) -> Dict[str, Any]:
        key = f"{asset_id}:revoke_credential"
        with self._lock:
            self._maybe_fail(key)
            asset = self.assets[asset_id]
            asset.revoked = True
            if asset_id in self.force_accessible_after_revoke:
                # 模拟吊销传播失败 / 权限系统仍放行。
                self._log(key, "revoke_ineffective", "readback_accessible=true")
                return {"outcome": "revoke_ineffective", "accessible": True}
            asset.accessible = False
            self._log(key, "revoked", "readback_accessible=false")
            return {"outcome": "revoked", "accessible": False}

    def delete_asset(self, asset_id: str, action_type: str) -> Dict[str, str]:
        key = f"{asset_id}:{action_type}"
        with self._lock:
            self._maybe_fail(key)
            if asset_id in self.tombstones:
                self._log(key, "already_deleted")
                return {"outcome": "already_deleted"}
            self.tombstones.add(asset_id)
            self.delete_performed[asset_id] += 1
            asset = self.assets.get(asset_id)
            if asset is not None:
                asset.deleted = True
                asset.active = False
            self._log(key, "deleted", action_type)
            return {"outcome": "deleted", "action_type": action_type}

    # ------------------------------------------------------------------
    # 观测辅助
    # ------------------------------------------------------------------

    def deleted_ids(self) -> Set[str]:
        with self._lock:
            return set(self.tombstones)

    def credential_accessible_ids(self) -> List[str]:
        with self._lock:
            return [
                aid for aid, asset in self.assets.items()
                if asset.kind == AssetKind.CREDENTIAL and asset.accessible
                and aid not in self.tombstones
            ]

    def assert_no_double_delete(self) -> None:
        doubles = {aid: count for aid, count in self.delete_performed.items() if count > 1}
        if doubles:
            raise AssertionError(f"资产被实际删除多次: {doubles}")
