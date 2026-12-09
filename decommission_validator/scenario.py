"""场景文件加载与引用完整性校验。

场景是一个 JSON 对象，描述某一次下线推演的世界：资产、引用边、
事故纪元时间线、策略预算与（可选的）内嵌审批。工具本身不连接
任何外部系统。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from .model import Asset, Edge, Incident, Policy, AssetKind, Relation


class ScenarioFormatError(ValueError):
    """场景 JSON 结构或引用不合法。"""


class Scenario:
    def __init__(
        self,
        name: str,
        now: int,
        policy: Policy,
        incidents: List[Incident],
        seeds: List[str],
        assets: Dict[str, Asset],
        edges: List[Edge],
        raw: Dict[str, Any],
    ):
        self.name = name
        self.now = int(now)
        self.policy = policy
        self.incidents = sorted(incidents, key=lambda item: (item.started_at, item.epoch))
        self.seeds = list(seeds)
        self.assets = assets
        self.edges = edges
        self.raw = raw

    def active_incident_epoch(self, at: Optional[int] = None) -> int:
        """返回 ``at`` 时刻已开始的最高事故纪元；无事故时为 0。"""
        moment = self.now if at is None else int(at)
        epoch = 0
        for incident in self.incidents:
            if incident.started_at <= moment and incident.epoch > epoch:
                epoch = incident.epoch
        return epoch

    def incident_by_epoch(self, epoch: int) -> Optional[Incident]:
        for incident in self.incidents:
            if incident.epoch == epoch:
                return incident
        return None


def parse_scenario(data: Dict[str, Any]) -> Scenario:
    if not isinstance(data, dict):
        raise ScenarioFormatError("场景顶层必须是 JSON 对象")

    now = data.get("now")
    if now is None:
        raise ScenarioFormatError("缺少必填字段 now（逻辑当前时间戳，整数秒）")
    try:
        now = int(now)
    except (TypeError, ValueError) as exc:
        raise ScenarioFormatError(f"now 必须是整数秒: {now!r}") from exc

    name = str(data.get("name", "unnamed-scenario"))
    policy = Policy.from_dict(data.get("policy"))

    incidents: List[Incident] = []
    seen_epochs = set()
    for item in data.get("incidents", []) or []:
        incident = Incident.from_dict(item)
        if incident.epoch in seen_epochs:
            raise ScenarioFormatError(f"事故纪元重复: epoch={incident.epoch}")
        seen_epochs.add(incident.epoch)
        incidents.append(incident)

    raw_assets = data.get("assets")
    if not isinstance(raw_assets, list) or not raw_assets:
        raise ScenarioFormatError("assets 必须是非空数组")

    assets: Dict[str, Asset] = {}
    for index, item in enumerate(raw_assets):
        if not isinstance(item, dict) or "id" not in item or "kind" not in item:
            raise ScenarioFormatError(f"assets[{index}] 必须包含 id 与 kind")
        asset_id = str(item["id"])
        if asset_id in assets:
            raise ScenarioFormatError(f"资产 id 重复: {asset_id}")
        kind = str(item["kind"])
        if kind not in AssetKind.ALL:
            raise ScenarioFormatError(
                f"资产 {asset_id} 的 kind 未知: {kind}（允许: {', '.join(AssetKind.ALL)}）"
            )
        assets[asset_id] = Asset.from_dict(item)

    seeds = [str(s) for s in (data.get("decommission_services") or [])]
    if not seeds:
        raise ScenarioFormatError("缺少 decommission_services（下线根服务 id 列表）")
    for seed in seeds:
        if seed not in assets:
            raise ScenarioFormatError(f"decommission_services 引用了不存在的资产: {seed}")
        if assets[seed].kind != AssetKind.SERVICE:
            raise ScenarioFormatError(f"下线根 {seed} 的 kind 必须是 service")

    raw_edges = data.get("edges", []) or []
    if not isinstance(raw_edges, list):
        raise ScenarioFormatError("edges 必须是数组")
    edges: List[Edge] = []
    edge_keys = set()
    for index, item in enumerate(raw_edges):
        if not isinstance(item, dict):
            raise ScenarioFormatError(f"edges[{index}] 必须是对象")
        try:
            edge = Edge.from_dict(item)
        except KeyError as exc:
            raise ScenarioFormatError(f"edges[{index}] 缺少端点字段: {exc}") from exc
        if edge.relation not in Relation.ALL:
            raise ScenarioFormatError(
                f"边 {edge.key} 的 relation 未知: {edge.relation}"
            )
        if edge.src not in assets:
            raise ScenarioFormatError(f"边 {edge.key} 的起点资产不存在: {edge.src}")
        if edge.dst not in assets:
            raise ScenarioFormatError(f"边 {edge.key} 的终点资产不存在: {edge.dst}")
        if edge.key in edge_keys:
            continue
        edge_keys.add(edge.key)
        edges.append(edge)

    return Scenario(
        name=name,
        now=now,
        policy=policy,
        incidents=incidents,
        seeds=seeds,
        assets=assets,
        edges=edges,
        raw=data,
    )


def load_scenario(path: str | Path) -> Scenario:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ScenarioFormatError(f"无法读取场景文件 {path}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScenarioFormatError(f"场景文件不是合法 JSON: {path}: {exc}") from exc
    scenario = parse_scenario(data)
    scenario.raw["_source_path"] = str(path)
    return scenario
