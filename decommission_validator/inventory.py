"""资产引用发现层。

设计要点（对应“大量资产引用 / 查询额度 / 内存”约束）：

* 不做全量列举：只从下线根种子出发，按索引边做闭包遍历；
* 所有访问都经过 :class:`QueryGateway`：批量取资产（每批一次查询）、
  边分页（每页一次查询），查询次数计入 :class:`QueryBudget`；
* 分页响应不保留原始页，边直接汇入紧凑的 :class:`Graph`
  （id -> Asset + 邻接表），内存与闭包大小线性相关；
* 额度耗尽时返回 ``complete=False`` 与未探明前沿，规划层据此整体阻塞，
  绝不基于不完整引用图执行删除。
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Set, Tuple

from .budget import QueryBudget, QueryQuotaExhausted
from .model import Asset, Edge


@dataclass
class EdgePage:
    edges: List[Edge]
    next_token: Optional[str]


class InventorySource:
    """模拟 / 真实资产查询后端的最小协议。"""

    def get_assets(self, ids: List[str]) -> List[dict]:  # pragma: no cover - 协议
        raise NotImplementedError

    def query_edges(
        self,
        seed_ids: List[str],
        direction: str,
        relation: Optional[str],
        page_token: Optional[str],
        page_size: int,
    ) -> EdgePage:  # pragma: no cover - 协议
        raise NotImplementedError


class ScenarioInventorySource(InventorySource):
    """把场景 JSON 世界当作分页 / 批量查询 API（离线推演）。"""

    def __init__(self, scenario):
        self.scenario = scenario

    def get_assets(self, ids: List[str]) -> List[dict]:
        return [
            self.scenario.assets[asset_id].to_dict()
            for asset_id in ids
            if asset_id in self.scenario.assets
        ]

    def query_edges(
        self,
        seed_ids: List[str],
        direction: str,
        relation: Optional[str],
        page_token: Optional[str],
        page_size: int,
    ) -> EdgePage:
        seed_set = set(seed_ids)
        matched: List[Edge] = []
        for edge in self.scenario.edges:
            if relation is not None and edge.relation != relation:
                continue
            if direction == "out":
                hit = edge.src in seed_set
            elif direction == "in":
                hit = edge.dst in seed_set
            else:
                hit = edge.src in seed_set or edge.dst in seed_set
            if hit:
                matched.append(edge)
        matched.sort(key=lambda e: e.key)
        offset = int(page_token) if page_token is not None else 0
        page = matched[offset:offset + page_size]
        next_offset = offset + len(page)
        next_token = str(next_offset) if next_offset < len(matched) else None
        return EdgePage(edges=page, next_token=next_token)


class BackendInventorySource(InventorySource):
    """以可变模拟后端的当前状态作为查询源（运行期实时视图）。"""

    def __init__(self, backend):
        self.backend = backend

    def get_assets(self, ids: List[str]) -> List[dict]:
        return [
            self.backend.assets[asset_id].to_dict()
            for asset_id in ids
            if asset_id in self.backend.assets
        ]

    def query_edges(
        self,
        seed_ids: List[str],
        direction: str,
        relation: Optional[str],
        page_token: Optional[str],
        page_size: int,
    ) -> EdgePage:
        return ScenarioInventorySource(self.backend.world_view()).query_edges(
            seed_ids, direction, relation, page_token, page_size
        )


def _chunk(items: List[str], size: int) -> Iterator[List[str]]:
    for index in range(0, len(items), max(1, size)):
        yield items[index:index + size]


class QueryGateway:
    """所有资产 / 边访问的统一入口，负责批分块、分页与额度计费。"""

    def __init__(
        self,
        source: InventorySource,
        budget: QueryBudget,
        batch_size: int = 100,
        page_size: int = 200,
    ):
        self.source = source
        self.budget = budget
        self.batch_size = max(1, int(batch_size))
        self.page_size = max(1, int(page_size))

    def get_assets(self, ids: List[str]) -> List[Asset]:
        result: List[Asset] = []
        for chunk in _chunk(list(ids), self.batch_size):
            self.budget.charge("get_assets", ",".join(chunk[:5]))
            rows = self.source.get_assets(chunk)
            result.extend(Asset.from_dict(row) for row in rows)
        return result

    def iter_edges(
        self,
        seed_ids: List[str],
        direction: str = "both",
        relation: Optional[str] = None,
    ) -> Iterator[Edge]:
        for chunk in _chunk(list(seed_ids), self.batch_size):
            token: Optional[str] = None
            while True:
                self.budget.charge(
                    "query_edges",
                    f"{direction}:{relation or 'all'}:{len(chunk)}seeds",
                )
                page = self.source.query_edges(
                    chunk, direction, relation, token, self.page_size
                )
                for edge in page.edges:
                    yield edge
                if page.next_token is None:
                    break
                token = page.next_token


class Graph:
    """紧凑的有向引用图（邻接表 + 反向邻接表 + 边去重）。"""

    def __init__(self) -> None:
        self.nodes: Dict[str, Asset] = {}
        self.edges: List[Edge] = []
        self._edge_keys: Set[Tuple[str, str, str]] = set()
        self.out: Dict[str, List[Edge]] = {}
        self.inn: Dict[str, List[Edge]] = {}

    def add_asset(self, asset: Asset) -> None:
        if asset.id not in self.nodes:
            self.nodes[asset.id] = asset

    def add_edge(self, edge: Edge) -> bool:
        if edge.key in self._edge_keys:
            return False
        self._edge_keys.add(edge.key)
        self.edges.append(edge)
        self.out.setdefault(edge.src, []).append(edge)
        self.inn.setdefault(edge.dst, []).append(edge)
        return True

    def get(self, asset_id: str) -> Optional[Asset]:
        return self.nodes.get(asset_id)

    def outgoing(self, asset_id: str, relation: Optional[str] = None) -> List[Edge]:
        edges = self.out.get(asset_id, [])
        if relation is None:
            return list(edges)
        return [e for e in edges if e.relation == relation]

    def incoming(self, asset_id: str, relation: Optional[str] = None) -> List[Edge]:
        edges = self.inn.get(asset_id, [])
        if relation is None:
            return list(edges)
        return [e for e in edges if e.relation == relation]

    def neighbor_ids(self, asset_id: str, relation: Optional[str] = None) -> Set[str]:
        result: Set[str] = set()
        for edge in self.outgoing(asset_id, relation):
            result.add(edge.dst)
        for edge in self.incoming(asset_id, relation):
            result.add(edge.src)
        return result

    def edge_count(self) -> int:
        return len(self.edges)

    def node_count(self) -> int:
        return len(self.nodes)


@dataclass
class DiscoveryResult:
    graph: Graph
    complete: bool
    queries_used: int
    query_quota: int
    missing_seed_ids: List[str] = field(default_factory=list)
    pending_seed_ids: List[str] = field(default_factory=list)
    exhausted: bool = False


class DiscoveryService:
    """从种子出发的有界 BFS 闭包发现。"""

    def __init__(self, gateway: QueryGateway):
        self.gateway = gateway

    def discover(self, seed_ids: List[str]) -> DiscoveryResult:
        graph = Graph()
        visited: Set[str] = set()
        pending: Set[str] = set(seed_ids)
        missing: List[str] = []
        exhausted = False
        pending_snapshot: List[str] = []

        while pending:
            batch = sorted(pending)
            pending.clear()
            try:
                assets = self.gateway.get_assets(batch)
            except QueryQuotaExhausted:
                exhausted = True
                pending_snapshot = sorted(batch)
                break

            fetched = {asset.id for asset in assets}
            for asset in assets:
                graph.add_asset(asset)
                visited.add(asset.id)
            for seed in batch:
                if seed not in fetched:
                    missing.append(seed)
                    visited.add(seed)

            neighbors: Set[str] = set()
            try:
                for edge in self.gateway.iter_edges(batch, direction="both"):
                    graph.add_edge(edge)
                    neighbors.add(edge.src)
                    neighbors.add(edge.dst)
            except QueryQuotaExhausted:
                exhausted = True
                pending_snapshot = sorted(set(batch) | {
                    n for n in neighbors if n not in visited
                })
                break

            for neighbor in neighbors:
                if neighbor not in visited:
                    pending.add(neighbor)

        metrics = self.gateway.budget.metrics()
        complete = not exhausted and not missing
        return DiscoveryResult(
            graph=graph,
            complete=complete,
            queries_used=metrics["queries_used"],
            query_quota=metrics["query_quota"],
            missing_seed_ids=sorted(missing),
            pending_seed_ids=sorted(pending_snapshot),
            exhausted=exhausted,
        )
