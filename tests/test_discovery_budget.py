import unittest

from decommission_validator import (
    DiscoveryService,
    QueryBudget,
    QueryGateway,
    ScenarioInventorySource,
    parse_scenario,
    plan_scenario,
)
from tests.helpers import World


class DiscoveryBudgetTests(unittest.TestCase):
    def _dns_world(self, count=30):
        world = World(policy_overrides={"page_size": 5, "batch_size": 3, "query_quota": 5000})
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        for i in range(count):
            did = f"dns{i:03d}"
            world.add(id=did, kind="dns_record", fqdn=f"d{i}.example.com",
                      ttl=1, propagation_lag=0, state="resolving")
            world.link(did, "svc", "routes_to")
        return world

    def test_pagination_and_batched_queries_complete(self):
        world = self._dns_world(30)
        scenario = world.scenario()
        plan, discovery, graph = plan_scenario(scenario)
        self.assertTrue(discovery.complete)
        self.assertEqual(graph.node_count(), 31)
        self.assertEqual(graph.edge_count(), 30)
        # 种子上 30 条边按 page_size=5 分页，加上批量取资产 / 边查询。
        self.assertGreaterEqual(discovery.queries_used, 20)
        self.assertLess(discovery.queries_used, 60)
        self.assertEqual(discovery.query_quota, 5000)
        # 所有 DNS 都进入计划动作。
        dns_actions = [a for a in plan.actions if a.action_type == "delete_dns_record"]
        self.assertEqual(len(dns_actions), 30)

    def test_quota_exhaustion_produces_no_actions(self):
        world = self._dns_world(30)
        scenario = world.scenario()
        plan, discovery, _ = plan_scenario(scenario, query_quota=2)
        self.assertFalse(discovery.complete)
        self.assertFalse(plan.discovery_complete)
        self.assertEqual(plan.actions, [])
        codes = {b.code for b in plan.blockers}
        self.assertIn("discovery_incomplete", codes)

    def test_traversal_is_bounded_to_closure(self):
        world = World(policy_overrides={"page_size": 50, "batch_size": 100})
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        world.add(id="dns-in-scope", kind="dns_record", state="resolving")
        world.link("dns-in-scope", "svc", "routes_to")
        # 与下线闭包完全不相连的另一个业务集群。
        world.add(id="other-svc", kind="service", state="active", active=True)
        world.add(id="other-dns", kind="dns_record", state="resolving")
        world.link("other-dns", "other-svc", "routes_to")

        scenario = world.scenario()
        source = ScenarioInventorySource(scenario)
        recorded_asset_ids = []
        original_get = source.get_assets

        def recording_get(ids):
            recorded_asset_ids.extend(ids)
            return original_get(ids)

        source.get_assets = recording_get  # type: ignore[method-assign]
        gateway = QueryGateway(source, QueryBudget(10000), batch_size=100, page_size=100)
        result = DiscoveryService(gateway).discover(["svc"])
        self.assertTrue(result.complete)
        self.assertIn("svc", result.graph.nodes)
        self.assertIn("dns-in-scope", result.graph.nodes)
        self.assertNotIn("other-svc", result.graph.nodes)
        self.assertNotIn("other-dns", result.graph.nodes)
        self.assertFalse(any(aid.startswith("other-") for aid in recorded_asset_ids))

    def test_budget_charge_rejects_over_quota(self):
        budget = QueryBudget(3)
        for _ in range(3):
            budget.charge("test")
        with self.assertRaises(Exception):
            budget.charge("test")


if __name__ == "__main__":
    unittest.main()
