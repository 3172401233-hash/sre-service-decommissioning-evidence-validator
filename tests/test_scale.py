import os
import time
import unittest

from decommission_validator import execute_plan, issue_approval, parse_scenario, plan_scenario
from decommission_validator.generate import generate_scenario_dict
from tests.helpers import fresh_tmp


class ScaleTests(unittest.TestCase):
    def test_medium_scale_within_query_memory_and_time_budgets(self):
        data = generate_scenario_dict(
            now=1_800_000_000,
            n_endpoints=4000,
            n_jobs=500,
            n_dns=100,
            n_alerts=100,
            n_backups=100,
            n_credentials=100,
            n_evidence_eligible=100,
            n_evidence_held=5,
            query_quota=5000,
            page_size=200,
            workers=16,
            memory_budget_mb=512,
            window_seconds=10**9,
        )
        self.assertGreaterEqual(len(data["assets"]), 4500)
        scenario = parse_scenario(data)
        started = time.monotonic()
        plan, discovery, graph = plan_scenario(scenario)
        plan_time = time.monotonic() - started
        self.assertTrue(discovery.complete)
        # 有界索引遍历：查询次数远低于“每资产一次”的量级，更不需要全量重扫。
        self.assertLess(discovery.queries_used, 400)
        self.assertLess(plan_time, 30)
        self.assertEqual(graph.node_count(), len(data["assets"]))

        approval = issue_approval(plan, approver="scale-test")
        tmp = fresh_tmp()
        started = time.monotonic()
        report = execute_plan(
            scenario, plan, approval, state_dir=str(tmp),
            workers=16, memory_budget_mb=512, window_seconds=10**9,
        )
        elapsed = time.monotonic() - started
        self.assertEqual(report.status, "completed", report.error)
        self.assertTrue(report.verification["ok"], report.verification["violations"])
        self.assertEqual(report.counts["receipt_done"], len(plan.actions))
        # 5 个法律保全证据保留，其余资产全部恰好删除一次。
        self.assertEqual(
            report.counts["deleted_assets_confirmed"],
            len(data["assets"]) - 5,
        )
        self.assertLess(report.budget["memory_peak_mb"], 256)
        self.assertLess(elapsed, 90)

    @unittest.skipUnless(
        os.environ.get("DECOMM_FULL_SCALE") == "1",
        "设置 DECOMM_FULL_SCALE=1 运行 2 万资产全量压测",
    )
    def test_full_scale_20k_assets(self):
        data = generate_scenario_dict()
        scenario = parse_scenario(data)
        plan, discovery, _ = plan_scenario(scenario)
        self.assertTrue(discovery.complete)
        self.assertLess(discovery.queries_used, 1500)
        approval = issue_approval(plan, approver="full-scale")
        report = execute_plan(
            scenario, plan, approval, state_dir=str(fresh_tmp()),
            workers=16, memory_budget_mb=1024, window_seconds=10**9,
        )
        self.assertEqual(report.status, "completed", report.error)
        self.assertTrue(report.verification["ok"], report.verification["violations"])
        self.assertEqual(report.counts["deleted_assets_confirmed"], 20501)
        self.assertLess(report.budget["memory_peak_mb"], 400)


if __name__ == "__main__":
    unittest.main()
