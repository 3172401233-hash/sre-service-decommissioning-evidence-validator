import json
import unittest

from decommission_validator import execute_plan, issue_approval, plan_scenario
from tests.helpers import World, clean_world, fresh_tmp


class IdempotencyTests(unittest.TestCase):
    def test_repeated_run_does_not_expand_scope(self):
        tmp = fresh_tmp()
        world = clean_world()
        scenario = world.scenario()
        plan, _, _ = plan_scenario(scenario)
        approval = issue_approval(plan, approver="test")

        report1 = execute_plan(scenario, plan, approval, state_dir=str(tmp), workers=4)
        self.assertEqual(report1.status, "completed", report1.error)
        deleted_after_first = dict(
            json.loads((tmp / "backend.json").read_text())["delete_performed"]
        )
        self.assertEqual(sum(deleted_after_first.values()), len(deleted_after_first))

        report2 = execute_plan(scenario, plan, approval, state_dir=str(tmp), workers=4)
        self.assertTrue(report2.rerun)
        self.assertEqual(report2.counts["new_receipts_this_run"], 0)
        self.assertEqual(report2.status, "completed")
        self.assertTrue(report2.verification["ok"])

        snapshot2 = json.loads((tmp / "backend.json").read_text())
        self.assertEqual(snapshot2["delete_performed"], deleted_after_first)
        ledger = json.loads((tmp / "ledger.json").read_text())
        self.assertEqual(ledger["fingerprint"], plan.fingerprint)
        # 每个动作键只有一份回执且全部 done。
        self.assertEqual(len(ledger["receipts"]), len(plan.actions))
        self.assertTrue(all(r["status"] == "done" for r in ledger["receipts"].values()))

    def test_new_asset_appearing_in_later_world_is_not_actioned(self):
        tmp = fresh_tmp()
        world = clean_world()
        scenario_a = world.scenario()
        plan_a, _, _ = plan_scenario(scenario_a)
        approval_a = issue_approval(plan_a, approver="test")
        report_a = execute_plan(scenario_a, plan_a, approval_a, state_dir=str(tmp))
        self.assertTrue(report_a.verification["ok"])
        scope_a = set(plan_a.action_asset_scope())

        # 第二次运行时世界里多了一个计划生成后才发现的新凭据。
        world.add(id="cred-new-late", kind="credential", accessible=True)
        world.link("svc", "cred-new-late", "uses_credential")
        scenario_b = world.scenario()
        report_b = execute_plan(scenario_b, plan_a, approval_a, state_dir=str(tmp))
        self.assertEqual(report_b.status, "completed")
        self.assertIn("cred-new-late", report_b.newly_discovered_out_of_scope)
        self.assertEqual(report_b.counts["new_receipts_this_run"], 0)
        self.assertTrue(report_b.verification["ok"])

        backend_snapshot = json.loads((tmp / "backend.json").read_text())
        self.assertNotIn("cred-new-late", backend_snapshot["tombstones"])
        self.assertNotIn("cred-new-late", backend_snapshot["delete_performed"])
        self.assertTrue(set(backend_snapshot["delete_performed"]) <= scope_a)
        self.assertEqual(backend_snapshot["assets"]["cred-new-late"]["accessible"], True)

    def test_ledger_fingerprint_mismatch_rejected(self):
        tmp = fresh_tmp()
        world = clean_world()
        scenario = world.scenario()
        plan1, _, _ = plan_scenario(scenario)
        approval1 = issue_approval(plan1, approver="test")
        execute_plan(scenario, plan1, approval1, state_dir=str(tmp))

        other = World()
        other.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        other.add(id="ep-other", kind="endpoint", state="running")
        other.link("ep-other", "svc", "serves")
        scenario2 = other.scenario()
        plan2, _, _ = plan_scenario(scenario2)
        approval2 = issue_approval(plan2, approver="test")
        from decommission_validator.ledger import LedgerScopeError
        with self.assertRaises(LedgerScopeError):
            execute_plan(scenario2, plan2, approval2, state_dir=str(tmp))


class MaintenanceWindowResumeTests(unittest.TestCase):
    def test_window_budget_slices_work_across_reruns(self):
        tmp = fresh_tmp()
        world = World(policy_overrides={"window_seconds": 5, "max_workers": 1})
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        job_count = 12
        for i in range(job_count):
            jid = f"job-{i:02d}"
            world.add(id=jid, kind="batch_job", state="running", duration=1)
            world.link(jid, "svc", "runs_for")
        scenario = world.scenario()
        plan, _, _ = plan_scenario(scenario)
        approval = issue_approval(plan, approver="test")

        statuses = []
        reports = []
        for _ in range(12):
            report = execute_plan(
                scenario, plan, approval, state_dir=str(tmp),
                workers=1, window_seconds=5,
            )
            statuses.append(report.status)
            reports.append(report)
            self.assertLessEqual(report.budget["window_used_seconds"], 5)
            if report.status != "window_exhausted":
                break

        self.assertIn("window_exhausted", statuses)
        final = reports[-1]
        self.assertEqual(final.status, "completed", final.error)
        self.assertTrue(final.verification["ok"], final.verification["violations"])
        self.assertEqual(final.counts["deleted_assets_confirmed"], job_count + 1)
        snapshot = json.loads((tmp / "backend.json").read_text())
        for i in range(job_count):
            self.assertEqual(snapshot["delete_performed"].get(f"job-{i:02d}"), 1)
        self.assertEqual(snapshot["delete_performed"].get("svc"), 1)
        # 每次重跑都在同一冻结作用域内。
        self.assertTrue(set(snapshot["delete_performed"]) <= set(plan.action_asset_scope()))


if __name__ == "__main__":
    unittest.main()
