import unittest

from decommission_validator import (
    ApprovalError,
    ApprovalGate,
    ApprovalRegistry,
    execute_plan,
    issue_approval,
    plan_scenario,
)
from tests.helpers import World, clean_world, fresh_tmp, NOW


class ApprovalGateTests(unittest.TestCase):
    def setUp(self):
        self.world = clean_world()
        self.scenario = self.world.scenario()
        self.plan, _, _ = plan_scenario(self.scenario)
        self.gate = ApprovalGate()

    def test_happy_approval_passes(self):
        approval = issue_approval(self.plan, approver="oncall")
        grant = self.gate.validate(approval, self.plan, now=self.scenario.now,
                                   current_epoch=self.scenario.active_incident_epoch())
        self.assertEqual(grant.fingerprint, self.plan.fingerprint)
        self.assertEqual(grant.scope, frozenset(self.plan.action_asset_scope()))

    def test_missing_approval_rejected(self):
        with self.assertRaises(ApprovalError) as ctx:
            self.gate.validate(None, self.plan, now=NOW, current_epoch=1)
        self.assertEqual(ctx.exception.code, "approval_not_found")

    def test_expired_approval_rejected(self):
        approval = issue_approval(self.plan, approver="a", expires_at=NOW - 1)
        with self.assertRaises(ApprovalError) as ctx:
            self.gate.validate(approval, self.plan, now=NOW, current_epoch=1)
        self.assertEqual(ctx.exception.code, "approval_expired")

    def test_revoked_approval_rejected(self):
        approval = issue_approval(self.plan, approver="a")
        approval.status = "revoked"
        with self.assertRaises(ApprovalError) as ctx:
            self.gate.validate(approval, self.plan, now=NOW, current_epoch=1)
        self.assertEqual(ctx.exception.code, "approval_revoked")

    def test_fingerprint_tamper_rejected(self):
        approval = issue_approval(self.plan, approver="a")
        self.plan.fingerprint = "tampered-fingerprint"
        with self.assertRaises(ApprovalError) as ctx:
            self.gate.validate(approval, self.plan, now=NOW, current_epoch=1)
        self.assertEqual(ctx.exception.code, "plan_fingerprint_mismatch")

    def test_scope_tamper_rejected(self):
        approval = issue_approval(self.plan, approver="a")
        approval.scope_asset_ids = ["svc", "totally-new-asset"]
        with self.assertRaises(ApprovalError) as ctx:
            self.gate.validate(approval, self.plan, now=NOW, current_epoch=1)
        self.assertEqual(ctx.exception.code, "approval_scope_mismatch")

    def test_duplicate_registration_is_idempotent(self):
        approval = issue_approval(self.plan, approver="a", approval_id="apv-dup-1")
        registry = ApprovalRegistry([approval])
        again = registry.register(approval)
        self.assertIs(again, registry.get("apv-dup-1"))

    def test_conflicting_duplicate_id_rejected(self):
        approval = issue_approval(self.plan, approver="a", approval_id="apv-dup-2")
        registry = ApprovalRegistry()
        registry.register(approval)
        conflicting = issue_approval(self.plan, approver="b", approval_id="apv-dup-2")
        with self.assertRaises(ApprovalError) as ctx:
            registry.register(conflicting)
        self.assertEqual(ctx.exception.code, "duplicate_approval_conflict")


class StaleIncidentApprovalTests(unittest.TestCase):
    def test_old_approval_cannot_be_reused_after_second_incident(self):
        tmp = fresh_tmp()
        world = World(now=NOW, incidents=[
            {"epoch": 1, "started_at": NOW - 100000, "title": "first incident"},
            {"epoch": 2, "started_at": NOW + 500, "title": "second incident"},
        ])
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        world.add(id="ep1", kind="endpoint", state="running", active=True)
        world.link("ep1", "svc", "serves")

        sc1 = world.scenario(now=NOW)
        plan1, _, _ = plan_scenario(sc1)
        self.assertEqual(plan1.active_incident_epoch, 1)
        approval_epoch1 = issue_approval(plan1, approver="first-oncall",
                                         approval_id="apv-epoch1")

        report1 = execute_plan(sc1, plan1, approval_epoch1, state_dir=str(tmp), workers=2)
        self.assertEqual(report1.status, "completed", report1.error)
        self.assertTrue(report1.verification["ok"])

        # 另一场事故发生后，用同一份旧审批重跑同一 state 目录。
        sc2 = world.scenario(now=NOW + 10000)
        self.assertEqual(sc2.active_incident_epoch(), 2)
        report2 = execute_plan(sc2, plan1, approval_epoch1, state_dir=str(tmp))
        self.assertEqual(report2.status, "approval_rejected")
        self.assertEqual(report2.exit_code(), 3)
        self.assertEqual(report2.blockers[0]["code"], "incident_epoch_mismatch")
        # 拒绝发生在任何写入之前：state 目录里只有第一次运行的产物。
        import json
        ledger = json.loads((tmp / "ledger.json").read_text())
        self.assertTrue(all(r["status"] == "done" for r in ledger["receipts"].values()))

        # 针对新事故纪元重新审批同一冻结计划后，可以续做且不扩大范围。
        approval_epoch2 = issue_approval(
            plan1, approver="second-oncall", incident_epoch=2,
            issued_at=NOW + 10000, approval_id="apv-epoch2",
        )
        report3 = execute_plan(sc2, plan1, approval_epoch2, state_dir=str(tmp))
        self.assertEqual(report3.status, "completed", report3.error)
        self.assertTrue(report3.verification["ok"])
        self.assertEqual(report3.counts["new_receipts_this_run"], 0)


if __name__ == "__main__":
    unittest.main()
