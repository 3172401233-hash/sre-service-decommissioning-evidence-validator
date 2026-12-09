import unittest

from decommission_validator import BlockCode, plan_scenario
from tests.helpers import World, NOW


def plan_of(world: World):
    scenario = world.scenario()
    plan, _, _ = plan_scenario(scenario)
    return plan


def disposition(plan, asset_id):
    return plan.decisions[asset_id].disposition


def codes(plan, asset_id):
    return {b.code for b in plan.decisions[asset_id].blockers}


def action_types(plan, asset_id):
    return [a.action_type for a in plan.decisions[asset_id].actions]


class RetentionRulesTests(unittest.TestCase):
    def test_evidence_hold_and_future_retention_protected(self):
        world = World()
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        world.add(id="ev-hold", kind="audit_evidence",
                  retention={"retain_until": NOW + 100000, "legal_hold": True})
        world.add(id="ev-future", kind="audit_evidence",
                  retention={"retain_until": NOW + 100})
        world.add(id="ev-old", kind="audit_evidence",
                  retention={"retain_until": NOW - 1})
        for eid in ("ev-hold", "ev-future", "ev-old"):
            world.link(eid, "svc", "evidence_for")
        plan = plan_of(world)
        self.assertEqual(disposition(plan, "ev-hold"), "retain")
        self.assertIn(BlockCode.LEGAL_HOLD, codes(plan, "ev-hold"))
        self.assertEqual(disposition(plan, "ev-future"), "retain")
        self.assertIn(BlockCode.RETENTION_NOT_ELAPSED, codes(plan, "ev-future"))
        self.assertEqual(disposition(plan, "ev-old"), "delete")
        self.assertIn("delete_evidence", action_types(plan, "ev-old"))
        self.assertNotIn("ev-hold", plan.action_asset_scope())

    def test_overdue_cleanup_flagged_but_still_deletable(self):
        world = World()
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        world.add(id="bk-overdue", kind="backup",
                  cleanup_deadline=NOW - 10,
                  retention={"retain_until": NOW - 100, "legal_hold": False})
        world.link("bk-overdue", "svc", "backup_of")
        plan = plan_of(world)
        decision = plan.decisions["bk-overdue"]
        self.assertEqual(decision.disposition, "delete")
        self.assertTrue(decision.overdue)
        self.assertIn(BlockCode.OVERDUE_CLEANUP, {b.code for b in decision.blockers})


class SharedReferenceTests(unittest.TestCase):
    def test_exclusive_backup_deletable(self):
        world = World()
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        world.add(id="bk1", kind="backup",
                  retention={"retain_until": NOW - 1, "legal_hold": False})
        world.link("bk1", "svc", "backup_of")
        plan = plan_of(world)
        self.assertEqual(disposition(plan, "bk1"), "delete")
        self.assertIn("delete_backup", action_types(plan, "bk1"))

    def test_shared_backup_with_active_owner_blocked_but_service_still_planned(self):
        world = World()
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        world.add(id="svc-other", kind="service", state="active", active=True)
        world.add(id="bk-shared", kind="backup", shared=True,
                  retention={"retain_until": NOW - 1, "legal_hold": False})
        world.link("bk-shared", "svc", "backup_of")
        world.link("bk-shared", "svc-other", "backup_of")
        plan = plan_of(world)
        self.assertEqual(disposition(plan, "bk-shared"), "blocked")
        blockers = plan.decisions["bk-shared"].blockers
        self.assertIn(BlockCode.SHARED_BACKUP_ACTIVE_OWNER, {b.code for b in blockers})
        self.assertIn("svc-other", blockers[0].refs)
        # 共享备份为其他在营所有者保留，不阻塞下线根服务记录的删除规划。
        self.assertEqual(disposition(plan, "svc"), "delete")
        self.assertEqual(disposition(plan, "svc-other"), "external")

    def test_shared_credential_with_external_consumer_blocked(self):
        world = World()
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        world.add(id="svc-ext", kind="service", state="active", active=True)
        world.add(id="cred-shared", kind="credential", accessible=True)
        world.link("svc", "cred-shared", "uses_credential")
        world.link("svc-ext", "cred-shared", "uses_credential")
        plan = plan_of(world)
        self.assertEqual(disposition(plan, "cred-shared"), "blocked")
        self.assertIn(BlockCode.SHARED_CREDENTIAL_ACTIVE_OWNER, codes(plan, "cred-shared"))
        self.assertNotIn("cred-shared:revoke_credential", plan.action_keys())


class JobAndCredentialOrderingTests(unittest.TestCase):
    def test_running_job_creates_stop_then_credential_revoke_order(self):
        world = World()
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        world.add(id="job1", kind="batch_job", state="running", duration=3)
        world.add(id="cred1", kind="credential", accessible=True)
        world.link("job1", "svc", "runs_for")
        world.link("job1", "cred1", "uses_credential")
        world.link("svc", "cred1", "uses_credential")
        plan = plan_of(world)
        job_actions = plan.decisions["job1"].actions
        self.assertEqual([a.action_type for a in job_actions],
                         ["stop_batch_job", "delete_batch_job"])
        self.assertEqual(job_actions[0].cost, 3)
        cred_actions = plan.decisions["cred1"].actions
        self.assertEqual([a.action_type for a in cred_actions],
                         ["revoke_credential", "delete_credential"])
        stop_stage = next(a.stage for a in plan.actions if a.key == "job1:stop_batch_job")
        revoke_stage = next(a.stage for a in plan.actions if a.key == "cred1:revoke_credential")
        self.assertLess(stop_stage, revoke_stage)

    def test_terminal_job_only_deleted(self):
        world = World()
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        world.add(id="job-done", kind="batch_job", state="succeeded")
        world.link("job-done", "svc", "runs_for")
        plan = plan_of(world)
        self.assertEqual(action_types(plan, "job-done"), ["delete_batch_job"])

    def test_protected_job_blocks_credential_and_service(self):
        world = World()
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        world.add(id="job-crit", kind="batch_job", state="running", protected=True)
        world.add(id="cred-crit", kind="credential", accessible=True)
        world.link("job-crit", "svc", "runs_for")
        world.link("job-crit", "cred-crit", "uses_credential")
        plan = plan_of(world)
        self.assertEqual(disposition(plan, "job-crit"), "blocked")
        self.assertIn(BlockCode.JOB_PROTECTED, codes(plan, "job-crit"))
        self.assertEqual(disposition(plan, "cred-crit"), "blocked")
        self.assertIn(BlockCode.DEPENDENCY_BLOCKED, codes(plan, "cred-crit"))
        self.assertEqual(disposition(plan, "svc"), "blocked")
        self.assertNotIn("svc:delete_service", plan.action_keys())


class DnsAndAlertTests(unittest.TestCase):
    def test_delayed_dns_plans_drain_await_delete_with_timing(self):
        world = World()
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        world.add(id="dns1", kind="dns_record", ttl=60, propagation_lag=120, state="resolving")
        world.link("dns1", "svc", "routes_to")
        plan = plan_of(world)
        actions = plan.decisions["dns1"].actions
        self.assertEqual([a.action_type for a in actions],
                         ["drain_dns", "await_dns_propagation", "delete_dns_record"])
        await_action = actions[1]
        self.assertEqual(await_action.cost, 180)
        self.assertEqual([a.seq for a in actions], [0, 1, 2])
        self.assertIn(BlockCode.DNS_PROPAGATION_PENDING, codes(plan, "dns1"))

    def test_firing_alert_blocks_service(self):
        world = World(incidents=[{"epoch": 1, "started_at": NOW - 1000}])
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        world.add(id="alert-fire", kind="alert_rule", enabled=True, firing=True,
                  incident_epoch=1)
        world.link("alert-fire", "svc", "monitors")
        plan = plan_of(world)
        self.assertEqual(disposition(plan, "alert-fire"), "blocked")
        self.assertIn(BlockCode.ALERT_FIRING, codes(plan, "alert-fire"))
        self.assertEqual(disposition(plan, "svc"), "blocked")

    def test_active_incident_alert_blocked_even_without_firing(self):
        world = World(incidents=[
            {"epoch": 1, "started_at": NOW - 100000},
            {"epoch": 2, "started_at": NOW - 100},
        ])
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        world.add(id="alert-inc", kind="alert_rule", enabled=True, firing=False,
                  incident_epoch=2)
        world.link("alert-inc", "svc", "monitors")
        plan = plan_of(world)
        self.assertEqual(disposition(plan, "alert-inc"), "blocked")
        self.assertIn(BlockCode.ALERT_ACTIVE_INCIDENT, codes(plan, "alert-inc"))

    def test_disabled_alert_skips_disable_step(self):
        world = World()
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        world.add(id="alert-off", kind="alert_rule", enabled=False, firing=False)
        world.link("alert-off", "svc", "monitors")
        plan = plan_of(world)
        self.assertEqual(action_types(plan, "alert-off"), ["delete_alert_rule"])


if __name__ == "__main__":
    unittest.main()
