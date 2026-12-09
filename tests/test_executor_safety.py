import unittest

from decommission_validator import (
    ApprovalGate,
    FakeClock,
    FakeWaiter,
    Ledger,
    MaintenanceWindow,
    SimulatedBackend,
    Verifier,
    Executor,
    issue_approval,
    plan_scenario,
)
from tests.helpers import World, clean_world, fresh_tmp


def build_executor(world, tmp_path=None, workers=4, inject=None):
    scenario = world.scenario()
    plan, _, _ = plan_scenario(scenario)
    approval = issue_approval(plan, approver="test")
    grant = ApprovalGate().validate(
        approval, plan, now=scenario.now,
        current_epoch=scenario.active_incident_epoch(),
    )
    backend = SimulatedBackend(scenario)
    if inject:
        inject(backend)
    if tmp_path is not None:
        ledger = Ledger.open_or_create(tmp_path, plan.fingerprint, set(plan.action_asset_scope()))
    else:
        ledger = Ledger(fingerprint=plan.fingerprint, scope=set(plan.action_asset_scope()))
    clock = FakeClock(scenario.now)
    window = MaintenanceWindow(10_000_000)
    executor = Executor(
        plan=plan, grant=grant, backend=backend, ledger=ledger,
        clock=clock, window=window, waiter=FakeWaiter(clock),
        workers=workers, max_attempts=2,
    )
    return scenario, plan, grant, backend, ledger, clock, executor


class ExecutorHappyPathTests(unittest.TestCase):
    def test_clean_world_all_actions_succeed_and_invariants_hold(self):
        world = clean_world()
        scenario, plan, grant, backend, ledger, clock, executor = build_executor(world)
        outcome = executor.run()
        self.assertEqual(outcome.status, "completed", outcome.error)
        self.assertEqual(len(outcome.new_receipts), len(plan.actions))
        self.assertTrue(all(r.status == "done" for r in ledger.all_receipts()))

        result = Verifier(plan, backend, ledger, scope=grant.scope).verify()
        self.assertTrue(result.ok, result.violations)

        scope = set(plan.action_asset_scope())
        self.assertTrue(set(backend.delete_performed) <= scope)
        backend.assert_no_double_delete()
        # 计划内凭据全部吊销且被删除。
        self.assertEqual(backend.credential_accessible_ids(), [])
        # 延迟 DNS 的逻辑时钟已快进传播等待。
        self.assertGreater(clock.now(), scenario.now)
        # 受保护 / 保留类资产不在干净世界中：证据 ev_old 已按期删除。
        self.assertIn("ev_old", backend.tombstones)
        self.assertIn("dns1", backend.tombstones)

    def test_concurrent_many_independent_assets(self):
        world = World(policy_overrides={"max_workers": 16, "window_seconds": 10_000_000})
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        count = 600
        for i in range(count):
            eid = f"ep-{i:04d}"
            world.add(id=eid, kind="endpoint", state="running", active=True)
            world.link(eid, "svc", "serves")
        _, plan, grant, backend, ledger, _, executor = build_executor(world, workers=16)
        outcome = executor.run()
        self.assertEqual(outcome.status, "completed")
        result = Verifier(plan, backend, ledger, scope=grant.scope).verify()
        self.assertTrue(result.ok, result.violations)
        self.assertEqual(len(backend.tombstones), count + 1)
        backend.assert_no_double_delete()
        done = sum(1 for r in ledger.all_receipts() if r.status == "done")
        self.assertEqual(done, len(plan.actions))

    def test_transient_failure_is_retried(self):
        world = World()
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        world.add(id="ep1", kind="endpoint", state="running", active=True)
        world.link("ep1", "svc", "serves")

        def inject(backend):
            backend.fail_transient("ep1:stop_endpoint", times=1)

        _, plan, _, backend, ledger, _, executor = build_executor(world, workers=1, inject=inject)
        executor.run()
        receipt = ledger.receipt_for("ep1:stop_endpoint")
        self.assertIsNotNone(receipt)
        self.assertEqual(receipt.status, "done")
        self.assertEqual(receipt.attempts, 2)
        self.assertIn("ep1", backend.tombstones)

    def test_live_state_change_blocks_unsafe_action(self):
        world = clean_world()

        def inject(backend):
            # 规划后、执行前，告警在新事故中被触发（并发 / 重跑场景）。
            backend.get("alert1").firing = True

        _, plan, grant, backend, ledger, _, executor = build_executor(world, workers=1, inject=inject)
        executor.run()
        alert_disable = ledger.receipt_for("alert1:disable_alert")
        alert_delete = ledger.receipt_for("alert1:delete_alert_rule")
        self.assertEqual(alert_disable.status, "blocked")
        self.assertIn("alert_firing", alert_disable.codes)
        self.assertEqual(alert_delete.status, "blocked")
        self.assertNotIn("alert1", backend.tombstones)
        # 服务删除的实时复检同样发现活动告警而阻塞。
        svc_receipt = ledger.receipt_for("svc:delete_service")
        self.assertEqual(svc_receipt.status, "blocked")
        self.assertIn("svc", backend.assets) and self.assertNotIn("svc", backend.tombstones)
        # 无关的安全动作仍然完成。
        self.assertIn("dns1", backend.tombstones)
        self.assertIn("cred1", backend.tombstones)
        result = Verifier(plan, backend, ledger, scope=grant.scope).verify()
        self.assertTrue(result.ok, result.violations)

    def test_failed_revocation_blocks_credential_deletion_and_verifier_flags(self):
        world = World()
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        world.add(id="cred1", kind="credential", accessible=True, revoked=False)
        world.link("svc", "cred1", "uses_credential")

        def inject(backend):
            backend.force_accessible_after_revoke.add("cred1")

        _, plan, grant, backend, ledger, _, executor = build_executor(world, workers=1, inject=inject)
        executor.run()
        revoke = ledger.receipt_for("cred1:revoke_credential")
        delete = ledger.receipt_for("cred1:delete_credential")
        self.assertEqual(revoke.status, "failed")
        self.assertEqual(delete.status, "blocked")
        self.assertIn("credential_still_accessible", delete.codes)
        self.assertIn("cred1", backend.credential_accessible_ids())
        self.assertNotIn("cred1", backend.tombstones)
        result = Verifier(plan, backend, ledger, scope=grant.scope).verify()
        self.assertFalse(result.ok)
        codes = {v.code for v in result.violations}
        self.assertIn("action_failed", codes)

    def test_ledger_scope_guard_rejects_out_of_scope_claim(self):
        world = clean_world()
        _, plan, _, backend, ledger, _, _ = build_executor(world)
        from decommission_validator.ledger import LedgerScopeError
        with self.assertRaises(LedgerScopeError):
            ledger.claim("intruder:delete_asset", "intruder", "delete_asset")


if __name__ == "__main__":
    unittest.main()
