import unittest

from decommission_validator import (
    Approval,
    ApprovalGate,
    Plan,
    execute_plan,
    load_scenario,
    plan_scenario,
)
from tests.helpers import fresh_tmp
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = REPO_ROOT / "examples" / "decommission_scenario.json"
PLAN_FILE = REPO_ROOT / "examples" / "plan.json"
APPROVAL_FILE = REPO_ROOT / "examples" / "approval.json"


class ExampleArtifactTests(unittest.TestCase):
    def test_committed_plan_matches_regenerated_fingerprint(self):
        scenario = load_scenario(EXAMPLE)
        regenerated, _, _ = plan_scenario(scenario)
        committed = Plan.from_dict(__import__("json").loads(PLAN_FILE.read_text(encoding="utf-8")))
        self.assertEqual(committed.fingerprint, regenerated.fingerprint)
        self.assertEqual(committed.plan_id, regenerated.plan_id)

    def test_committed_approval_validates_against_committed_plan(self):
        import json

        scenario = load_scenario(EXAMPLE)
        plan = Plan.from_dict(json.loads(PLAN_FILE.read_text(encoding="utf-8")))
        approval = Approval.from_dict(json.loads(APPROVAL_FILE.read_text(encoding="utf-8")))
        grant = ApprovalGate().validate(
            approval, plan, now=scenario.now,
            current_epoch=scenario.active_incident_epoch(),
        )
        self.assertEqual(grant.incident_epoch, 2)
        self.assertEqual(len(grant.scope), 11)

    def test_example_covers_every_named_hazard(self):
        scenario = load_scenario(EXAMPLE)
        kinds = {asset.kind for asset in scenario.assets.values()}
        for required in (
            "dns_record", "alert_rule", "backup", "credential",
            "batch_job", "audit_evidence",
        ):
            self.assertIn(required, kinds, f"示例缺少资产类型 {required}")
        relations = {edge.relation for edge in scenario.edges}
        for required in (
            "routes_to", "monitors", "backup_of", "uses_credential",
            "queries_dns", "runs_for", "evidence_for",
        ):
            self.assertIn(required, relations)

    def test_committed_artifacts_run_safely(self):
        import json

        scenario = load_scenario(EXAMPLE)
        plan = Plan.from_dict(json.loads(PLAN_FILE.read_text(encoding="utf-8")))
        approval = Approval.from_dict(json.loads(APPROVAL_FILE.read_text(encoding="utf-8")))
        report = execute_plan(
            scenario, plan, approval, state_dir=str(fresh_tmp()), workers=4,
        )
        self.assertIn(report.status, ("completed", "completed_with_blockers"))
        self.assertTrue(report.verification["ok"], report.verification["violations"])
        self.assertEqual(report.counts["deleted_assets_confirmed"], 11)
        # 关键阻塞对象必须显式出现在报告中。
        codes = {b["code"] for b in report.blockers}
        for code in (
            "alert_firing",
            "shared_backup_active_owner",
            "shared_credential_active_owner",
            "batch_job_protected",
            "legal_hold",
        ):
            self.assertIn(code, codes)


if __name__ == "__main__":
    unittest.main()
