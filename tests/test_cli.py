import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_SCENARIO = REPO_ROOT / "examples" / "decommission_scenario.json"


def run_cli(*args, timeout=180):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "decommission_validator", *args],
        cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=timeout, env=env,
    )


class CliEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="decomm-cli-"))
        self.plan = self.tmp / "plan.json"
        self.approval = self.tmp / "approval.json"
        self.state = self.tmp / "state"
        self.report1 = self.tmp / "report1.json"
        self.report2 = self.tmp / "report2.json"

    def test_plan_approve_run_rerun_stale_verify_and_generate(self):
        proc = run_cli("plan", str(EXAMPLE_SCENARIO), "--out", str(self.plan))
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        plan_data = json.loads(self.plan.read_text())
        self.assertTrue(plan_data["fingerprint"])

        proc = run_cli(
            "approve", str(self.plan), "--approver", "ci-oncall",
            "--approval-id", "apv-cli-test", "--out", str(self.approval),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        approval_data = json.loads(self.approval.read_text())
        self.assertEqual(approval_data["incident_epoch"], 2)

        proc = run_cli(
            "run", str(EXAMPLE_SCENARIO),
            "--plan", str(self.plan), "--approval", str(self.approval),
            "--state-dir", str(self.state), "--out", str(self.report1), "--json",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-2000:])
        report1 = json.loads(proc.stdout)
        self.assertEqual(report1["status"], "completed_with_blockers")
        self.assertTrue(report1["verification"]["ok"])
        self.assertEqual(report1["counts"]["deleted_assets_confirmed"], 11)
        self.assertEqual(report1["counts"]["receipt_done"], 20)

        # 重复执行：幂等、不扩大范围。
        proc = run_cli(
            "run", str(EXAMPLE_SCENARIO),
            "--plan", str(self.plan), "--approval", str(self.approval),
            "--state-dir", str(self.state), "--out", str(self.report2), "--json",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-2000:])
        report2 = json.loads(proc.stdout)
        self.assertTrue(report2["rerun"])
        self.assertEqual(report2["counts"]["new_receipts_this_run"], 0)
        self.assertEqual(report2["counts"]["deleted_assets_confirmed"], 11)
        self.assertTrue(report2["verification"]["ok"])

        # 旧纪元审批在第二场事故后被拒绝，退出码 3 且无状态写入。
        stale = self.tmp / "stale.json"
        proc = run_cli(
            "approve", str(self.plan), "--approver", "old",
            "--incident-epoch", "1", "--out", str(stale),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        stale_state = self.tmp / "state-stale"
        proc = run_cli(
            "run", str(EXAMPLE_SCENARIO),
            "--plan", str(self.plan), "--approval", str(stale),
            "--state-dir", str(stale_state), "--json",
        )
        self.assertEqual(proc.returncode, 3, proc.stdout[-1000:])
        stale_report = json.loads(proc.stdout)
        self.assertEqual(stale_report["status"], "approval_rejected")
        self.assertEqual(stale_report["blockers"][0]["code"], "incident_epoch_mismatch")
        self.assertFalse((stale_state / "ledger.json").exists())
        self.assertFalse((stale_state / "backend.json").exists())

        # 独立校验命令。
        proc = run_cli(
            "verify", str(EXAMPLE_SCENARIO),
            "--plan", str(self.plan), "--state-dir", str(self.state), "--json",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-2000:])
        verify_report = json.loads(proc.stdout)
        self.assertTrue(verify_report["verification"]["ok"])

        # 规模生成器 CLI。
        big = self.tmp / "small-generated.json"
        proc = run_cli(
            "generate", "--out", str(big),
            "--endpoints", "100", "--jobs", "50", "--dns", "10",
            "--alerts", "10", "--backups", "10", "--credentials", "10",
            "--evidence", "10", "--held", "2", "--workers", "4",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        generated = json.loads(big.read_text())
        self.assertGreaterEqual(len(generated["assets"]), 180)

    def test_dry_run_does_not_create_state(self):
        proc = run_cli(
            "run", str(EXAMPLE_SCENARIO),
            "--plan", str(REPO_ROOT / "examples" / "plan.json"),
            "--state-dir", str(self.tmp / "dry-state"), "--dry-run",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-1000:])
        self.assertFalse((self.tmp / "dry-state").exists())


if __name__ == "__main__":
    unittest.main()
