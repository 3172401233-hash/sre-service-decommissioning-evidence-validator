# AGENTS.md

This repo is `sre-service-decommissioning-evidence-validator`: an offline,
stdlib-only Python system for validating service decommission cleanup across
DNS, alerts, shared backups, credentials, running batch jobs, and audit
evidence. It never touches real cloud/DNS/IAM systems; `SimulatedBackend`
and `ScenarioInventorySource` are the injectable world.

## Commands

- Run the full suite (unittest, no third-party deps): `python -m unittest`
  (or `python3 -m unittest discover -s tests -v`).
- Opt-in 20k-asset scale test: `DECOMM_FULL_SCALE=1 python -m unittest tests.test_scale`.
- CLI smoke:
  - `python -m decommission_validator plan examples/decommission_scenario.json --out /tmp/plan.json`
  - `python -m decommission_validator approve /tmp/plan.json --approver ci --out /tmp/approval.json`
  - `python -m decommission_validator run examples/decommission_scenario.json --plan /tmp/plan.json --approval /tmp/approval.json --state-dir /tmp/state --json`

## Architecture invariants (do not weaken)

- Deletion scope is frozen by `Plan.fingerprint` over actions + scope; the
  approval (`ApprovalGate`) is bound to fingerprint AND incident epoch. A new
  incident epoch must reject old approvals (`incident_epoch_mismatch`).
- Repeated runs resume via `Ledger` receipts in `state-dir/ledger.json`;
  never add actions for assets outside the frozen scope. Newly discovered
  assets are reported as `newly_discovered_out_of_scope`, never acted on.
- Unsafe objects get explicit `blocked` decisions with stable `BlockCode`
  strings; the executor re-checks preconditions against live backend state.
- Evidence with `legal_hold` or `retain_until > now` is `retain` and can
  never enter the action set; the `Verifier` re-checks deletion timestamps.
- Credentials must be revoked and read back `accessible=false` before the
  credential record is deleted; failed revocation is a verification violation.
- Discovery is bounded BFS over indexed edges through `QueryGateway` with a
  `QueryBudget`; quota exhaustion yields an incomplete plan with zero actions,
  never a full scan or silent partial deletion.
- Keep the package Python 3.8-compatible (typing imports, `from __future__
  import annotations`); do not add third-party dependencies.

## Layout

- `decommission_validator/` — model, planning, approval, ledger, backend,
  executor, verifier, runner, CLI, scale generator.
- `tests/` — unittest suite; `tests/helpers.py` has the `World` builder.
- `examples/decommission_scenario.json` — rich hazard scenario;
  `examples/plan.json` and `examples/approval.json` are generated artifacts
  whose fingerprint must match regenerated output (covered by
  `tests/test_example_artifacts.py`). Regenerate them with the CLI after any
  planner/fingerprint change.
