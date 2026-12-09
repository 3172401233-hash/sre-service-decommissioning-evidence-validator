"""大规模场景生成器（测试与 CLI ``generate`` 共用）。

生成的是确定性的离线世界：一个下线根服务 + 大量端点 / 批任务 /
DNS / 告警 / 备份 / 凭据 / 证据与引用边，覆盖全部判定规则，
且默认拓扑是“可以被安全清理干净”的，便于规模与幂等测试。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict


def generate_scenario_dict(
    *,
    now: int = 1_800_000_000,
    n_endpoints: int = 16000,
    n_jobs: int = 2000,
    n_dns: int = 500,
    n_alerts: int = 500,
    n_backups: int = 500,
    n_credentials: int = 500,
    n_evidence_eligible: int = 500,
    n_evidence_held: int = 10,
    incident_epoch: int = 1,
    window_seconds: int = 10**9,
    query_quota: int = 5000,
    page_size: int = 200,
    workers: int = 16,
    memory_budget_mb: int = 512,
    shared_backups: bool = False,
    stale_incident: bool = False,
) -> Dict[str, Any]:
    assets = []
    edges = []

    assets.append({
        "id": "svc-decom", "kind": "service", "name": "large-decommissioned-service",
        "state": "decommissioning", "active": True, "decommissioning": True,
        "decommissioned_at": now - 86400, "owner_team": "sre",
        "cleanup_deadline": now + 86400 * 7,
    })

    for i in range(n_endpoints):
        aid = f"ep-{i:06d}"
        assets.append({
            "id": aid, "kind": "endpoint", "name": f"endpoint-{i}",
            "state": "running", "active": True,
        })
        edges.append({"from": aid, "to": "svc-decom", "relation": "serves"})

    credential_ids = [f"cred-job-{k:04d}" for k in range(n_credentials)]
    for k, cid in enumerate(credential_ids):
        assets.append({
            "id": cid, "kind": "credential", "name": f"job-credential-{k}",
            "credential_type": "service_account_token", "accessible": True, "revoked": False,
        })

    for i in range(n_jobs):
        jid = f"job-{i:06d}"
        cid = credential_ids[i % max(1, n_credentials)]
        assets.append({
            "id": jid, "kind": "batch_job", "name": f"batch-job-{i}",
            "state": "running", "protected": False, "duration": 1,
        })
        edges.append({"from": jid, "to": "svc-decom", "relation": "runs_for"})
        edges.append({"from": jid, "to": cid, "relation": "uses_credential"})

    for i in range(n_dns):
        did = f"dns-{i:04d}"
        assets.append({
            "id": did, "kind": "dns_record", "name": f"dns-{i}",
            "fqdn": f"svc{i}.example.internal", "ttl": 10, "propagation_lag": 0,
            "state": "resolving",
        })
        edges.append({"from": did, "to": "svc-decom", "relation": "routes_to"})

    for i in range(n_alerts):
        aid = f"alert-{i:04d}"
        assets.append({
            "id": aid, "kind": "alert_rule", "name": f"alert-{i}",
            "enabled": True, "firing": False, "severity": "warning",
        })
        edges.append({"from": aid, "to": "svc-decom", "relation": "monitors"})

    for i in range(n_backups):
        bid = f"bk-{i:04d}"
        asset: Dict[str, Any] = {
            "id": bid, "kind": "backup", "name": f"backup-{i}",
            "retention": {"retain_until": now - 1000, "legal_hold": False, "evidence": True},
        }
        if shared_backups and i % 100 == 0:
            external = f"svc-shared-owner-{i}"
            assets.append({
                "id": external, "kind": "service", "name": f"active-owner-{i}",
                "state": "active", "active": True, "decommissioning": False,
            })
            asset["shared"] = True
            edges.append({"from": bid, "to": external, "relation": "backup_of"})
        assets.append(asset)
        edges.append({"from": bid, "to": "svc-decom", "relation": "backup_of"})

    for i in range(n_evidence_eligible):
        eid = f"ev-old-{i:04d}"
        assets.append({
            "id": eid, "kind": "audit_evidence", "name": f"audit-evidence-old-{i}",
            "retention": {"retain_until": now - 10000, "legal_hold": False, "evidence": True},
        })
        edges.append({"from": eid, "to": "svc-decom", "relation": "evidence_for"})

    for i in range(n_evidence_held):
        eid = f"ev-hold-{i:03d}"
        assets.append({
            "id": eid, "kind": "audit_evidence", "name": f"audit-evidence-hold-{i}",
            "retention": {"retain_until": now + 86400 * 30, "legal_hold": True, "evidence": True},
        })
        edges.append({"from": eid, "to": "svc-decom", "relation": "evidence_for"})

    incidents = [{"epoch": 1, "started_at": now - 100000, "title": "first incident"}]
    active_epoch = 1
    if stale_incident:
        incidents.append({"epoch": 2, "started_at": now - 100, "title": "second incident"})
        active_epoch = 2

    return {
        "schema_version": 1,
        "name": "generated-large-scale",
        "now": now,
        "policy": {
            "rule_version": "decomm-evidence-rules-v1",
            "query_quota": query_quota,
            "page_size": page_size,
            "batch_size": 100,
            "max_workers": workers,
            "window_seconds": window_seconds,
            "memory_budget_mb": memory_budget_mb,
            "max_attempts": 2,
        },
        "incidents": incidents,
        "decommission_services": ["svc-decom"],
        "assets": assets,
        "edges": edges,
        "_generated_active_epoch": active_epoch,
    }


def write_generated_scenario(path: str | Path, **kwargs: Any) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(generate_scenario_dict(**kwargs), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return path
