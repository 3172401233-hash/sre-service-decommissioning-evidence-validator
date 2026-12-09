import unittest

from decommission_validator import Plan, ScenarioFormatError, parse_scenario
from tests.helpers import World, NOW


class ScenarioLoadingTests(unittest.TestCase):
    def test_minimal_world_parses(self):
        world = World()
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        scenario = world.scenario()
        self.assertEqual(scenario.seeds, ["svc"])
        self.assertEqual(scenario.active_incident_epoch(), 1)

    def test_missing_now_rejected(self):
        data = World().dict()
        del data["now"]
        with self.assertRaises(ScenarioFormatError):
            parse_scenario(data)

    def test_unknown_kind_rejected(self):
        world = World()
        world.add(id="x", kind="unknown_asset")
        with self.assertRaises(ScenarioFormatError):
            world.scenario()

    def test_duplicate_asset_rejected(self):
        data = World().dict()
        data["assets"] = [
            {"id": "svc", "kind": "service"},
            {"id": "svc", "kind": "service"},
        ]
        data["decommission_services"] = ["svc"]
        with self.assertRaises(ScenarioFormatError):
            parse_scenario(data)

    def test_edge_endpoint_must_exist(self):
        world = World()
        world.add(id="svc", kind="service")
        world.link("svc", "ghost", "monitors")
        with self.assertRaises(ScenarioFormatError):
            world.scenario()

    def test_unknown_relation_rejected(self):
        world = World()
        world.add(id="svc", kind="service")
        world.add(id="a1", kind="alert_rule")
        world.link("a1", "svc", "carrier_pigeon")
        with self.assertRaises(ScenarioFormatError):
            world.scenario()

    def test_seed_must_be_service(self):
        world = World(seeds=["job1"])
        world.add(id="job1", kind="batch_job", state="running")
        with self.assertRaises(ScenarioFormatError):
            world.scenario()

    def test_incident_epoch_derivation(self):
        world = World(now=NOW, incidents=[
            {"epoch": 1, "started_at": NOW - 1000},
            {"epoch": 2, "started_at": NOW + 500},
        ])
        world.add(id="svc", kind="service", state="decommissioning", decommissioning=True)
        self.assertEqual(world.scenario().active_incident_epoch(), 1)
        self.assertEqual(world.scenario(now=NOW + 1000).active_incident_epoch(), 2)

    def test_plan_json_roundtrip(self):
        from tests.helpers import plan_world, clean_world
        _, plan, _, _ = plan_world(clean_world())
        restored = Plan.from_dict(plan.to_dict())
        self.assertEqual(restored.fingerprint, plan.fingerprint)
        self.assertEqual(
            [(a.asset_id, a.action_type) for a in restored.actions],
            [(a.asset_id, a.action_type) for a in plan.actions],
        )


if __name__ == "__main__":
    unittest.main()
