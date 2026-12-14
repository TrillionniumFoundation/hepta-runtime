"""Offline router propagation and old-intent compatibility for closed profiles."""
import importlib.util
from pathlib import Path
import unittest

import hepta_compute as router
import test_hepta_compute as original


class RouterResourceTests(unittest.TestCase):
    def setUp(self):
        self.f = original.RouterTests(methodName="runTest")
        self.f.setUp()
        self.real = self.f.fake.call
        self.bad_stage = None

        def call(provider, account, args, timeout=90):
            result = self.real(provider, account, args, timeout)
            if args[:2] == ["manage", "readiness"]:
                result["resource_profiles"] = list(router.COLAB_RESOURCE_LIMITS)
            stage = ("allocate" if args[:2] == ["manage", "create"]
                     else "bind" if args[:1] == ["--provision-key"] and args[2:4] == ["manage", "bind"]
                     else None)
            if stage:
                name = router.COLAB_RESEARCH_RESOURCE
                result["resource_contract"] = router.colab_resource_contract(name)
                if stage == "bind":
                    result["bound_resource_contract_sha256"] = result["resource_contract"]["sha256"]
                if stage == self.bad_stage:
                    result["resource_contract"] = router.colab_resource_contract()
            return result

        self.f.fake.call = call

    def tearDown(self):
        self.f.tearDown()

    def plan(self, key="research"):
        return self.f.plan(key, provider="colab", account="account-a",
                           wall_seconds=3600, colab_resource_profile=router.COLAB_RESEARCH_RESOURCE)

    def test_complete_allocate_bind_submit_flow_carries_original_selector(self):
        record = self.plan()
        done = self.f.router.execute(record["request_id"])
        calls = [args for _, _, args in self.f.fake.calls]
        create = next(args for args in calls if args[:2] == ["manage", "create"])
        self.assertEqual(create[create.index("--resource-profile") + 1], router.COLAB_RESEARCH_RESOURCE)
        self.assertEqual(self.f.fake.effects["allocate"], 1)
        self.assertEqual(self.f.fake.effects["bind"], 1)
        self.assertEqual(self.f.fake.effects["run"], 1)
        self.assertEqual(done["receipts"]["bind"]["resource_contract"],
                         router.colab_resource_contract(router.COLAB_RESEARCH_RESOURCE))
        collected = self.f.router.collect(record["request_id"], max_bytes=512 << 20)
        self.assertEqual(collected["state"], "COLLECTED")
        self.assertEqual(self.f.fake.effects["release"], 1)

    def check_mismatch(self, stage):
        self.bad_stage = stage
        record = self.plan("bad-" + stage)
        self.f.router.execute(record["request_id"])
        self.assertEqual(self.f.fake.effects["submit_local"], 0)
        self.assertEqual(self.f.fake.effects["run"], 0)

    def test_allocation_resource_mismatch_never_binds_or_submits(self):
        self.check_mismatch("allocate")
        self.assertEqual(self.f.fake.effects["bind"], 0)

    def test_bound_resource_mismatch_never_submits(self):
        self.check_mismatch("bind")

    def test_default_intent_bytes_unchanged_and_resource_change_conflicts(self):
        self.f.fake.call = self.real
        record = self.f.plan("legacy", provider="colab", account="account-a")
        self.assertNotIn("colab_resource_profile", record["intent"])
        self.assertEqual(record["digest"], router.digest(router.canonical(record["intent"])))
        with self.assertRaises(router.RouterError) as caught:
            self.f.router.plan("legacy", self.f.source, provider="colab", account="account-a",
                artifacts=["result.json"], colab_resource_profile=router.COLAB_RESEARCH_RESOURCE)
        self.assertEqual(caught.exception.code, "REQUEST_INTENT_CONFLICT")
        self.assertEqual(sum(self.f.fake.effects.values()), 0)

    def test_selector_requires_explicit_colab_and_unsupported_install_refuses(self):
        for provider in (None, "kaggle"):
            with self.assertRaises(router.RouterError) as caught:
                self.f.router.plan("wrong", self.f.source, provider=provider,
                                  colab_resource_profile=router.COLAB_RESEARCH_RESOURCE)
            self.assertEqual(caught.exception.code, "COLAB_RESOURCE_PROFILE_REQUIRES_EXPLICIT_PROVIDER")
        self.f.fake.call = self.real
        with self.assertRaises(router.RouterError) as caught:
            self.plan("unsupported-install")
        self.assertEqual(caught.exception.code, "NO_READY_ACCOUNT")
        self.assertEqual(sum(self.f.fake.effects.values()), 0)

    def test_closed_limits_and_cli_are_not_arbitrary_overrides(self):
        for name, wall in ((router.COLAB_LEGACY_RESOURCE, 601),
                           (router.COLAB_RESEARCH_RESOURCE, 3601)):
            with self.assertRaises(router.RouterError):
                self.f.router.plan("limit", self.f.source, provider="colab",
                                  wall_seconds=wall, colab_resource_profile=name)
        parsed = router.parser().parse_args(["plan", "--request-id", "p", "--source", "/fixture.py",
                   "--provider", "colab", "--colab-resource-profile", router.COLAB_RESEARCH_RESOURCE])
        self.assertEqual(parsed.colab_resource_profile, router.COLAB_RESEARCH_RESOURCE)

    def test_router_expectation_equals_authoritative_provisioner_contract(self):
        path = Path(__file__).resolve().parent.parent / "colab/resource_profiles.py"
        spec = importlib.util.spec_from_file_location("checked_colab_resources", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for name in module.NAMES:
            self.assertEqual(router.colab_resource_contract(name), module.contract(name))


if __name__ == "__main__":
    unittest.main()
