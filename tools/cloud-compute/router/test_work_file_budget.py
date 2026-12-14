"""New work-budget selector propagation and fail-closed admission, offline."""
import contextlib
import io
import unittest

import hepta_compute as router
import test_hepta_compute as original

WORK_PROFILE = "research-3600s-128m-artifact-256m-work-v2"


class WorkBudgetRouterTests(unittest.TestCase):
    def setUp(self):
        self.f = original.RouterTests(methodName="runTest"); self.f.setUp()
        self.real = self.f.fake.call
        self.bad_stage = None
        def call(provider, account, args, timeout=90):
            result = self.real(provider, account, args, timeout)
            if args[:2] == ["manage", "readiness"]:
                result["resource_profiles"] = list(router.COLAB_RESOURCE_LIMITS)
            stage = ("allocate" if args[:2] == ["manage", "create"] else
                     "bind" if args[:1] == ["--provision-key"] and args[2:4] == ["manage", "bind"] else None)
            if stage:
                contract = router.colab_resource_contract(WORK_PROFILE)
                result["resource_contract"] = contract
                if stage == "bind":
                    result["bound_resource_contract_sha256"] = contract["sha256"]
                if stage == self.bad_stage:
                    if stage == "allocate":
                        result["resource_contract"] = contract | {"schema": "unknown-resource-schema"}
                    else:
                        result["resource_contract"] = contract | {"sha256": "0"*64}
            return result
        self.f.fake.call = call

    def tearDown(self):
        self.f.tearDown()

    def plan(self, key="work-budget"):
        return self.f.plan(key, provider="colab", account="account-a", wall_seconds=3600,
                           colab_resource_profile=WORK_PROFILE)

    def test_full_selector_contract_binding_flow_and_key_conflict(self):
        record = self.plan(); done = self.f.router.execute(record["request_id"])
        create = next(args for _, _, args in self.f.fake.calls if args[:2]==["manage", "create"])
        self.assertEqual(create[create.index("--resource-profile")+1], WORK_PROFILE)
        self.assertEqual(done["receipts"]["bind"]["resource_contract"], router.colab_resource_contract(WORK_PROFILE))
        self.assertEqual(done["receipts"]["bind"]["resource_contract"]["limits"]["max_work_file_bytes"], 256 << 20)
        self.assertEqual([self.f.fake.effects[x] for x in ("allocate", "bind", "run")], [1, 1, 1])
        with self.assertRaises(router.RouterError) as caught:
            self.f.router.plan(record["request_id"], self.f.source, provider="colab", account="account-a",
                artifacts=["result.json"], wall_seconds=3600, colab_resource_profile=router.COLAB_RESEARCH_RESOURCE)
        self.assertEqual(caught.exception.code, "REQUEST_INTENT_CONFLICT")
        self.assertEqual([self.f.fake.effects[x] for x in ("allocate", "bind", "run")], [1, 1, 1])

    def test_unknown_allocation_schema_refuses_before_bind(self):
        self.bad_stage = "allocate"; record = self.plan("bad-schema")
        self.f.router.execute(record["request_id"])
        self.assertEqual(self.f.fake.effects["bind"], 0)
        self.assertEqual(self.f.fake.effects["submit_local"], 0)
        self.assertEqual(self.f.fake.effects["run"], 0)

    def test_wrong_bound_contract_hash_refuses_before_submit(self):
        self.bad_stage = "bind"; record = self.plan("bad-hash")
        self.f.router.execute(record["request_id"])
        self.assertEqual(self.f.fake.effects["submit_local"], 0)
        self.assertEqual(self.f.fake.effects["run"], 0)

    def test_older_install_is_not_silently_upgraded_and_no_arbitrary_cli_override(self):
        self.f.fake.call = self.real
        with self.assertRaises(router.RouterError) as caught:
            self.plan("older-install")
        self.assertEqual(caught.exception.code, "NO_READY_ACCOUNT")
        self.assertEqual(sum(self.f.fake.effects.values()), 0)
        arguments = ["plan", "--request-id", "x", "--source", "/fixture.py", "--provider", "colab",
                     "--colab-resource-profile", WORK_PROFILE]
        self.assertEqual(router.parser().parse_args(arguments).colab_resource_profile, WORK_PROFILE)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            router.parser().parse_args(arguments+["--max-work-file-bytes", str(512 << 20)])


if __name__ == "__main__":
    unittest.main()
