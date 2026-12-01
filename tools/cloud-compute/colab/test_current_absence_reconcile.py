"""Manufactured current-absence controls: no credentials, provider calls or allocation."""
import copy
from datetime import datetime, timedelta, timezone
from enum import Enum, IntEnum
import hashlib
from pathlib import Path
from types import ModuleType, SimpleNamespace
import tempfile
import unittest
from unittest import mock
import uuid

import manage_colab as m
import resource_profiles as resources


class Variant(str, Enum):
    DEFAULT = "DEFAULT"
    GPU = "GPU"
    TPU = "TPU"


class Accelerator(str, Enum):
    NONE = "NONE"
    T4 = "T4"


class Shape(IntEnum):
    STANDARD = 0
    HIGH_RAM = 1


class GetAssignmentResponse:
    def __init__(self, acc, nbh, token, variant):
        self.acc, self.nbh, self.token = acc, nbh, token
        self.variant = Variant(variant)


class Assignment:
    pass


def notebook_text(value):
    return str(value).replace("-", "_") + "." * 8


class FakeBackend(m.Backend):
    def __init__(self):
        self.account = {"status": "authorized", "account_email": "owner@example.invalid"}
        self.client = mock.Mock()
        self.client.assign.side_effect = AssertionError("allocation forbidden")
        self.client.unassign.side_effect = AssertionError("release forbidden")
        self.client.get_consumption_user_info.return_value = SimpleNamespace(assignments_count=0)
        self.client._get_assignment.side_effect = lambda nbh, v, a, s: GetAssignmentResponse(
            acc=a.value.lower(), nbh=notebook_text(nbh), token="manufactured-not-a-secret", variant=v.value)
        self.assignments = mock.Mock(return_value=[])

    def inventory(self):
        raise AssertionError("new admission forbidden in these controls")


class CurrentAbsenceTests(unittest.TestCase):
    def setUp(self):
        sdk = ModuleType("colab_cli.client")
        for name in ("Variant", "Accelerator", "Shape", "GetAssignmentResponse", "Assignment"):
            setattr(sdk, name, globals()[name])
        sdk.uuid_to_web_safe_base64 = notebook_text
        self.sdk_patch = mock.patch.dict("sys.modules", {"colab_cli.client": sdk})
        self.sdk_patch.start()
        self.addCleanup(self.sdk_patch.stop)
        self.clock = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
        self.time_patch = mock.patch.object(m, "now", lambda: self.clock.isoformat())
        self.time_patch.start()
        self.addCleanup(self.time_patch.stop)
        self.temp = tempfile.TemporaryDirectory(prefix="hepta-absence-test-", dir=Path.home())
        self.addCleanup(self.temp.cleanup)
        self.journal = m.Journal(Path(self.temp.name) / "state")
        self.backend = FakeBackend()
        self.manager = m.Manager(self.journal, self.backend)
        self.record = {"schema": 1, "key": "old", "account_email": "owner@example.invalid",
            "phase": "allocation_unknown", "runtime_submit_attempts": 1, "kernel_submit_attempts": 0,
            "owned_runtime": False, "owned_kernel": False,
            "notebook_hash": "10000000-0000-0000-0000-000000000001",
            "created_at": (self.clock - timedelta(hours=1)).isoformat(),
            "requested_spec": {"variant": "GPU", "accelerator": "T4", "shape": "STANDARD"},
            "intent": {"kind": "gpu", "accelerator": "T4", "shape": "standard"},
            "error_code": "ALLOCATION_NOT_OBSERVED_NO_RESUBMIT"}
        self.reset()

    def reset(self, changes=None):
        record = copy.deepcopy(self.record)
        record.update(changes or {})
        self.journal.save(record)

    def advance(self, seconds=3):
        self.clock += timedelta(seconds=seconds)

    def first(self):
        result = self.manager.reconcile("old")
        self.assertEqual(result["phase"], "allocation_unknown")
        return result

    def test_two_scoped_observations_retire_but_never_replay(self):
        self.first()
        self.assertFalse(self.manager.readiness()["can_create"])
        self.advance()
        result = self.manager.reconcile("old")
        self.assertEqual(result["phase"], "allocation_absent")
        proof = result["allocation_reconciliation"]
        self.assertEqual(proof["historical_allocation_outcome"], "unknown")
        self.assertFalse(proof["future_allocation_impossibility_proven"])
        self.assertTrue(proof["original_request_must_not_be_replayed"])
        self.assertEqual(result["runtime_submit_attempts"], 1)
        self.assertEqual(result["kernel_submit_attempts"], 0)
        self.assertEqual(len(result["allocation_absence_observations"]["observations"]), 2)
        self.assertEqual(self.backend.client._get_assignment.call_count, 4)
        calls = self.backend.client.mock_calls[:]
        self.assertEqual(self.manager.create("old", "gpu", "T4", "standard"), result)
        self.assertEqual(self.manager.reconcile("old"), result)
        self.assertEqual(self.backend.client.mock_calls, calls)
        self.backend.client.assign.assert_not_called()
        self.backend.client.unassign.assert_not_called()

    def test_immediate_repeat_does_not_make_two_observations(self):
        self.first()
        self.first()
        self.assertEqual(len(self.journal.load("old")["allocation_absence_observations"]["observations"]), 1)

    def test_readiness_and_new_create_keep_existing_guards(self):
        for phase in ("admitted", "allocation_unknown", "release_unknown"):
            with self.subTest(phase=phase):
                self.reset({"phase": phase})
                before = self.journal.path("old").read_bytes()
                self.assertFalse(self.manager.readiness()["can_create"])
                self.assertEqual(self.journal.path("old").read_bytes(), before)
                with self.assertRaises(m.BootstrapError) as caught:
                    self.manager.create("new", "gpu", "T4", "standard")
                self.assertEqual(caught.exception.code, "UNRESOLVED_ALLOCATION_BLOCKS_NEW_REQUEST")
        self.backend.client._get_assignment.assert_not_called()

    def test_other_unknown_record_remains_a_blocker(self):
        self.first()
        self.advance()
        self.manager.reconcile("old")
        other = copy.deepcopy(self.record)
        other["key"] = "other"
        self.journal.save(other)
        result = self.manager.readiness()
        self.assertFalse(result["can_create"])
        self.assertEqual([item["key"] for item in result["allocation_blockers"]], ["other"])

    def test_legacy_and_research_resource_contracts_are_bound(self):
        for profile in resources.NAMES:
            with self.subTest(profile=profile):
                contract = resources.contract(profile)
                intent = dict(self.record["intent"], resource_profile=profile)
                self.reset({"intent": intent, "resource_contract": contract})
                self.first()
                self.advance()
                result = self.manager.reconcile("old")
                self.assertEqual(result["phase"], "allocation_absent")
                self.assertEqual(result["resource_contract"], contract)
                for evidence in result["allocation_absence_observations"]["observations"]:
                    self.assertEqual(evidence["scope"]["resource_contract_sha256"], contract["sha256"])
                with self.assertRaises(m.BootstrapError):
                    self.manager.create("old", "gpu", "T4", "standard", resource_profile=(
                        resources.RESEARCH if profile == resources.LEGACY else resources.LEGACY))

    def test_original_counter_and_ownership_types_are_strict(self):
        cases = [(name, value) for name in ("kernel_submit_attempts", "release_submit_attempts")
                 for value in (False, 0.0, 1)]
        cases += [("runtime_submit_attempts", value) for value in (True, 1.0, 2)]
        cases += [(name, value) for name in ("owned_runtime", "owned_kernel") for value in (0, None, True)]
        cases += [(name, "") for name in ("endpoint", "kernel_id", "server_session_id", "profile_path", "profile_hash")]
        for name, value in cases:
            with self.subTest(name=name, value=repr(value)):
                record = copy.deepcopy(self.record)
                record[name] = value
                self.assertFalse(self.manager._reconcile_absent_allocation(record))
        self.backend.client._get_assignment.assert_not_called()

    def test_sdk_response_type_and_original_identity_required(self):
        good = GetAssignmentResponse("t4", notebook_text(uuid.UUID(self.record["notebook_hash"])), "fixture", "GPU")
        bad = [None, {}, Assignment()]
        for name, value in (("nbh", "wrong"), ("acc", "NONE"), ("variant", Variant.DEFAULT)):
            item = copy.copy(good)
            setattr(item, name, value)
            bad.append(item)
        for item in bad:
            with self.subTest(type=type(item).__name__, value=repr(vars(item)) if hasattr(item, "__dict__") else repr(item)):
                self.backend.client._get_assignment.side_effect = None
                self.backend.client._get_assignment.return_value = item
                with self.assertRaises(m.BootstrapError):
                    self.backend.confirm_allocation_absence("old", self.record["notebook_hash"],
                        self.record["requested_spec"], resources.contract()["sha256"])

    def test_empty_inventory_and_integer_zero_consumption_required(self):
        for value in (False, 0.0, 1, -1, None):
            with self.subTest(count=repr(value)):
                self.backend.client.get_consumption_user_info.return_value.assignments_count = value
                with self.assertRaises(m.BootstrapError):
                    self.backend.confirm_allocation_absence("old", self.record["notebook_hash"],
                        self.record["requested_spec"], resources.contract()["sha256"])
        self.backend.client.get_consumption_user_info.return_value.assignments_count = 0
        self.backend.assignments.return_value = [object()]
        with self.assertRaises(m.BootstrapError):
            self.backend.confirm_allocation_absence("old", self.record["notebook_hash"],
                self.record["requested_spec"], resources.contract()["sha256"])

    def test_evidence_boolean_counts_and_unbound_scope_refused(self):
        real = self.backend.confirm_allocation_absence
        mutations = [(key, value) for key in ("assignment_list_count", "consumption_assignment_count")
                     for value in (False, 0.0)]
        mutations += [("provider_read_count", True), ("provider_read_count", 3.0),
                      ("account_identity_verified", 1), ("shape_echo_available", 0)]
        for name, value in mutations:
            with self.subTest(name=name, value=repr(value)):
                self.reset()
                with mock.patch.object(self.backend, "confirm_allocation_absence",
                        side_effect=lambda *a, name=name, value=value: real(*a) | {name: value}):
                    self.first()
                self.assertNotIn("allocation_absence_observations", self.journal.load("old"))
        for key in ("key", "notebook_hash", "account_identity_sha256", "resource_contract_sha256"):
            with self.subTest(scope=key):
                self.reset()
                def changed(*args):
                    value = real(*args)
                    value["scope"][key] = "wrong"
                    value["scope_sha256"] = hashlib.sha256(m.canonical(value["scope"])).hexdigest()
                    return value
                with mock.patch.object(self.backend, "confirm_allocation_absence", side_effect=changed):
                    self.first()
                self.assertNotIn("allocation_absence_observations", self.journal.load("old"))

    def test_age_is_only_a_stability_gate_and_time_is_aware(self):
        for age in (-1, 0, 299, 366 * 86400 + 1):
            with self.subTest(age=age):
                self.reset({"created_at": (self.clock - timedelta(seconds=age)).isoformat()})
                self.first()
                self.assertNotIn("allocation_absence_observations", self.journal.load("old"))
        self.reset({"created_at": (self.clock - timedelta(seconds=300)).isoformat()})
        self.first()
        self.assertIn("allocation_absence_observations", self.journal.load("old"))
        self.reset({"created_at": "2026-12-01T00:00:00"})
        self.first()
        self.assertNotIn("allocation_absence_observations", self.journal.load("old"))

    def test_stale_future_or_long_read_evidence_is_rejected(self):
        real = self.backend.confirm_allocation_absence
        for name, seconds in (("observed_at", 1), ("observed_at", -61), ("read_started_at", -61)):
            with self.subTest(name=name, seconds=seconds):
                self.reset()
                with mock.patch.object(self.backend, "confirm_allocation_absence",
                        side_effect=lambda *a, name=name, seconds=seconds:
                        real(*a) | {name: (self.clock + timedelta(seconds=seconds)).isoformat()}):
                    self.first()
                self.assertNotIn("allocation_absence_observations", self.journal.load("old"))

    def test_stale_or_scope_changed_prior_needs_a_new_pair(self):
        self.first()
        self.advance(601)
        self.first()
        self.assertEqual(len(self.journal.load("old")["allocation_absence_observations"]["observations"]), 1)
        record = self.journal.load("old")
        record["notebook_hash"] = "10000000-0000-0000-0000-000000000002"
        self.journal.save(record)
        self.advance()
        self.first()
        self.assertEqual(len(self.journal.load("old")["allocation_absence_observations"]["observations"]), 1)

    def test_preflight_failure_discards_positive_prior(self):
        self.first()
        self.advance()
        original = self.backend.client._get_assignment.side_effect
        self.backend.client._get_assignment.side_effect = TimeoutError("manufactured timeout")
        with self.assertRaises(TimeoutError):
            self.manager.reconcile("old")
        self.assertNotIn("allocation_absence_observations", self.journal.load("old"))
        self.backend.client._get_assignment.side_effect = original
        self.advance()
        self.first()

    def test_conflicting_current_read_discards_positive_prior(self):
        self.first()
        self.advance()
        self.backend.assignments.return_value = [object()]
        self.first()
        self.assertNotIn("allocation_absence_observations", self.journal.load("old"))
        self.backend.assignments.return_value = []
        self.advance()
        self.first()

    def test_foreign_account_and_resource_tampering_are_refused(self):
        self.backend.account["account_email"] = "foreign@example.invalid"
        with self.assertRaises(m.BootstrapError):
            self.manager.reconcile("old")
        self.backend.account["account_email"] = self.record["account_email"]
        contract = resources.contract()
        contract["limits"]["max_wall_seconds"] += 1
        self.reset({"resource_contract": contract})
        with self.assertRaises(resources.ResourceProfileError):
            self.manager.reconcile("old")
        self.backend.client._get_assignment.assert_not_called()

    def test_overlapping_prior_read_or_extra_evidence_fields_do_not_close(self):
        self.first()
        record = self.journal.load("old")
        prior = record["allocation_absence_observations"]["observations"][0]
        prior["read_started_at"] = "not-a-time"
        self.journal.save(record)
        self.advance()
        self.first()
        real = self.backend.confirm_allocation_absence
        self.advance()
        with mock.patch.object(self.backend, "confirm_allocation_absence",
                               side_effect=lambda *a: real(*a) | {"unexpected": True}):
            self.first()
        self.assertNotIn("allocation_absence_observations", self.journal.load("old"))

    def test_terminal_proof_is_revalidated_by_readiness_and_create(self):
        self.first()
        self.advance()
        self.manager.reconcile("old")
        good = self.journal.load("old")
        corruptions = [
            lambda r: r.pop("allocation_reconciliation"),
            lambda r: r["allocation_reconciliation"].update(historical_allocation_outcome="failed"),
            lambda r: r["allocation_reconciliation"].update(original_request_must_not_be_replayed=1),
            lambda r: r["allocation_absence_observations"]["observations"].pop(),
            lambda r: r["allocation_absence_observations"]["observations"][1].update(assignment_list_count=False),
            lambda r: r.update(notebook_hash="10000000-0000-0000-0000-000000000003")]
        for corrupt in corruptions:
            with self.subTest(mutation=corruptions.index(corrupt)):
                record = copy.deepcopy(good)
                corrupt(record)
                self.journal.save(record)
                for call in (lambda: self.manager.readiness(),
                             lambda: self.manager.create("new", "gpu", "T4", "standard"),
                             lambda: self.manager.reconcile("old")):
                    with self.assertRaises(m.BootstrapError) as caught:
                        call()
                    self.assertEqual(caught.exception.code, "ALLOCATION_ABSENCE_RETIREMENT_INVALID")

    def test_valid_retirement_does_not_expire_or_reopen_the_original_key(self):
        self.first()
        self.advance()
        before = self.manager.reconcile("old")
        self.advance(86400)
        calls = self.backend.client.mock_calls[:]
        self.assertTrue(self.manager.readiness()["can_create"])
        self.assertEqual(self.manager.create("old", "gpu", "T4", "standard"), before)
        self.assertEqual(self.backend.client.mock_calls, calls)



if __name__ == "__main__":
    unittest.main(verbosity=2)
