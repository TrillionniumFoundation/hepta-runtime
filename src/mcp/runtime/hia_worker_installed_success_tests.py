# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Finite Legacy installed-success controls; no service or native image runs.

Rust supplies the complete compiled sources. Existing installed-gateway boundary
controls run against this selection in a separate test module. Lifecycle controls
execute the unchanged consume method with explicit inert OS/native boundaries;
they do not qualify a manager installation, lease, or physical Worker execution.
"""
import ast
import copy
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import time
import types
import unittest
from unittest import mock

PROFILE = "same-boot-legacy-worker-system-manager-installed-gateway-success-development-v1"
SCOPE = "system-manager-installed-gateway-legacy-success-v1"
INSTALLATION_PROFILE = "same-boot-system-manager-installed-gateway-development-v1"
DECLARATION_SHA = "fca152083cea75048fa8128b811115602a8c815dbb84031483ade2faeb4dc4f7"
SUPPORT_SHA = "5b4dde98a35c8c5528606466dcd2268a38090352b402f3fe3ff2b411683d17b3"
START_SHA = "9938e38427fa10014608e8b8a86e07931f6748ef4a946f94f27b1731567b09fd"
LEGACY_START_SHA = "62836c4de2095ee9e0a42ff8dd8c21b6547807c6f9bea1bd22ec8b3dc2c535a2"
_DATA = None
_SUPPORT = None


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False) + "\n").encode()


def decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate captured control field")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite input")))


def project(original, declared):
    raw = original.encode()
    if len(raw) != declared["source_bytes"] or digest(raw) != declared["source_sha256"]:
        raise ValueError("complete original source differs")
    result = original
    for patch in declared["patches"]:
        if not patch["before"] or not patch["after"] or result.count(patch["before"]) != 1 or patch["after"] in result:
            raise ValueError("unique source projection differs")
        result = result.replace(patch["before"], patch["after"], 1)
    if len(result.encode()) != declared["output_bytes"] or digest(result.encode()) != declared["output_sha256"]:
        raise ValueError("complete selected source differs")
    inverse = result
    for patch in reversed(declared["patches"]):
        if inverse.count(patch["after"]) != 1:
            raise ValueError("unique inverse differs")
        inverse = inverse.replace(patch["after"], patch["before"], 1)
    if inverse != original:
        raise ValueError("original source not retained")
    return result


def captured():
    global _DATA
    if _DATA is None:
        here = Path(__file__).resolve().parent
        jobs = (here / "jobs.rs").read_text()
        directory = re.findall(r'const PRIVATE_DIRECTORY_CODE: &str = r#"(.*?)"#;', jobs, re.S)
        starts = re.findall(r'const START_CODE: &str = r#"(.*?)"#;', jobs, re.S)
        if len(directory) != 1 or len(starts) != 1:
            raise ValueError("complete original job literals required")
        names = {"protocol": "hia_native_read_success_protocol.py",
                 "native": "hia_native_read_success_policy.py",
                 "capture": "hia_release_ledger_transport.py",
                 "terminal": "hia_release_terminal.py",
                 "custody": "hia_native_read_success_custody.py",
                 "manager": "hia_native_read_success_manager.py"}
        original = {key: (here / value).read_text() for key, value in names.items()}
        original["directory"] = directory[0]
        native_original = dict(original)
        native_original["capture"] = (here / "hia_native_read_release_ledger_transport.py").read_text()
        native_original["terminal"] = (here / "hia_native_read_release_terminal.py").read_text()
        declared = (here / "hia_worker_installed_success.projection.json").read_text()
        declaration = decode(declared)
        selected = dict(original)
        for key, value in declaration["sources"].items():
            selected[key] = project(original[key], value)
        _DATA = {"bundle": {"original": original, "selected": selected,
                            "declaration": declaration, "jobs": jobs},
                 "native_original": native_original, "declaration_raw": declared,
                 "original_start": starts[0], "selected_start": project(starts[0], declaration["start"]),
                 "test_support": (here / "hia_native_read_installed_success_tests.py").read_text()}
    value = _DATA
    if type(value) is not dict or set(value) != {"bundle", "native_original", "declaration_raw",
                                               "original_start", "selected_start", "test_support"}:
        raise ValueError("complete closed Rust control payload required")
    for key, expected in (("declaration_raw", DECLARATION_SHA), ("test_support", SUPPORT_SHA),
                          ("original_start", LEGACY_START_SHA), ("selected_start", START_SHA)):
        if type(value[key]) is not str or digest(value[key].encode()) != expected:
            raise ValueError("complete captured member differs: " + key)
    bundle = value["bundle"]
    if type(bundle) is not dict or set(bundle) != {"original", "selected", "declaration", "jobs"}:
        raise ValueError("closed seven-source bundle required")
    if decode(value["declaration_raw"]) != bundle["declaration"]:
        raise ValueError("captured declaration differs")
    for kind in ("original", "selected"):
        if set(bundle[kind]) != {"protocol", "native", "capture", "terminal", "directory", "custody", "manager"}:
            raise ValueError("complete seven-source closure required")
    for key, row in bundle["declaration"]["sources"].items():
        if project(bundle["original"][key], row) != bundle["selected"][key]:
            raise ValueError("actual Rust projection differs")
    if project(value["original_start"], bundle["declaration"]["start"]) != value["selected_start"]:
        raise ValueError("actual Rust START projection differs")
    return value


def support():
    global _SUPPORT
    if _SUPPORT is None:
        value = captured()
        module = types.ModuleType("_legacy_installed_success_original_controls")
        module.__file__ = "<captured-installed-success-controls>"
        exec(compile(value["test_support"], module.__file__, "exec",
                     dont_inherit=True, optimize=0), module.__dict__)
        module.PROFILE = PROFILE
        module.SCOPE = SCOPE
        module.SELECTED = {key: (row["output_bytes"], row["output_sha256"])
                           for key, row in value["bundle"]["declaration"]["sources"].items()}
        module._CAPTURED = value["bundle"]
        module.payload()
        _SUPPORT = module
    return _SUPPORT


def loaded(source, name):
    module = types.ModuleType(name)
    exec(compile(source, "<legacy-success-control:" + name + ">", "exec",
                 dont_inherit=True, optimize=0), module.__dict__)
    return module


def test_class():
    base = support().InstalledSuccessSourceControls

    class LegacyInstalledSuccessControls(base):
        def test_original_success_sudo_keeps_its_original_startup_path(self):
            # The NativeRead comparison retains its actual v2 terminal/capture.
            original = captured()["native_original"]
            custody = loaded(original["custody"], "native_read_original_unchanged")
            custody.setup(original)
            request = dict(self.request, manager_scope=support().OLD_SCOPE)
            with mock.patch.object(custody, "_original_start_keeper", return_value="original-success") as old, \
                    mock.patch.object(custody.subprocess, "Popen") as spawn:
                self.assertEqual(custody.start_keeper(original, request, self.deadline), "original-success")
                old.assert_called_once_with(original, request, self.deadline)
                spawn.assert_not_called()

        def test_legacy_setup_keeps_exact_v1_capture_and_journal(self):
            custody = loaded(self.sources["custody"], "legacy_journal_selection")
            custody.setup(self.sources)
            self.assertEqual(custody.core.REQUEST_SCHEMA, "hepta.hia.worker-release-terminal-request.v1")
            self.assertEqual(tuple(custody.core.MODULES), custody._LEGACY_MODULES)
            journal = custody.Keeper.journal.__wrapped__.__code__
            self.assertIn("hepta.hia_installed_release_journal", journal.co_consts)
            self.assertNotIn("NativeReadReleaseJournal", journal.co_names)
            for key in ("terminal", "capture"):
                if key == "capture":
                    # The terminal's complete captured_sources pins the v1
                    # config/module closure; it never calls the v2 capture.
                    self.assertEqual(self.sources[key], captured()["bundle"]["original"][key])
                    continue
                crossed = dict(self.sources, **{key: captured()["native_original"][key]})
                with self.assertRaisesRegex(ValueError, "explicit v1 dependency closure"):
                    loaded(self.sources["custody"], "crossed_v2_custody").setup(crossed)
            with self.assertRaises(ValueError):
                loaded(captured()["native_original"]["custody"], "original_v2_refusal").setup(self.sources)

        def test_start_changes_only_two_terminal_success_guards(self):
            value = captured()
            original, selected = value["original_start"], value["selected_start"]
            edits = value["bundle"]["declaration"]["start"]["patches"]
            self.assertEqual(len(edits), 2)
            restored = selected
            for edit in reversed(edits):
                restored = restored.replace(edit["after"], edit["before"], 1)
            self.assertEqual(restored, original)
            for marker in ('supervisor_rc = 125 if leader_drain_error is not None else rc if output_durable or rc != 0 else 74',
                           'publish_terminal(terminal)', 'os.fsync', 'subprocess.Popen'):
                self.assertEqual(selected.count(marker), original.count(marker))
            expanded = self.manager.launch_source(selected)
            ast.parse(expanded)
            for refused in (original, selected + "\n", "pass\n"):
                with self.assertRaisesRegex(ValueError, "first-launch source identity"):
                    self.manager.launch_source(refused)
            native_manager = loaded(captured()["native_original"]["manager"], "original_native_manager")
            with self.assertRaisesRegex(ValueError, "first-launch source identity"):
                native_manager.launch_source(selected)

        def test_cross_profile_success_manager_and_custody_remain_closed(self):
            custody = loaded(self.sources["custody"], "cross_profile_success")
            custody.setup(self.sources)
            for profile, scope in (
                    (support().OLD_SUCCESS, support().OLD_SCOPE),
                    ("same-boot-native-read-system-manager-installed-gateway-success-development-v1",
                     "system-manager-installed-gateway-success-v1"),
                    (INSTALLATION_PROFILE, "system-manager-installed-gateway-v1")):
                request = copy.deepcopy(self.request)
                request["manager_scope"] = scope
                request["hia_worker_terminal"]["terminal"]["selection"]["profile"] = profile
                with self.subTest(profile=profile), self.assertRaises(ValueError):
                    self.manager.selection(request)
            self.assertFalse(any(name.startswith("_native_read") for name in custody.__dict__))

    return LegacyInstalledSuccessControls


class ConsumptionBoundaries:
    """Inert captured boundaries for the unchanged keeper consume algorithm."""

    def __init__(self, fail=None):
        self.fail = fail
        self.events = []
        self.files = {}
        self.custody = loaded(captured()["bundle"]["selected"]["custody"], "consume_order")
        c = self.custody
        c.setup(captured()["bundle"]["selected"])
        self.bound = {"lease_sha256": "1" * 64, "request_digest": "2" * 64, "job_sha256": "3" * 64}
        self.row = {"lease": self.bound["lease_sha256"], "body": self.bound["request_digest"],
                    "job": self.bound["job_sha256"], "state": 1, "receipt": "0" * 64}
        wire = bytearray(3008)
        wire[232:240] = struct.pack("<Q", time.monotonic_ns())
        wire[320:352] = bytes.fromhex(self.bound["request_digest"])
        wire[384:416] = bytes.fromhex(self.bound["lease_sha256"])
        self.wire = bytes(wire)
        self.receipt = bytes(range(256))
        self.data = {"origin_raw": b"original-origin", "origin": {"exact": True},
                     "binding": self.wire[256:704], "request": {"manager_scope": SCOPE}}
        self.files[c.RETAIN_FILE] = bytes(256)
        self.config = {"policy_source": {"sha256": "4" * 64}, "policy_image": {"sha256": "5" * 64},
                       "modules": {"original": {"sha256": "6" * 64}}}
        self.decision = {"version": 1, "status": 0, "action": 2, "operation": 2, "outcome": 4,
                         "authority_flags": [0, 0], "bindings_sha256": self.wire[256:288].hex(),
                         "policy_source_sha256": c.native.SOURCE_SHA,
                         "request_digest": self.bound["request_digest"], "lease_sha256": self.bound["lease_sha256"]}
        self.removed = False
        self.apply_count = 0
        self.policy_count = 0
        self.keeper = object.__new__(c.Keeper)
        k = self.keeper
        k.b = self.bound
        k.q = {"bindings": self.bound, "ledger": {"config_sha256": "7" * 64}}
        k.custody_raw = b"original-custody"
        k.origin_raw = self.data["origin_raw"]
        k.manager_cleanup = None
        k.check = lambda: self.event("keeper.check")
        k.pin = types.SimpleNamespace(check=lambda: self.event("pin.check"))
        k.job = types.SimpleNamespace(deadline=time.monotonic() + 10, read=self.read)
        k.parent = types.SimpleNamespace(zero=self.zero, cleanup=self.cleanup, verify_removed=self.verify_removed)
        k.policy = types.SimpleNamespace(once=self.once)
        k._private_facts = lambda data, wire: "8" * 64
        k.row = lambda snapshot: copy.deepcopy(snapshot["leases"][0])
        k.journal = self.journal
        c.original = lambda *args: copy.deepcopy(self.data)
        c.packet = lambda *args: (self.wire, {"input_sha256": digest(self.wire), "private_evidence_sha256": "8" * 64})
        c.private_publish = self.publish
        c.p.result = lambda receipt: copy.deepcopy(self.decision)

    def event(self, name):
        self.events.append(name)
        if self.fail == name:
            raise ValueError("inert refusal at " + name)

    def read(self, name, bound, missing=False):
        if name not in self.files:
            if missing:
                return None
            raise ValueError("missing inert original file")
        value = self.files[name]
        if len(value) > bound:
            raise ValueError("inert original exceeded bound")
        return value

    def zero(self, label, deadline):
        self.event("parent.zero." + label)

    def cleanup(self, origin, deadline):
        self.event("parent.cleanup")
        if origin != self.data["origin"]:
            raise ValueError("wrong original origin")
        self.removed = True
        return {"cleanup_complete": True, "cleanup_errors": [], "same_original": True}

    def verify_removed(self, deadline):
        self.event("parent.verify_removed")
        if not self.removed:
            raise ValueError("original parent has not been removed")

    def once(self, wire, deadline):
        self.event("native.once")
        if wire != self.wire or time.monotonic() >= deadline:
            raise ValueError("wrong complete native request or expired deadline")
        self.policy_count += 1
        return self.receipt

    def publish(self, job, name, raw):
        self.event("proof.publish")
        if name in self.files or name != self.custody.PROOF_FILE:
            raise ValueError("create-only original proof required")
        self.files[name] = raw

    @contextmanager
    def journal(self):
        def observe():
            self.event("journal.observe")
            return {"intent": {} if self.fail == "pending_intent" else None,
                    "state": canonical({"sequence": 3 + self.apply_count, "phase": 1, "leases": [self.row]})}
        def apply(operation, **kwargs):
            self.event("journal.RELEASE")
            if operation != 9 or kwargs != {"lease": bytes.fromhex(self.bound["lease_sha256"]),
                    "body": bytes.fromhex(self.bound["request_digest"]), "job": bytes.fromhex(self.bound["job_sha256"]),
                    "receipt": bytes.fromhex(digest(self.files[self.custody.PROOF_FILE])), "flags": 7}:
                raise ValueError("original journal arguments differ")
            self.apply_count += 1
            self.row.update(state=3, receipt=digest(self.files[self.custody.PROOF_FILE]))
            return types.SimpleNamespace(recovered_original_update=False, changed=True)
        lp = types.SimpleNamespace(BOUND=1, FENCED=2, RELEASED=3, RELEASE=9,
                                   digest_bytes=bytes.fromhex, snapshot=decode)
        yield self.config, types.SimpleNamespace(observe=observe, apply_observed=apply), lp, lambda: self.event("guard")


class LegacySuccessLifecycleControls(unittest.TestCase):
    def test_cleanup_proof_native_replay_and_journal_order(self):
        fixture = ConsumptionBoundaries()
        result = fixture.keeper.consume()
        self.assertEqual((result["status"], result["changed"]), ("RELEASED", True))
        sequence = [event for event in fixture.events if event in (
            "parent.zero.terminal_before", "native.once", "parent.zero.terminal_after", "parent.cleanup",
            "proof.publish", "parent.verify_removed", "journal.RELEASE")]
        self.assertEqual(sequence, ["parent.zero.terminal_before", "native.once", "parent.zero.terminal_after",
            "parent.cleanup", "proof.publish", "native.once", "parent.verify_removed", "journal.RELEASE"])
        self.assertEqual(fixture.apply_count, 1)
        self.assertFalse(result["business_effect_success_claimed"])
        self.assertFalse(result["whole_stack_closure"])

    def test_second_consume_replays_same_proof_without_replacement_cleanup_or_release(self):
        fixture = ConsumptionBoundaries()
        first = fixture.keeper.consume()
        fixture.events.clear()
        second = fixture.keeper.consume()
        self.assertEqual(first["proof_sha256"], second["proof_sha256"])
        self.assertFalse(second["changed"])
        self.assertEqual(fixture.apply_count, 1)
        self.assertEqual(fixture.policy_count, 3)
        self.assertIn("parent.verify_removed", fixture.events)
        self.assertNotIn("parent.cleanup", fixture.events)
        self.assertNotIn("proof.publish", fixture.events)
        self.assertNotIn("journal.RELEASE", fixture.events)

    def test_zero_native_cleanup_and_publication_refusals_never_release(self):
        for failure in ("parent.zero.terminal_before", "native.once", "parent.zero.terminal_after",
                        "parent.cleanup", "proof.publish", "parent.verify_removed"):
            fixture = ConsumptionBoundaries(failure)
            with self.subTest(failure=failure), self.assertRaises(ValueError):
                fixture.keeper.consume()
            self.assertEqual(fixture.apply_count, 0)
            self.assertNotIn("journal.RELEASE", fixture.events)

    def test_failed_proof_publication_cannot_be_retried_as_fresh_cleanup(self):
        fixture = ConsumptionBoundaries("proof.publish")
        with self.assertRaises(ValueError):
            fixture.keeper.consume()
        self.assertTrue(fixture.removed)
        fixture.fail = None
        fixture.events.clear()
        with self.assertRaisesRegex(ValueError, "incomplete; no replacement capture"):
            fixture.keeper.consume()
        self.assertEqual(fixture.apply_count, 0)
        self.assertNotIn("parent.cleanup", fixture.events)

    def test_pending_intent_never_performs_cleanup_or_release(self):
        fixture = ConsumptionBoundaries("pending_intent")
        with self.assertRaisesRegex(ValueError, "pending; recovery is forbidden"):
            fixture.keeper.consume()
        self.assertFalse(fixture.removed)
        self.assertEqual(fixture.policy_count, 0)
        self.assertEqual(fixture.apply_count, 0)

    def test_replay_rejects_crossed_scope_proof_and_released_receipt(self):
        for change in ("scope", "proof", "receipt", "removed"):
            fixture = ConsumptionBoundaries()
            fixture.keeper.consume()
            if change == "scope":
                fixture.data["request"]["manager_scope"] = "system-manager-installed-gateway-v1"
            elif change == "proof":
                value = decode(fixture.files[fixture.custody.PROOF_FILE])
                value["bindings"] = dict(value["bindings"], lease_sha256="9" * 64)
                fixture.files[fixture.custody.PROOF_FILE] = canonical(value)
            elif change == "receipt":
                fixture.row["receipt"] = "9" * 64
            else:
                fixture.removed = False
            with self.subTest(change=change), self.assertRaises(ValueError):
                fixture.keeper.consume()
            self.assertEqual(fixture.apply_count, 1)

    def test_failure_domain_cannot_be_released_by_success_native_decision(self):
        for outcome in (0, 1, 2, 3, 5):
            fixture = ConsumptionBoundaries()
            fixture.decision["outcome"] = outcome
            with self.subTest(outcome=outcome), self.assertRaisesRegex(ValueError, "native terminal policy refused"):
                fixture.keeper.consume()
            self.assertFalse(fixture.removed)
            self.assertEqual(fixture.apply_count, 0)


def main():
    global _DATA
    if sys.argv[1:] == ["--captured-bundle"]:
        raw = sys.stdin.buffer.read((8 << 20) + 1)
        if not 0 < len(raw) <= 8 << 20:
            raise ValueError("bounded full Rust input required")
        _DATA = decode(raw)
    elif sys.argv[1:]:
        raise ValueError("unknown finite-control argument")
    captured()
    suite = unittest.TestSuite((unittest.defaultTestLoader.loadTestsFromTestCase(test_class()),
                               unittest.defaultTestLoader.loadTestsFromTestCase(LegacySuccessLifecycleControls)))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.skipped or result.expectedFailures or result.unexpectedSuccesses or not result.wasSuccessful():
        raise SystemExit(1)


if __name__ == "__main__":
    main()
