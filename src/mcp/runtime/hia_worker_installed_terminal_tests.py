# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Finite checks of the exact Rust-embedded source closure. No native execution."""
import ast
import copy
import hashlib
import json
import struct
import sys
import types
import unittest

DATA = json.load(sys.stdin)
PROFILE = "same-boot-legacy-worker-system-manager-installed-gateway-terminal-development-v1"
SCOPE = "system-manager-installed-gateway-legacy-terminal-v1"
INSTALLATION = "same-boot-system-manager-installed-gateway-development-v1"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def module(source, name):
    value = types.ModuleType(name)
    exec(compile(source, "<compiled-runtime-test:" + name + ">", "exec",
        dont_inherit=True, optimize=0), value.__dict__)
    return value


def closure(selected=None):
    selected = DATA["selected"] if selected is None else selected
    value = module(selected["custody"], "terminal_custody")
    value.setup(selected)
    return value


def receipt(policy, wire, operation, outcome):
    return (struct.pack("<8Q", int.from_bytes(policy.p.RESULT_MAGIC, "little"),
        1, 0, operation, outcome, operation, 0, 0)
        + wire[256:288] + b"e" * 32 + b"o" * 32
        + bytes.fromhex(policy.native.SOURCE_SHA) + wire[320:352] + wire[384:416])


class InstalledTerminalControls(unittest.TestCase):
    def test_complete_source_projection_preserves_original_and_inverse(self):
        declared = DATA["declaration"]
        self.assertEqual(declared["profile"], PROFILE)
        self.assertEqual(declared["manager_scope"], SCOPE)
        self.assertEqual(declared["installation_profile"], INSTALLATION)
        self.assertEqual(sha(DATA["policy_source"].encode()), declared["policy_source_sha256"])
        self.assertTrue(DATA["policy_source"].startswith(
            "hia-asm.v1 hepta.hia.program.v8 worker_terminal_outcome_policy_v1\n"))
        for name in ("capture", "terminal", "directory"):
            self.assertEqual(DATA["original"][name], DATA["selected"][name])
        for name, record in declared["sources"].items():
            before, after = DATA["original"][name], DATA["selected"][name]
            self.assertEqual(sha(before.encode()), record["source_sha256"])
            self.assertEqual(sha(after.encode()), record["output_sha256"])
            self.assertEqual(len(before.encode()), record["source_bytes"])
            self.assertEqual(len(after.encode()), record["output_bytes"])
            inverse = after
            for patch in reversed(record["patches"]):
                self.assertEqual(inverse.count(patch["after"]), patch["count"])
                inverse = inverse.replace(patch["after"], patch["before"])
            self.assertEqual(inverse, before)

    def test_wire_keeps_original_decoders_and_refuses_cross_domain_receipts(self):
        before = ast.parse(DATA["original"]["protocol"])
        after = ast.parse(DATA["selected"]["protocol"])
        functions = lambda tree: [ast.dump(node, include_attributes=False) for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.ClassDef))]
        self.assertEqual(functions(before), functions(after))
        policy = closure()
        old = module(DATA["original"]["protocol"], "old_terminal_protocol")
        self.assertEqual(policy.p.REQUEST_MAGIC, b"HHTURQ01")
        self.assertEqual(policy.p.RESULT_MAGIC, b"HHTURS01")
        wire = bytes(range(256)) * 12
        raw = receipt(policy, wire, 2, 4)
        self.assertEqual(policy.p.result(raw)["outcome"], 4)
        for magic in (old.RESULT_MAGIC, b"HHTSRS01", b"HHTURQ01"):
            with self.assertRaises(ValueError):
                policy.p.result(magic + raw[8:])
        with self.assertRaises(ValueError):
            old.result(raw)
        for changed in (raw[:-1], raw + b"\0"):
            with self.assertRaises(ValueError):
                policy.p.result(changed)

    def test_transport_accepts_only_bound_hia_outcomes_in_both_operations(self):
        policy = closure()
        wire = bytes(range(256)) * 12
        for operation in (1, 2):
            for outcome in (1, 2, 3, 4):
                raw = receipt(policy, wire, operation, outcome)
                self.assertEqual(policy.decision(raw, wire, operation)["outcome"], outcome)
            for outcome in (0, 5, (1 << 64) - 1):
                with self.assertRaises(ValueError):
                    policy.decision(receipt(policy, wire, operation, outcome), wire, operation)
        raw = receipt(policy, wire, 2, 4)
        # Every controlling header field, source pin, owner and lease binding remains checked.
        for offset, changed in ((8, 2), (16, 1), (24, 1), (40, 1), (48, 1), (56, 1)):
            candidate = bytearray(raw)
            struct.pack_into("<Q", candidate, offset, changed)
            with self.assertRaises(ValueError):
                policy.decision(bytes(candidate), wire, 2)
        for offset in (64, 160, 192, 224):
            candidate = bytearray(raw)
            candidate[offset] ^= 1
            with self.assertRaises(ValueError):
                policy.decision(bytes(candidate), wire, 2)

    def test_setup_requires_one_manager_domain_and_original_legacy_journal(self):
        policy = closure()
        self.assertEqual(policy.native.PROFILE, PROFILE)
        self.assertEqual(policy.native.COMPILER_PROFILES, {PROFILE: policy.native.COMPILER_SHA})
        self.assertEqual(policy.manager.PROFILE_SCOPES, {PROFILE: SCOPE})
        self.assertEqual(policy.manager.INSTALLATION_PROFILE, INSTALLATION)
        self.assertEqual(policy.core.REQUEST_SCHEMA, "hepta.hia.worker-release-terminal-request.v1")
        mutations = (
            ("manager", 'INSTALLED_SCOPE = "' + SCOPE + '"',
                'INSTALLED_SCOPE = "system-manager-installed-gateway-legacy-success-v1"'),
            ("manager", 'INSTALLATION_PROFILE = "' + INSTALLATION + '"',
                'INSTALLATION_PROFILE = "' + PROFILE + '"'),
            ("native", '\nPROFILE="' + PROFILE + '"', '\nPROFILE="' + INSTALLATION + '"'),
            ("protocol", 'REQUEST_MAGIC=b"HHTURQ01"', 'REQUEST_MAGIC=b"HHTFRQ01"'),
            ("terminal", "hepta.hia.worker-release-terminal-request.v1",
                "hepta.hia.worker-release-terminal-request.v2"),
        )
        for name, before, after in mutations:
            candidate = copy.deepcopy(DATA["selected"])
            self.assertEqual(candidate[name].count(before), 1)
            candidate[name] = candidate[name].replace(before, after)
            with self.assertRaises(ValueError):
                closure(candidate)

    def test_query_cannot_switch_the_original_selection_after_first_use(self):
        policy = closure()
        # Isolate the selection guard; complete owner validation is tested by Rust and the original suite.
        policy._original_query = lambda query: ("unchanged original bindings", "unchanged original ledger")
        query = {"terminal": {"selection": {"profile": PROFILE}}}
        expected = ("unchanged original bindings", "unchanged original ledger")
        self.assertEqual(policy.query(query), expected)
        self.assertEqual(policy.query(query), expected)
        for profile in (INSTALLATION,
                "same-boot-legacy-worker-system-manager-installed-gateway-success-development-v1",
                "same-boot-native-read-system-manager-installed-gateway-success-development-v1"):
            with self.assertRaises(ValueError):
                policy.query({"terminal": {"selection": {"profile": profile}}})
        self.assertEqual(policy._selected_manager_profile, PROFILE)
        self.assertEqual(policy.native.PROFILE, PROFILE)

    def test_start_only_removes_outcome_prediction_and_preserves_original_program(self):
        before, after = DATA["original_start"], DATA["selected_start"]
        record = DATA["declaration"]["start"]
        self.assertEqual(sha(before.encode()), record["source_sha256"])
        self.assertEqual(sha(after.encode()), record["output_sha256"])
        self.assertEqual(len(record["patches"]), 2)
        restored = after
        for patch in reversed(record["patches"]):
            self.assertEqual(patch["count"], 1)
            self.assertEqual(patch["after"], patch["before"].replace(" and rc != 0:", ":"))
            self.assertEqual(restored.count(patch["after"]), 1)
            restored = restored.replace(patch["after"], patch["before"])
        self.assertEqual(restored, before)
        ast.parse(after)

    def test_keeper_identity_stays_deterministic_with_a_separate_socket_domain(self):
        policy = closure()
        old = module(DATA["original"]["custody"], "old_terminal_custody")
        old.p = policy.p
        bindings = {"owner_sha256": "a" * 64, "job_id": "same-original-job"}
        nonce = "b" * 64
        actual = policy.socket_name(bindings, nonce)
        self.assertEqual(actual, policy.socket_name(bindings, nonce))
        self.assertTrue(actual.startswith("hepta-terminal-outcome-"))
        self.assertNotEqual(actual, old.socket_name(bindings, nonce))
        self.assertNotEqual(actual, policy.socket_name(bindings, "c" * 64))
        self.assertEqual(DATA["selected"]["custody"].count('b"U"'), 3)
        self.assertNotIn('b"R"', DATA["selected"]["custody"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
