# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Host-boundary unit tests; never start the observer or invoke an HIA image."""
from pathlib import Path
import hashlib
import contextlib
import io
import json
import os
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve(strict=True).parent
BRIDGE_PATH = HERE / "bridge_once.py"
BRIDGE_SOURCE = BRIDGE_PATH.read_bytes()
if len(BRIDGE_SOURCE) != 27485 or hashlib.sha256(BRIDGE_SOURCE).hexdigest() != "236860d852398615c3dddd6d06b7bdb87af728b8b969be6cd11746063374ddcd":
    raise RuntimeError("exact bridge source bytes required before host-test import")
# -B disables writes, not reads of an old cache. Compile the checked bytes
# directly and keep this private test module out of sys.modules.
host = types.ModuleType("saved_output_host_under_test")
host.__file__ = str(BRIDGE_PATH)
exec(compile(BRIDGE_SOURCE, str(BRIDGE_PATH), "exec"), host.__dict__)


class HostContractTests(unittest.TestCase):
    def test_json_rejects_duplicate_and_nonfinite_tokens(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                host.parse(raw)

    def test_only_exact_lowercase_sha_is_a_pin(self):
        self.assertTrue(host.valid_sha("a0" * 32))
        for value in (None, 0, "A" * 64, "g" * 64, "a" * 63, "a" * 65):
            with self.subTest(value=value):
                self.assertFalse(host.valid_sha(value))

    def test_pin_mismatch_is_not_an_observation(self):
        actual = {"bytes": 4, "sha256": host.sha(b"data")}
        host.pin_matches(actual, dict(actual))
        for expected in ({"bytes": 3, "sha256": actual["sha256"]},
                         {"bytes": 4, "sha256": "0" * 64},
                         {"bytes": True, "sha256": actual["sha256"]}):
            with self.subTest(expected=expected), self.assertRaises(ValueError):
                host.pin_matches(actual, expected)

    @unittest.skipUnless(os.name == "posix", "the candidate bridge is Linux-only")
    def test_file_aliases_are_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            source = root / "source"
            source.write_bytes(b"payload")
            link = root / "link"
            link.symlink_to(source)
            with self.assertRaises(ValueError):
                host.read_stable(link, 7)
            hard = root / "hard"
            os.link(source, hard)
            with self.assertRaises(ValueError):
                host.read_stable(source, 7)

    def test_read_limits_and_declared_fixed_basename(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            source = root / "packet.bin"
            source.write_bytes(b"1234")
            raw, pin = host.read_stable(source, 4)
            self.assertEqual(raw, b"1234")
            with self.assertRaises(ValueError):
                host.read_stable(source, 3)
            with self.assertRaises(ValueError):
                host.read_declared(root, {"name": "../packet.bin", "bytes": 4,
                                   "sha256": pin["sha256"]}, "packet.bin", 4)

    def test_create_only_output_never_overwrites(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary).resolve() / "record"
            host.save(path, b"first")
            with self.assertRaises(FileExistsError):
                host.save(path, b"second")
            self.assertEqual(path.read_bytes(), b"first")

    def test_packet_identity_is_not_external_provenance(self):
        packet = bytes(host.SOURCE_BYTES)
        value = {"schema": host.CUSTODY_SCHEMA, "kind": "SYNTHETIC_CONTROL",
                 "packet_sha256": host.sha(packet),
                 "original_adapter_sha256": host.sha(packet[:9988]),
                 "candidate_adapter_sha256": host.sha(packet[9988:19976]),
                 "upstream_output_receipt_sha256": "1" * 64,
                 "original_labels_receipt_sha256": "2" * 64,
                 "original_masks_receipt_sha256": "3" * 64}
        result = host.validate_custody(json.dumps(value).encode(), packet)
        self.assertTrue(result["packet_and_adapter_bytes_bound"])
        self.assertFalse(result["external_output_label_mask_custody_authenticated_here"])
        value["candidate_adapter_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            host.validate_custody(json.dumps(value).encode(), packet)

    def test_exact_bundle_and_fresh_local_contract_binding(self):
        digest = host.sha((HERE / "BUNDLE.json").read_bytes())
        root, data, receipt = host.load_bundle(digest)
        self.assertEqual(set(receipt["files"]), host.BUNDLE_FILES)
        with self.assertRaises(ValueError):
            host.load_bundle("0" * 64)
        previous = sys.modules.get("contract")
        stale = types.ModuleType("contract")
        stale.N = -1
        sys.modules["contract"] = stale
        try:
            reference, decoder = host.load_helpers(data, root)
            self.assertEqual(reference.N, 9988)
            self.assertEqual(decoder.OUTPUT_BYTES, 30220)
            self.assertIs(sys.modules["contract"], stale)
        finally:
            if previous is None:
                del sys.modules["contract"]
            else:
                sys.modules["contract"] = previous

    def test_limits_only_narrow_inherited_resources(self):
        r = host.resource
        limits = {r.RLIMIT_CORE: (r.RLIM_INFINITY, r.RLIM_INFINITY),
                  r.RLIMIT_CPU: (60, 120), r.RLIMIT_AS: (512 << 20, 768 << 20),
                  r.RLIMIT_STACK: (8 << 20, 16 << 20),
                  r.RLIMIT_FSIZE: (16 << 20, 32 << 20), r.RLIMIT_NOFILE: (40, 64)}
        affinity = {3, 8}

        def set_limit(which, pair):
            old = limits[which]
            self.assertLessEqual(pair[0], pair[1])
            for new, previous in zip(pair, old):
                if previous != r.RLIM_INFINITY:
                    self.assertLessEqual(new, previous)
            limits[which] = pair

        def set_affinity(pid, selected):
            self.assertEqual(pid, 0)
            self.assertTrue(selected <= affinity)
            affinity.intersection_update(selected)

        with patch.object(host.os, "sched_getaffinity", side_effect=lambda pid: set(affinity)), \
                patch.object(host.os, "sched_setaffinity", side_effect=set_affinity), \
                patch.object(r, "getrlimit", side_effect=lambda which: limits[which]), \
                patch.object(r, "setrlimit", side_effect=set_limit):
            observed = host.set_limits()
        self.assertEqual(affinity, {3})
        self.assertEqual(limits[r.RLIMIT_CPU], (60, 60))
        self.assertEqual(limits[r.RLIMIT_AS], (512 << 20, 512 << 20))
        self.assertEqual(limits[r.RLIMIT_NOFILE], (40, 40))
        self.assertFalse(observed["inherited_limits_widened"])

    def test_child_faults_remain_unknown_without_retry_or_adoption(self):
        # Fault injection tests only the host wait/record boundary. There is no
        # OS child, no native call and no execution of the integer reference.
        for fault in ("timeout", "wait_interrupted", "exit_error", "invalid_stdout"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                os.chmod(root, 0o700)
                packet = bytes(host.SOURCE_BYTES)
                packet_pin = host.save(root / "packet.bin", packet)
                custody = {"schema": host.CUSTODY_SCHEMA, "kind": "SYNTHETIC_CONTROL",
                           "packet_sha256": host.sha(packet), "original_adapter_sha256": host.sha(packet[:9988]),
                           "candidate_adapter_sha256": host.sha(packet[9988:19976]),
                           "upstream_output_receipt_sha256": "1" * 64,
                           "original_labels_receipt_sha256": "2" * 64,
                           "original_masks_receipt_sha256": "3" * 64}
                custody_pin = host.save_json(root / "PACKET_CUSTODY.json", custody)
                context_pin = host.save_json(root / "HOST_CONTEXT.json", {})

                def declared(name, pin):
                    return {"name": name, "bytes": pin["bytes"], "sha256": pin["sha256"]}

                request = {"schema": host.REQUEST_SCHEMA, "profile": host.PROFILE, "execute": True,
                           "packet": declared("packet.bin", packet_pin),
                           "custody": declared("PACKET_CUSTODY.json", custody_pin),
                           "host_context": declared("HOST_CONTEXT.json", context_pin)}
                request_pin = host.save_json(root / "REQUEST.json", request)
                data = {host.PREFIX + "native_observer.py": b"not executed in fault injection\n",
                        host.PREFIX + "qualified_v412.image.bin": b"not loaded"}
                reference = types.SimpleNamespace(expected_buffers=lambda raw: (
                    {"status": 9, "valid_data": False}, b"\xa5" * host.OUTPUT_BYTES,
                    b"\x6d" * host.WORKSPACE_BYTES))
                children = []

                class Child:
                    pid = 424242  # Explicitly simulated, never a live OS child.

                    def __init__(self, argv, **kwargs):
                        self.waits, self.kills = 0, 0
                        children.append(self)
                        if fault == "exit_error":
                            kwargs["stderr"].write(b"original child failure\n")
                        elif fault == "invalid_stdout":
                            kwargs["stdout"].write(b"{not JSON}\n")

                    def wait(self, timeout=None):
                        self.waits += 1
                        if self.waits == 1 and fault == "timeout":
                            raise host.subprocess.TimeoutExpired("fixed child", 20)
                        if self.waits == 1 and fault == "wait_interrupted":
                            raise KeyboardInterrupt("simulated wait interruption")
                        return -9 if self.kills else 1 if fault == "exit_error" else 0

                    def poll(self):
                        return None if not self.kills else -9

                    def kill(self):
                        self.kills += 1

                argv = [str(HERE / "bridge_once.py"), "--request", str(root / "REQUEST.json"),
                        request_pin["sha256"], "a" * 64]
                old_cwd = Path.cwd()
                try:
                    os.chdir(root)
                    with patch.object(sys, "argv", argv), \
                            patch.object(host, "set_limits", return_value={"simulated": True}), \
                            patch.object(host, "load_bundle", return_value=(HERE.parents[1], data, {"simulated": True})), \
                            patch.object(host, "observe_context", return_value={}), \
                            patch.object(host, "load_helpers", return_value=(reference, None)), \
                            patch.object(host.subprocess, "Popen", side_effect=Child) as launch, \
                            contextlib.redirect_stdout(io.StringIO()):
                        code = host.main()
                    self.assertEqual(launch.call_count, 1)
                finally:
                    os.chdir(old_cwd)
                self.assertEqual(code, 1)
                result = json.loads((root / "event/RESULT.json").read_bytes())
                self.assertFalse(result["complete"])
                self.assertEqual(result["status"], "FAILED_OUTCOME_NOT_ADMITTED")
                self.assertIsNone(result["review"])
                self.assertFalse(result["full_quality_established"])
                self.assertFalse(result["automatic_adoption"])
                self.assertEqual(result["retained_candidates"], 0)
                self.assertEqual(result["process"]["attempted"], 1)
                self.assertEqual(result["process"]["accepted_records"], 0)
                self.assertIsNone(result["process"]["native_calls_on_abnormal_child"])
                self.assertEqual(result["process"]["automatic_retries"], 0)
                self.assertTrue((root / "event/CHILD.stdout.bin").is_file())
                self.assertTrue((root / "event/CHILD.stderr.bin").is_file())
                if fault in ("timeout", "wait_interrupted"):
                    self.assertEqual(children[0].kills, 1)
                    self.assertEqual(children[0].waits, 2)


if __name__ == "__main__":
    unittest.main()
