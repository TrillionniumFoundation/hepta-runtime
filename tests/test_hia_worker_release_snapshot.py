#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source controls for the read-only snapshot boundary, not installed qualification."""
from hashlib import sha256
import copy
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("snapshot", ROOT / "tests/hia_worker_release_snapshot.py")
snapshot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(snapshot)
runtime = snapshot.module((ROOT / "src/mcp/runtime/hia_worker_entry.py").read_bytes(),
                          ROOT / "src/mcp/runtime/hia_worker_entry.py", "snapshot_test_runtime")
INSTALL = Path("/private/snapshot-test-installation")
SOURCE = Path("/private/snapshot-test-source")
PACKAGE = Path("/private/snapshot-test-package.hiapack")
DIGEST = "1" * 64


def result_fixture():
    """Parser-only invented receipt; never executed, written as a subject or qualified."""
    table = {}
    value = {"schema": "hepta.hia.native-worker-install.v1", "installed": True,
             "source_attested": True, "production_activated": False, "package_sha256": DIGEST}
    pairs = [("native_helpers_manifest", "native_helpers_sha256", "worker.json"),
             ("python_executable", "native_worker_executable_sha256", "hia-agent-worker"),
             ("hia_controller_manifest", "hia_controller_sha256",
              "controller/" + "2" * 64 + "/hia-controller.json")]
    for kind in snapshot.KINDS:
        stem = "native_" + kind.replace("-", "_") + "_worker"
        pairs.append((stem + "_manifest", stem + "_sha256", kind + "-worker.json"))
    for locator, digest, name in pairs:
        value[locator], value[digest] = str(INSTALL / name), DIGEST
        table[name] = {"path": name, "bytes": 1, "sha256": DIGEST, "mode": 0o400}
    return value, table


def process_fixture():
    return {"schema": "hepta.hia.typed-current-native-install-observation.v1",
            "command": ["/private/depot/hia-worker-install", "--output", str(INSTALL),
                        "--compiler", "/private/compiler.bin", "--cold-report", "/private/cold.json",
                        "--package", str(PACKAGE), "--package-sha256", DIGEST,
                        "--source", str(SOURCE), "--timeout-seconds", "3600"],
            "entry_sha256": DIGEST, "work_timeout_seconds": 3600,
            "observer_timeout_seconds": 3603, "cleanup_limit_seconds": 3,
            "started_ns": 7, "production_activated": False, "executable_memfd_seals": 15,
            "pid": 19, "returncode": 0, "leader_terminal": True, "process_group_terminal": True,
            "terminal": True, "elapsed_ns": 10, "stdout": snapshot.pin(b"parser-only"),
            "stderr": snapshot.pin(b"")}


class ReceiptControls(unittest.TestCase):
    def accept(self, value, table):
        return snapshot.install_result(snapshot.wire(value), INSTALL, DIGEST, table)

    def test_original_closed_result_shape_is_consumed(self):
        value, table = result_fixture()
        self.assertEqual(self.accept(value, table), value)

    def test_missing_and_extra_fields_are_refused(self):
        original, table = result_fixture()
        for key in original:
            with self.subTest(missing=key):
                changed = dict(original)
                del changed[key]
                with self.assertRaises(ValueError):
                    self.accept(changed, table)
        changed = dict(original, runtime_config="/private/unadmitted.json")
        with self.assertRaises(ValueError):
            self.accept(changed, table)

    def test_installation_truth_types_and_package_are_not_inferred(self):
        original, table = result_fixture()
        for key, values in {"schema": ["other"], "installed": [False, 1],
                            "source_attested": [False, 1], "production_activated": [True, 0],
                            "package_sha256": ["2" * 64]}.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    changed = dict(original, **{key: value})
                    with self.assertRaises(ValueError):
                        self.accept(changed, table)

    def test_every_native_profile_and_entry_pin_must_match_complete_inventory(self):
        original, table = result_fixture()
        for key in original:
            if key.endswith("_sha256") and key != "package_sha256":
                with self.subTest(key=key):
                    with self.assertRaises(ValueError):
                        self.accept(dict(original, **{key: "3" * 64}), table)
        for name in table:
            with self.subTest(absent=name):
                omitted = dict(table)
                del omitted[name]
                with self.assertRaises(ValueError):
                    self.accept(original, omitted)

    def test_controller_and_profile_paths_cannot_leave_installation(self):
        original, table = result_fixture()
        for key in ["hia_controller_manifest", "native_helpers_manifest", "python_executable"]:
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    self.accept(dict(original, **{key: "/other/" + Path(original[key]).name}), table)

    def test_duplicate_json_and_nonfinite_numbers_are_refused(self):
        for raw in [b'{"x":1,"x":1}', b'{"x":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}']:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                snapshot.document(raw)

    def test_false_integer_stream_pin_is_refused(self):
        value = snapshot.pin(b"x")
        value["bytes"] = True
        self.assertFalse(snapshot.byte_pin(value, b"x"))


class ProcessControls(unittest.TestCase):
    def accept(self, value, roots=()):
        return snapshot.install_process(snapshot.wire(value), b"parser-only", PACKAGE,
                                        DIGEST, SOURCE, INSTALL, list(roots))

    def test_original_terminal_observation_is_consumed_without_dispatch(self):
        value = process_fixture()
        self.assertEqual(self.accept(value)[0], value)

    def test_failure_unknown_or_incomplete_terminal_cannot_be_promoted(self):
        original = process_fixture()
        for key, values in {"returncode": [1, -15, None, False], "terminal": [False, 1],
                            "leader_terminal": [False, 1], "process_group_terminal": [False, 1],
                            "production_activated": [True, 0]}.items():
            for value in values:
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    self.accept(dict(original, **{key: value}))

    def test_original_deadlines_and_memfd_seals_are_unchanged(self):
        original = process_fixture()
        for key in ["work_timeout_seconds", "observer_timeout_seconds",
                    "cleanup_limit_seconds", "executable_memfd_seals"]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.accept(dict(original, **{key: original[key] + 1}))

    def test_full_stdout_and_empty_stderr_are_bound(self):
        original = process_fixture()
        for key, value in [("stdout", snapshot.pin(b"changed")), ("stderr", snapshot.pin(b"error")),
                           ("stdout", {"bytes": 11}), ("stderr", {})]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.accept(dict(original, **{key: value}))

    def test_original_source_package_output_and_timeout_cannot_be_substituted(self):
        original = process_fixture()
        for index in [0, 1, 2, 3, 5, 7, 8, 9, 10, 11, 12, 13, 14]:
            changed = copy.deepcopy(original)
            changed["command"][index] += "-changed"
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.accept(changed)

    def test_readonly_roots_are_exact_original_arguments(self):
        value = process_fixture()
        value["command"] += ["--readonly-artifact-root", "/private/root"]
        self.accept(value, ["/private/root"])
        with self.assertRaises(ValueError):
            self.accept(value)
        with self.assertRaises(ValueError):
            self.accept(value, ["/private/other"])

    def test_added_success_fields_and_nonfinite_lifetime_are_refused(self):
        for changed in [dict(process_fixture(), success=True),
                        dict(process_fixture(), elapsed_ns=3603 * 10**9 + 1),
                        dict(process_fixture(), elapsed_ns=0),
                        dict(process_fixture(), pid=True),
                        dict(process_fixture(), started_ns=0)]:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.accept(changed)


class StoreControls(unittest.TestCase):
    def setUp(self):
        self.members = {"a": {"mode": 0o400, "bytes": 1, "sha256": DIGEST, "offset": 200},
                        "b": {"mode": 0o500, "bytes": 2, "sha256": "2" * 64, "offset": 201}}
        self.inventory = {"files": [{"path": "store/" + DIGEST + "/" + name,
                                    **{key: row[key] for key in ("mode", "bytes", "sha256")}}
                                   for name, row in self.members.items()],
                          "directories": [{"path": "", "mode": 0o700},
                                          {"path": "store/" + DIGEST, "mode": 0o700}]}

    def test_complete_collection_member_set_is_required(self):
        snapshot.store_members(self.inventory, self.members, DIGEST)
        for files in [self.inventory["files"][:1],
                      self.inventory["files"] + [{"path": "store/" + DIGEST + "/c"}]]:
            with self.subTest(files=files), self.assertRaises(ValueError):
                snapshot.store_members(dict(self.inventory, files=files), self.members, DIGEST)

    def test_installed_modes_bytes_and_pins_cannot_be_relabeled(self):
        for key, value in [("mode", 0o600), ("bytes", True), ("sha256", "3" * 64)]:
            changed = copy.deepcopy(self.inventory)
            changed["files"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                snapshot.store_members(changed, self.members, DIGEST)

    def test_unexpected_subdirectories_are_not_ignored(self):
        changed = copy.deepcopy(self.inventory)
        changed["directories"].append({"path": "store/" + DIGEST + "/extra", "mode": 0o700})
        with self.assertRaises(ValueError):
            snapshot.store_members(changed, self.members, DIGEST)

    def test_narrow_collection_header_bounds_apply_before_original_reader(self):
        original = types.SimpleNamespace(collection_members=mock.Mock(side_effect=AssertionError("must not read")))
        for volumes, members, size in [(0, 1, 201), (5, 1, 201), (1, 0, 201),
                                       (1, 385, 201), (2, 401, 201), (4, 3, 201),
                                       (1, 1, 202)]:
            raw = struct.pack("<8s7Q", b"HIASET01", 1, volumes, members, 201, size, 1, 0) + bytes(137)
            with self.subTest(volumes=volumes, members=members, size=size), self.assertRaises(ValueError):
                snapshot.collection(raw, sha256(raw).hexdigest(), original)
        original.collection_members.assert_not_called()

    def test_collection_limit_and_explicit_sha_cannot_be_bypassed(self):
        raw = struct.pack("<8s7Q", b"HIASET01", 1, 1, 1, 201, 201, 1, 0) + bytes(137)
        original = types.SimpleNamespace(collection_members=mock.Mock(side_effect=AssertionError("must not read")))
        with self.assertRaises(ValueError):
            snapshot.collection(raw, "2" * 64, original)
        with mock.patch.object(snapshot, "MAX_COLLECTION", 200), self.assertRaises(ValueError):
            snapshot.collection(raw, sha256(raw).hexdigest(), original)
        original.collection_members.assert_not_called()


def collection_fixture(group_sizes):
    """Synthetic complete wire framing; no executable or installation evidence."""
    volumes, rows, all_rows = [], [], []
    ordinal = 0
    for number, count in enumerate(group_sizes):
        body = bytearray(struct.pack("<8s2Q", b"HIAREL01" if count <= 256 else b"HIAREL02", count, 0))
        group = []
        for _ in range(count):
            name = ("member-%04d" % ordinal).encode()
            content = b"[" + struct.pack("<Q", ordinal) + b"]"
            mode = 0o500 if ordinal % 2 else 0o400
            body.extend(struct.pack("<3Q", len(name), mode, len(content)))
            body.extend(name)
            group.append((name, mode, content, number, len(body)))
            body.extend(content)
            ordinal += 1
        volumes.append(bytes(body)); rows.append(group); all_rows.extend(group)
    manifest = 64 + 64 * len(volumes) + sum(72 + len(row[0]) for row in all_rows)
    size = manifest + sum(map(len, volumes))
    header = struct.pack("<8s7Q", b"HIASET01", 1, len(volumes), ordinal, manifest,
                         size, sum(len(row[2]) for row in all_rows), 0)
    descriptors, entries, members, volume_rows = [], [], {}, []
    offset, first = manifest, 0
    for body, group in zip(volumes, rows):
        digest = sha256(body).digest()
        descriptors.append(struct.pack("<4Q", offset, len(body), first, len(group)) + digest)
        volume_rows.append({"offset": offset, "bytes": len(body), "first_member": first,
                            "files": len(group), "sha256": digest.hex()})
        for name, mode, content, number, relative in group:
            digest = sha256(content).digest()
            entries.append(struct.pack("<5Q", len(name), mode, len(content), number, relative) + digest + name)
            members[name.decode()] = {"mode": mode, "bytes": len(content),
                                      "offset": offset + relative, "sha256": digest.hex()}
        first += len(group); offset += len(body)
    raw = header + b"".join(descriptors + entries + volumes)
    assert len(raw) == size
    review = {"volumes": len(volumes), "members": ordinal, "manifest_bytes": manifest,
              "payload_bytes": sum(len(row[2]) for row in all_rows), "volume_rows": volume_rows}
    return raw, members, review


class CollectionPartitionControls(unittest.TestCase):
    def reader(self, raw, members, review):
        def read(observed, expected):
            self.assertEqual(observed, raw)
            self.assertEqual(expected, sha256(raw).hexdigest())
            return copy.deepcopy(members), copy.deepcopy(review)
        return types.SimpleNamespace(collection_members=mock.Mock(side_effect=read))

    def test_complete_389_and_400_members_cross_volumes_without_raising_single_volume_bound(self):
        for groups in [(1,), (256,), (384,), (384, 5), (200, 189), (384, 16), (100, 100, 100, 100)]:
            raw, members, review = collection_fixture(groups)
            original = self.reader(raw, members, review)
            with self.subTest(groups=groups):
                actual, summary = snapshot.collection(raw, sha256(raw).hexdigest(), original)
                self.assertEqual(actual, members)
                self.assertEqual(summary["members"], sum(groups))
                self.assertEqual(summary["volumes"], len(groups))
                self.assertEqual(summary["manifest_sha256"], sha256(raw[:review["manifest_bytes"]]).hexdigest())
                original.collection_members.assert_called_once()
                for row in actual.values():
                    content = raw[row["offset"]:row["offset"] + row["bytes"]]
                    self.assertEqual(sha256(content).hexdigest(), row["sha256"])
                    self.assertEqual(content[:1] + content[-1:], b"[]")

    def test_401_total_385_in_any_volume_and_empty_volumes_fail_before_original_reader(self):
        for groups in [(385,), (385, 4), (4, 385), (384, 17), (0, 389), (389, 0)]:
            raw, _, _ = collection_fixture(groups)
            original = types.SimpleNamespace(collection_members=mock.Mock(side_effect=AssertionError("must not read")))
            with self.subTest(groups=groups), self.assertRaises(ValueError):
                snapshot.collection(raw, sha256(raw).hexdigest(), original)
            original.collection_members.assert_not_called()

    def test_volume_descriptors_cannot_omit_overlap_or_reassign_members_or_bytes(self):
        raw, _, review = collection_fixture((384, 5))
        changes = [(64, review["volume_rows"][0]["offset"] + 1),
                   (64 + 8, (256 << 20) + 1), (64 + 16, 1), (64 + 24, 383),
                   (128, review["volume_rows"][1]["offset"] - 1),
                   (128 + 8, review["volume_rows"][1]["bytes"] - 1),
                   (128 + 16, 383), (128 + 24, 4)]
        for position, value in changes:
            changed = bytearray(raw); struct.pack_into("<Q", changed, position, value)
            changed = bytes(changed)
            original = types.SimpleNamespace(collection_members=mock.Mock(side_effect=AssertionError("must not read")))
            with self.subTest(position=position, value=value), self.assertRaises(ValueError):
                snapshot.collection(changed, sha256(changed).hexdigest(), original)
            original.collection_members.assert_not_called()

    def test_reader_receipt_must_match_every_actual_volume_and_header_field(self):
        raw, members, review = collection_fixture((384, 5))
        changes = []
        for key in ("volumes", "members", "manifest_bytes", "payload_bytes"):
            changes.append({**review, key: review[key] + 1})
        for key, value in [("files", 385), ("files", True), ("first_member", 1),
                           ("offset", 1), ("bytes", 1), ("sha256", "0" * 64)]:
            changed = copy.deepcopy(review); changed["volume_rows"][0][key] = value
            changes.append(changed)
        changes.extend([{**review, "volume_rows": review["volume_rows"][:1]},
                        {**review, "synthetic_evidence": True}])
        for index, changed in enumerate(changes):
            original = self.reader(raw, members, changed)
            with self.subTest(index=index), self.assertRaises(ValueError):
                snapshot.collection(raw, sha256(raw).hexdigest(), original)
            original.collection_members.assert_called_once()


@unittest.skipUnless(hasattr(os, "O_PATH"), "the installed capture contract is Linux-only")
class PhysicalControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-snapshot-control-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.file = self.root / "ordinary"
        self.file.write_bytes(b"original")
        self.file.chmod(0o600)

    def test_capture_and_recheck_preserve_complete_byte_and_physical_identity(self):
        raw, row = snapshot.capture(runtime, self.file, 64, single=True)
        self.assertEqual(raw, b"original")
        snapshot.recheck(runtime, row)
        self.assertEqual(row["physical"], list(snapshot.stamp(self.file.stat())))

    def test_same_bytes_at_replaced_inode_are_rejected(self):
        _, row = snapshot.capture(runtime, self.file, 64)
        replacement = self.root / "replacement"
        replacement.write_bytes(b"original")
        replacement.chmod(0o600)
        os.replace(replacement, self.file)
        with self.assertRaises(ValueError):
            snapshot.recheck(runtime, row)

    def test_changed_content_and_modes_are_rejected(self):
        _, row = snapshot.capture(runtime, self.file, 64)
        self.file.write_bytes(b"mutation")
        with self.assertRaises(ValueError):
            snapshot.recheck(runtime, row)
        self.file.chmod(0o666)
        with self.assertRaises(ValueError):
            snapshot.capture(runtime, self.file, 64)

    def test_symlink_and_fifo_are_rejected_without_following_or_blocking(self):
        link = self.root / "link"
        link.symlink_to(self.file)
        with self.assertRaises((ValueError, OSError)):
            snapshot.capture(runtime, link, 64)
        fifo = self.root / "fifo"
        os.mkfifo(fifo, 0o600)
        with self.assertRaises(ValueError):
            snapshot.capture(runtime, fifo, 64)

    def test_single_link_anchor_policy_is_not_silently_relaxed(self):
        os.link(self.file, self.root / "alias")
        with self.assertRaises(ValueError):
            snapshot.capture(runtime, self.file, 64, single=True)
        raw, _ = snapshot.capture(runtime, self.file, 64, single=False)
        self.assertEqual(raw, b"original")

    def test_empty_stream_exception_and_original_extent_bound_are_explicit(self):
        empty = self.root / "empty"
        empty.write_bytes(b"")
        with self.assertRaises(ValueError):
            snapshot.capture(runtime, empty, 4)
        self.assertEqual(snapshot.capture(runtime, empty, 4, empty=True)[0], b"")
        with self.assertRaises(ValueError):
            snapshot.capture(runtime, self.file, 7)

    def test_full_inventory_includes_root_and_every_regular_file(self):
        (self.root / "sub").mkdir(mode=0o700)
        (self.root / "sub" / "a").write_bytes(b"a")
        with runtime._hr_root(str(self.root)) as fd:
            value, physical = snapshot.inventory(runtime, fd)
        self.assertEqual([row["path"] for row in value["directories"]], ["", "sub"])
        self.assertEqual([row["path"] for row in value["files"]], ["ordinary", "sub/a"])
        self.assertEqual([row["path"] for row in physical["files"]], ["ordinary", "sub/a"])

    def test_full_inventory_rejects_symlinks_and_existing_oversize_files(self):
        link = self.root / "link"
        link.symlink_to(self.file)
        with runtime._hr_root(str(self.root)) as fd, self.assertRaises(ValueError):
            snapshot.inventory(runtime, fd)
        link.unlink()
        with self.file.open("wb") as stream:
            stream.truncate((64 << 20) + 1)
        with runtime._hr_root(str(self.root)) as fd, self.assertRaises(ValueError):
            snapshot.inventory(runtime, fd)

    def test_inventory_bound_is_not_increased_to_fit_extra_inputs(self):
        for index in range(767):
            (self.root / ("member-" + str(index))).write_bytes(b"")
        with runtime._hr_root(str(self.root)) as fd:
            installed, physical = snapshot.inventory(runtime, fd)
        self.assertEqual(len(installed["files"]), 768)
        self.assertEqual(len(physical["files"]), 768)
        (self.root / "member-overflow").write_bytes(b"")
        with runtime._hr_root(str(self.root)) as fd, self.assertRaises(ValueError):
            snapshot.inventory(runtime, fd)

    def test_new_evidence_cannot_replace_an_existing_file(self):
        with self.assertRaises(FileExistsError):
            snapshot.write_new(self.file, b"replacement")
        self.assertEqual(self.file.read_bytes(), b"original")


class SourceControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-snapshot-source-control-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.file = self.root / "component.py"
        self.file.write_bytes(b"VALUE = 1\n")
        self.file.chmod(0o644)
        def git(*words):
            environment = dict(os.environ, GIT_CONFIG_NOSYSTEM="1",
                               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_COUNT="0")
            for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
                environment.pop(name, None)
            return subprocess.check_output(["/usr/bin/git", "-C", str(self.root), *words],
                                           stderr=subprocess.DEVNULL, env=environment)
        self.git = git
        git("init", "-q")
        git("add", "component.py")
        git("-c", "user.name=Snapshot Test", "-c", "user.email=snapshot-test@example.invalid",
            "commit", "-qm", "parser-only source control")
        self.head = git("rev-parse", "HEAD").decode().strip()
        self.tree = git("rev-parse", "HEAD^{tree}").decode().strip()

    def test_exact_clean_source_and_blob_are_required(self):
        snapshot.source_identity(self.root, self.head, self.tree)
        self.assertEqual(snapshot.source_bytes(self.root, self.head, "component.py"), b"VALUE = 1\n")

    def test_wrong_source_commit_or_tree_are_refused(self):
        for head, tree in [("1" * 40, self.tree), (self.head, "2" * 40)]:
            with self.subTest(head=head, tree=tree), self.assertRaises(ValueError):
                snapshot.source_identity(self.root, head, tree)

    def test_dirty_or_untracked_source_is_not_accepted_as_clean(self):
        self.file.write_bytes(b"VALUE = 2\n")
        with self.assertRaises(ValueError):
            snapshot.source_identity(self.root, self.head, self.tree)
        with self.assertRaises(ValueError):
            snapshot.source_bytes(self.root, self.head, "component.py")
        self.file.write_bytes(b"VALUE = 1\n")
        (self.root / "untracked").write_bytes(b"x")
        with self.assertRaises(ValueError):
            snapshot.source_identity(self.root, self.head, self.tree)

    def test_source_executable_mode_and_symlink_are_bound(self):
        self.file.chmod(0o755)
        with self.assertRaises(ValueError):
            snapshot.source_bytes(self.root, self.head, "component.py")
        self.file.unlink()
        self.file.symlink_to("absent")
        with self.assertRaises((ValueError, OSError)):
            snapshot.source_bytes(self.root, self.head, "component.py")

    def test_source_capture_refuses_oversize_before_reading(self):
        with self.file.open("wb") as stream:
            stream.truncate((4 << 20) + 1)
        with mock.patch.object(snapshot.os, "pread", side_effect=AssertionError("must not read")), \
                self.assertRaises(ValueError):
            snapshot.source_bytes(self.root, self.head, "component.py")

    def test_source_capture_refuses_replaced_named_inode(self):
        original = os.pread
        replaced = False
        def read(fd, count, offset):
            nonlocal replaced
            raw = original(fd, count, offset)
            if not replaced:
                replaced = True
                replacement = self.root / "replacement.py"
                replacement.write_bytes(b"VALUE = 1\n")
                replacement.chmod(0o644)
                os.replace(replacement, self.file)
            return raw
        with mock.patch.object(snapshot.os, "pread", side_effect=read), self.assertRaises(ValueError):
            snapshot.source_bytes(self.root, self.head, "component.py")

    def test_original_readback_extraction_does_not_run_builder_top_level(self):
        collection = b"""
raise AssertionError("builder top level must never execute")
COLLECTION_LIMIT = 1073872896
COLLECTION_MANIFEST_LIMIT = 131072
COLLECTION_VOLUME_LIMIT = 268435456
def collection_members(raw, expected_sha256):
    return raw, expected_sha256
"""
        lifetime = b"""
raise AssertionError("builder top level must never execute")
def _process_group_absent(pid):
    return True
def _wait_process_group(child, command, deadline_ns, timeout):
    return None
def _cleanup_process_group(child, record):
    return False
"""
        readers = snapshot.readers(collection, lifetime)
        self.assertEqual(readers.collection_members(b"x", DIGEST), (b"x", DIGEST))
        with self.assertRaises(ValueError):
            snapshot.readers(collection, b"")
        with self.assertRaises(ValueError):
            snapshot.readers(collection + b"\ndef collection_members(raw, expected_sha256): pass\n", lifetime)


def entry_fixture(identity_override=None, identity_frame=None):
    """Synthetic ELF framing only. Never executed or used to export a subject."""
    profile = b'{"synthetic-control":true}\n'
    launcher = b"synthetic framing control, never executable"
    identity = {"worker_sha256": "2" * 64, "backend_sha256": "3" * 64,
                "catalog_sha256": DIGEST, "native_helpers_sha256": sha256(profile).hexdigest()}
    identity.update(identity_override or {})
    artifact = b"HIARAC01" + b"0" * 64 + struct.pack("<2Q", 2, 0) + b"[]"
    capsule = struct.pack("<8s6Q", b"HIANCP01", 1, 1, 0, 0, 0, len(artifact)) + bytes(48) + artifact
    release = "store/" + DIGEST
    descriptor = {"schema": "hepta.hia.evaluate-full-worker.v1",
                  "launcher": release + "/hia-agent-evaluate-full-launcher",
                  "launcher_sha256": sha256(launcher).hexdigest(), "release": release,
                  "capsule": "evaluate-full-worker-capsule.bin", "capsule_sha256": sha256(capsule).hexdigest()}
    parts = [b"worker.json\0", profile, release.encode() + b"\0",
             b"evaluate-full-worker-capsule.bin\0" + sha256(capsule).hexdigest().encode() + b"\0",
             launcher, identity_frame or snapshot.wire(identity, True), *([b""] * 5)]
    offsets, chunks, cursor = [], [], 104
    for part in parts:
        offsets.append(cursor)
        chunks.append(struct.pack("<Q", len(part)) + part)
        cursor += 8 + len(part)
    config = b"HIAWEC01" + struct.pack("<12Q", cursor, *offsets) + b"".join(chunks)
    length = 184 + len(config) + 8
    header = b"\x7fELF\x02\x01\x01\x00" + bytes(8)
    header += struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x4000b0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    header += struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, length, length, 4096)
    header += struct.pack("<IIQQQQQQ", 0x6474e551, 6, 0, 0, 0, 0, 0, 16)
    raw = {"entry": header + bytes(8) + config + struct.pack("<Q", len(config)),
           "profile": profile, "launcher": launcher, "descriptor": snapshot.wire(descriptor), "capsule": capsule}
    rows = {name: snapshot.pin(data) for name, data in raw.items()}
    return raw, rows, identity, config


class EntryControls(unittest.TestCase):
    def test_complete_entry_configuration_and_native_identity_are_bound(self):
        raw, rows, identity, config = entry_fixture()
        self.assertEqual(snapshot.entry_closure(runtime, raw, rows, DIGEST, DIGEST, []),
                         (identity, sha256(config).hexdigest(), snapshot.wire(identity, True)))

    def test_missing_or_extra_identity_fields_cannot_be_admitted(self):
        raw, rows, _, _ = entry_fixture({"unexpected": DIGEST})
        with self.assertRaises(ValueError):
            snapshot.entry_closure(runtime, raw, rows, DIGEST, DIGEST, [])

    def test_identity_must_be_original_canonical_bytes(self):
        _, _, identity, _ = entry_fixture()
        raw, rows, _, _ = entry_fixture(identity_frame=json.dumps(identity, indent=2).encode())
        with self.assertRaises(ValueError):
            snapshot.entry_closure(runtime, raw, rows, DIGEST, DIGEST, [])

    def test_catalog_profile_and_artifact_scope_cannot_be_changed(self):
        raw, rows, _, _ = entry_fixture()
        for catalog, roots in [("2" * 64, []), (DIGEST, ["/private/extra"])]:
            with self.subTest(catalog=catalog, roots=roots), self.assertRaises(ValueError):
                snapshot.entry_closure(runtime, raw, rows, DIGEST, catalog, roots)
        raw, rows, _, _ = entry_fixture({"native_helpers_sha256": "4" * 64})
        with self.assertRaises(ValueError):
            snapshot.entry_closure(runtime, raw, rows, DIGEST, DIGEST, [])

    def test_descriptor_and_held_entry_are_cross_checked(self):
        raw, rows, _, _ = entry_fixture()
        descriptor = snapshot.document(raw["descriptor"])
        descriptor["launcher_sha256"] = "4" * 64
        raw["descriptor"] = snapshot.wire(descriptor)
        with self.assertRaises(ValueError):
            snapshot.entry_closure(runtime, raw, rows, DIGEST, DIGEST, [])
        raw, rows, _, _ = entry_fixture()
        raw["profile"] += b" "
        with self.assertRaises(ValueError):
            snapshot.entry_closure(runtime, raw, rows, DIGEST, DIGEST, [])


@unittest.skipUnless(hasattr(os, "memfd_create") and hasattr(os, "O_PATH"), "Linux memfd capture")
class ProbeTerminalControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-snapshot-probe-control-")
        self.addCleanup(self.temporary.cleanup)
        self.output = Path(self.temporary.name) / "observation"
        self.image = b"\x7fELF\x02\x01\x01" + bytes(20)

    def test_unknown_cleanup_has_no_terminal_stream_attestation(self):
        child = types.SimpleNamespace(pid=999001, returncode=None)
        original = types.SimpleNamespace(
            _wait_process_group=mock.Mock(side_effect=subprocess.TimeoutExpired(["parser-only"], 120)),
            _cleanup_process_group=mock.Mock(return_value=False))
        with mock.patch.object(snapshot.subprocess, "Popen", return_value=child), \
                self.assertRaises(subprocess.TimeoutExpired):
            snapshot.native_probe(runtime, original, self.output, ["/parser-only"], self.image)
        record = snapshot.document((self.output / "process.json").read_bytes())
        self.assertIs(record["terminal"], False)
        self.assertIs(record["process_group_terminal"], False)
        self.assertNotIn("stdout", record)
        self.assertNotIn("stderr", record)
        self.assertIs(record["worker_dispatched"], False)

    def test_timeout_cleanup_success_never_promotes_the_original_probe(self):
        child = types.SimpleNamespace(pid=999002, returncode=None)
        def cleanup(actual, record):
            self.assertIs(actual, child)
            actual.returncode = -15
            return True
        original = types.SimpleNamespace(
            _wait_process_group=mock.Mock(side_effect=subprocess.TimeoutExpired(["parser-only"], 120)),
            _cleanup_process_group=cleanup)
        with mock.patch.object(snapshot.subprocess, "Popen", return_value=child), \
                self.assertRaises(subprocess.TimeoutExpired):
            snapshot.native_probe(runtime, original, self.output, ["/parser-only"], self.image)
        record = snapshot.document((self.output / "process.json").read_bytes())
        self.assertIs(record["terminal"], True)
        self.assertEqual(record["returncode"], -15)
        self.assertIn("TimeoutExpired", record["error"])

    def test_oversize_native_output_retains_failure_observation(self):
        def launch(command, **kwargs):
            kwargs["stdout"].write(b"x" * 4097)
            return types.SimpleNamespace(pid=999003, returncode=0)
        original = types.SimpleNamespace(_wait_process_group=lambda *args: None,
                                         _cleanup_process_group=mock.Mock())
        with mock.patch.object(snapshot.subprocess, "Popen", side_effect=launch), self.assertRaises(ValueError):
            snapshot.native_probe(runtime, original, self.output, ["/parser-only"], self.image)
        record = snapshot.document((self.output / "process.json").read_bytes())
        self.assertIn("stdout_capture_error", record)
        self.assertNotIn("stdout", record)
        self.assertEqual((self.output / "stdout.bin").stat().st_size, 4097)
        original._cleanup_process_group.assert_not_called()


if __name__ == "__main__":
    unittest.main()

