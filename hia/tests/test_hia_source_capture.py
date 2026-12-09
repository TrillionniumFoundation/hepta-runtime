# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real filesystem controls for source capture before native construction."""
from __future__ import annotations

import importlib.util
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
READERS = (
    ("scripts/public_hia_service_compiler.py", "read_regular"),
    ("scripts/public_hia_service_external.py", "read_regular"),
    ("scripts/public_current_member_compiler.py", "read"),
    ("scripts/public_current_service_helper.py", "read"),
)


def load_reader(relative, function):
    spec = importlib.util.spec_from_file_location("source_capture_" + Path(relative).stem,
                                                 ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return getattr(module, function)


class SourceCaptureTests(unittest.TestCase):
    def test_source_regeneration_preserves_the_complete_prior_domain(self):
        correction = json.loads((ROOT / "authoring/source_capture_20261209/RELATION.json").read_bytes())
        retained = correction["source_graph_preservation"]
        binding = json.loads((ROOT / "native/runtime_mcp_sources.json").read_bytes())
        relation = json.loads((ROOT / ".github/scripts/hia_runtime_public_source_relation.json").read_bytes())
        selection_names = {
            "native/current_hia_compiler_7dffa867.json",
            "authoring/ssh_master_async/qualify_postfork_7dffa867.py",
            "authoring/ssh_master_async/read_postfork_7dffa867.py",
            "authoring/ssh_master_async/test_7dffa867_compiler_provider.py",
        }
        spec = importlib.util.spec_from_file_location(
            "capture_provider_selection_inverse", ROOT / "authoring/ssh_master_async/current_compiler_provider.py")
        provider = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(provider)
        self.assertEqual(set(provider.SELECTION_ADDITIONS), selection_names)
        self.assertEqual(provider.pin(provider.capture_binding_predecessor(provider.encode(binding))),
                         provider.CAPTURE_PRIOR_BINDING)
        names = sorted(set(binding["sources"]) - set(retained["new_sources"]) - selection_names)
        self.assertEqual(len(names), retained["prior_source_count"])
        raw = (json.dumps(names, sort_keys=True, separators=(",", ":")) + "\n").encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), retained["prior_source_names_sha256"])
        for name, expected in retained["previously_unregistered_inputs"].items():
            with self.subTest(source=name):
                raw = (ROOT / name).read_bytes()
                actual = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
                original = raw
                if name in (
                    "authoring/ssh_master_async/current_compiler_provider.py",
                    "authoring/ssh_master_async/test_current_compiler_provider.py",
                    "authoring/ssh_master_async/CURRENT_COMPILER_PROVIDER.md",
                ):
                    spec = importlib.util.spec_from_file_location(
                        "capture_provider_source_inverse", ROOT / "authoring/ssh_master_async/current_compiler_provider.py")
                    provider = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(provider)
                    original = provider.provider_predecessor(name, raw)
                self.assertEqual({"bytes": len(original), "sha256": hashlib.sha256(original).hexdigest()}, expected)
                self.assertEqual(binding["sources"][name], actual)
                self.assertEqual({key: relation["additions"][name][key] for key in actual}, actual)

    def test_capture_correction_preserves_every_other_source_byte(self):
        relation = json.loads((ROOT / "authoring/source_capture_20261209/RELATION.json").read_bytes())
        self.assertEqual(set(relation["files"]), {name for name, _ in READERS})
        self.assertFalse(relation["current_product_qualified"])
        self.assertFalse(relation["historical_pass_relabelled"])
        for relative, row in relation["files"].items():
            with self.subTest(reader=relative):
                current = (ROOT / relative).read_bytes()
                self.assertEqual({"bytes": len(current), "sha256": hashlib.sha256(current).hexdigest()},
                                 row["current"])
                previous = current.decode()
                for change in reversed(row["changes"]):
                    self.assertEqual(previous.count(change["after"]), 1)
                    previous = previous.replace(change["after"], change["before"], 1)
                previous = previous.encode()
                self.assertEqual({"bytes": len(previous), "sha256": hashlib.sha256(previous).hexdigest()},
                                 row["prior"])
                restored = previous.decode()
                for change in row["changes"]:
                    self.assertEqual(restored.count(change["before"]), 1)
                    restored = restored.replace(change["before"], change["after"], 1)
                self.assertEqual(restored.encode(), current)

    def test_unchanged_empty_and_binary_files_are_captured_exactly(self):
        with tempfile.TemporaryDirectory(prefix="hia-source-capture-") as folder:
            path = Path(folder).resolve() / "input"
            for relative, name in READERS:
                for raw in (b"", bytes(range(256)) * 8192):
                    with self.subTest(reader=relative, length=len(raw)):
                        path.write_bytes(raw)
                        path.chmod(0o644)
                        self.assertEqual(load_reader(relative, name)(path), raw)

    def test_fifo_replacement_after_metadata_cannot_block_source_capture(self):
        # A separate process makes an old blocking open a bounded, observable
        # failure. The race replaces a real regular input with a writerless FIFO
        # immediately after its first lstat; no artificial read result is used.
        child = r'''
import importlib.util,json,os,sys,tempfile
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location("capture_reader",sys.argv[1])
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
with tempfile.TemporaryDirectory(prefix="hia-capture-fifo-") as folder:
    path=Path(folder).resolve()/"source"
    path.write_bytes(b"admitted source")
    path.chmod(0o644)
    original=Path.lstat
    changed=False
    def replace_after_metadata(self,*args,**kwargs):
        global changed
        observed=original(self,*args,**kwargs)
        if self==path and not changed:
            changed=True
            path.unlink()
            os.mkfifo(path,0o644)
        return observed
    descriptors=len(os.listdir("/proc/self/fd"))
    with patch.object(Path,"lstat",replace_after_metadata):
        try:
            getattr(module,sys.argv[2])(path)
        except (ValueError,OSError):
            assert changed
        else:
            raise AssertionError("replaced non-regular source was accepted")
    assert len(os.listdir("/proc/self/fd"))==descriptors
    print(json.dumps({"fifo_replaced":changed,"rejected":True,"descriptor_leak":False}))
'''
        for relative, name in READERS:
            with self.subTest(reader=relative):
                try:
                    result = subprocess.run([sys.executable, "-I", "-B", "-c", child,
                                             str(ROOT / relative), name],
                                            capture_output=True, timeout=3, check=False)
                except subprocess.TimeoutExpired:
                    self.fail(relative + " blocked opening a FIFO after its metadata check")
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(json.loads(result.stdout), {
                    "fifo_replaced": True, "rejected": True, "descriptor_leak": False})

    def test_symlink_and_hardlink_sources_are_refused(self):
        with tempfile.TemporaryDirectory(prefix="hia-source-alias-") as folder:
            root = Path(folder).resolve()
            actual = root / "actual"
            actual.write_bytes(b"source")
            actual.chmod(0o644)
            (root / "symlink").symlink_to(actual)
            (root / "hardlink").hardlink_to(actual)
            for relative, name in READERS:
                reader = load_reader(relative, name)
                for alias in ("actual", "symlink", "hardlink"):
                    with self.subTest(reader=relative, alias=alias):
                        with self.assertRaises((ValueError, OSError)):
                            reader(root / alias)

    def test_growth_during_capture_is_bounded_and_rejected_without_descriptor_leaks(self):
        with tempfile.TemporaryDirectory(prefix="hia-source-growth-") as folder:
            path = Path(folder).resolve() / "input"
            original_read = os.read
            for relative, name in READERS:
                with self.subTest(reader=relative):
                    original = b"x" * (2 * 1024 * 1024)
                    path.write_bytes(original)
                    path.chmod(0o644)
                    changed, captured = False, 0

                    def grow_after_read(descriptor, count):
                        nonlocal changed, captured
                        chunk = original_read(descriptor, count)
                        captured += len(chunk)
                        if not changed:
                            changed = True
                            with path.open("ab") as stream:
                                stream.write(b"y" * (3 * 1024 * 1024))
                        return chunk

                    reader = load_reader(relative, name)
                    descriptors = len(os.listdir("/proc/self/fd"))
                    with patch.object(os, "read", grow_after_read):
                        with self.assertRaises(ValueError):
                            reader(path)
                    self.assertTrue(changed)
                    self.assertLessEqual(captured, len(original) + 1)
                    self.assertEqual(len(os.listdir("/proc/self/fd")), descriptors)


class PublicSourceOwnerCaptureTests(unittest.TestCase):
    """Preserve the public producer's own mode, uid and link-count policy."""

    def owner(self):
        spec = importlib.util.spec_from_file_location("public_source_capture_owner",
                                                     ROOT / "scripts/hia_native_public_source.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_stable_bytes_modes_pins_and_hardlinks_keep_the_original_policy(self):
        owner = self.owner()
        with tempfile.TemporaryDirectory(prefix="hia-public-capture-") as folder:
            root = Path(folder).resolve()
            path = root / "source"
            for raw, mode in ((b"", 0o644), (bytes(range(256)) * 8192, 0o640)):
                path.write_bytes(raw)
                path.chmod(mode)
                self.assertEqual(owner.checked(root, "source", owner.pin(raw, mode), mode), (raw, mode))
                with self.assertRaises(ValueError):
                    owner.checked(root, "source", {"sha256": "0" * 64})
                with self.assertRaises(ValueError):
                    owner.checked(root, "source", mode=0o600)
            # This producer historically permitted stable hardlinks. Preserve
            # that policy while checking st_nlink on the actual descriptor.
            (root / "link").hardlink_to(path)
            self.assertEqual(owner.checked(root, "source"), (raw, mode))
            self.assertEqual(owner.checked(root, "link"), (raw, mode))

    def test_escaped_alias_and_existing_nonregular_inputs_are_refused(self):
        owner = self.owner()
        with tempfile.TemporaryDirectory(prefix="hia-public-alias-") as folder:
            root = Path(folder).resolve()
            (root / "actual").mkdir()
            (root / "actual/source").write_bytes(b"source")
            (root / "file-link").symlink_to(root / "actual/source")
            (root / "directory-link").symlink_to(root / "actual", target_is_directory=True)
            os.mkfifo(root / "fifo", 0o644)
            for name in ("../outside", str(root / "actual/source"), "actual/../actual/source",
                         "file-link", "directory-link/source", "fifo"):
                with self.subTest(name=name), self.assertRaises((ValueError, OSError)):
                    owner.checked(root, name)

    def test_fifo_replacement_after_the_original_metadata_cut_is_bounded(self):
        # Intercept the original owner's own metadata call, excluding calls
        # made inside pathlib's symlink guard. This cut works for stat/lstat
        # without assuming how a particular Python release implements pathlib.
        child = r'''
import importlib.util,json,os,sys,tempfile
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location("public_owner",sys.argv[1])
owner=importlib.util.module_from_spec(spec)
spec.loader.exec_module(owner)
with tempfile.TemporaryDirectory(prefix="hia-public-fifo-") as folder:
    root=Path(folder).resolve()
    path=root/"source"
    path.write_bytes(b"original regular source")
    original_stat,original_lstat=Path.stat,Path.lstat
    changed=False
    def after_capture(self,value,caller):
        global changed
        if self==path and not changed and caller.f_code.co_name=="checked" \
                and caller.f_code.co_filename==owner.__file__:
            path.unlink()
            os.mkfifo(path,0o644)
            changed=True
        return value
    def stat_cut(self,*args,**kwargs):
        return after_capture(self,original_stat(self,*args,**kwargs),sys._getframe(1))
    def lstat_cut(self,*args,**kwargs):
        return after_capture(self,original_lstat(self,*args,**kwargs),sys._getframe(1))
    count=len(os.listdir("/proc/self/fd"))
    with patch.object(Path,"stat",stat_cut),patch.object(Path,"lstat",lstat_cut):
        try:
            owner.checked(root,"source")
        except (ValueError,OSError):
            assert changed
        else:
            raise AssertionError("writerless FIFO replacement was accepted")
    assert len(os.listdir("/proc/self/fd"))==count
    print(json.dumps({"fifo_replaced":changed,"rejected":True,"descriptor_leak":False}))
'''
        try:
            result = subprocess.run([sys.executable, "-I", "-B", "-c", child,
                                     str(ROOT / "scripts/hia_native_public_source.py")],
                                    capture_output=True, timeout=3, check=False)
        except subprocess.TimeoutExpired:
            self.fail("public source producer blocked on a raced FIFO")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout), {
            "fifo_replaced": True, "rejected": True, "descriptor_leak": False})

    def test_late_growth_inode_changes_path_replacement_and_links_are_refused(self):
        owner = self.owner()
        original_read = os.read
        for change in ("growth", "same-inode-restored-mtime", "regular", "symlink", "new-hardlink"):
            with self.subTest(change=change), tempfile.TemporaryDirectory(prefix="hia-public-late-") as folder:
                root = Path(folder).resolve()
                path = root / "source"
                raw = b"x" * (2 * 1024 * 1024)
                path.write_bytes(raw)
                before = path.stat()
                changed, captured = False, 0

                def read_then_change(descriptor, count):
                    nonlocal changed, captured
                    chunk = original_read(descriptor, count)
                    captured += len(chunk)
                    if not changed:
                        changed = True
                        if change == "growth":
                            with path.open("ab") as stream:
                                stream.write(b"y" * (3 * 1024 * 1024))
                        elif change == "same-inode-restored-mtime":
                            with path.open("r+b") as stream:
                                stream.write(b"changed")
                            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
                        elif change in ("regular", "symlink"):
                            os.replace(path, root / "original")
                            if change == "regular":
                                path.write_bytes(raw)
                            else:
                                path.symlink_to(root / "original")
                        else:
                            (root / "new-link").hardlink_to(path)
                    return chunk

                count = len(os.listdir("/proc/self/fd"))
                with patch.object(os, "read", read_then_change), self.assertRaises((ValueError, OSError)):
                    owner.checked(root, "source")
                self.assertTrue(changed)
                self.assertLessEqual(captured, len(raw) + 1)
                self.assertEqual(len(os.listdir("/proc/self/fd")), count)

    def test_descriptor_is_closed_when_the_read_raises(self):
        owner = self.owner()
        with tempfile.TemporaryDirectory(prefix="hia-public-read-error-") as folder:
            root = Path(folder).resolve()
            (root / "source").write_bytes(b"source")
            count = len(os.listdir("/proc/self/fd"))
            with patch.object(os, "read", side_effect=OSError("controlled read error")):
                with self.assertRaisesRegex(OSError, "controlled read error"):
                    owner.checked(root, "source")
            self.assertEqual(len(os.listdir("/proc/self/fd")), count)

    def test_each_invocation_reads_its_own_complete_source(self):
        owner = self.owner()
        with tempfile.TemporaryDirectory(prefix="hia-public-fresh-read-") as folder:
            root = Path(folder).resolve()
            path = root / "source"
            path.write_bytes(b"before")
            before = path.stat()
            old_pin = owner.identity(path.read_bytes())
            self.assertEqual(owner.checked(root, "source")[0], b"before")
            path.write_bytes(b"after!")
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
            self.assertEqual(owner.checked(root, "source")[0], b"after!")
            with self.assertRaises(ValueError):
                owner.checked(root, "source", old_pin)

    def test_full_public_owner_inverse_preserves_every_other_source_byte(self):
        owner = self.owner()
        relation = json.loads((ROOT / "authoring/source_capture_20261209/RELATION.json").read_bytes())
        proof = relation["public_source_owner"]
        self.assertEqual(proof["path"], "scripts/hia_native_public_source.py")
        current = (ROOT / proof["path"]).read_text()
        lines = [line for line in current.splitlines(keepends=True) if line.startswith("MAP_PIN = ")]
        self.assertEqual(len(lines), 1)
        self.assertEqual(owner.MAP_PIN, owner.identity((ROOT / owner.MAP).read_bytes()))
        normalized = current.replace(lines[0], proof["prior_map_pin_line"], 1)
        self.assertEqual(owner.identity(normalized.encode()), proof["corrected_with_prior_map_pin"])
        previous = normalized
        for change in reversed(proof["changes"]):
            self.assertEqual(previous.count(change["after"]), 1)
            previous = previous.replace(change["after"], change["before"], 1)
        self.assertEqual(owner.identity(previous.encode()), proof["prior"])
        forward = previous
        for change in proof["changes"]:
            self.assertEqual(forward.count(change["before"]), 1)
            forward = forward.replace(change["before"], change["after"], 1)
        self.assertEqual(forward, normalized)
        self.assertFalse(relation["current_product_qualified"])


if __name__ == "__main__":
    unittest.main()
