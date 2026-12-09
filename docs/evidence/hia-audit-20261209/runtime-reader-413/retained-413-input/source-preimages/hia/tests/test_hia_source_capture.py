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
        selection_names.update({
            'native/current_hia_compiler_7dffa867_rebuilt_20261209.json',
            'authoring/ssh_master_async/qualify_postfork_7dffa867_rebuilt_20261209.py',
            'authoring/ssh_master_async/read_postfork_7dffa867_rebuilt_20261209.py',
            'authoring/ssh_master_async/test_7dffa867_rebuilt_20261209_compiler_provider.py',
            'authoring/ssh_master_async/author_rebuilt_20261209_campaign.py',
            'authoring/ssh_master_async/REBUILT_20261209_SOURCE_RELATION.json',
        })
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


class PublicSourceMetadataPreflightTests(unittest.TestCase):
    def owner(self):
        return PublicSourceOwnerCaptureTests().owner()

    def test_success_keeps_every_original_capture_in_its_original_order(self):
        current = self.owner()
        proof = json.loads((ROOT / "authoring/source_capture_20261209/RELATION.json").read_bytes())[
            "metadata_preflight"]
        text = (ROOT / proof["path"]).read_text()
        line = next(line for line in text.splitlines(keepends=True) if line.startswith("MAP_PIN = "))
        previous_text = text.replace(line, proof["prior_map_pin_line"], 1)
        self.assertEqual(current.identity(previous_text.encode()), proof["corrected_with_prior_map_pin"])
        for change in reversed(proof["changes"]):
            self.assertEqual(previous_text.count(change["after"]), 1)
            previous_text = previous_text.replace(change["after"], change["before"], 1)
        self.assertEqual(current.identity(previous_text.encode()), proof["prior"])
        spec = importlib.util.spec_from_loader("public_source_before_metadata_preflight", loader=None)
        previous = importlib.util.module_from_spec(spec)
        previous.__file__ = str(ROOT / proof["path"])
        exec(compile(previous_text, previous.__file__, "exec", dont_inherit=True), previous.__dict__)
        # Both implementations inspect this same complete current source tuple.
        # This controlled map binding compares capture obligations; it does not
        # transfer a qualification from the predecessor to the new tuple.
        previous.MAP_PIN = current.MAP_PIN
        traces, bindings = [], []
        for owner in (previous, current):
            trace = []
            capture = owner.checked

            def recorded(root, name, expected=None, mode=None):
                trace.append((name, None if expected is None else dict(expected), mode))
                return capture(root, name, expected, mode)

            with patch.object(owner, "checked", recorded):
                bindings.append(owner.bind_sources(ROOT))
            traces.append(trace)
        self.assertEqual(traces[0], traces[1])
        self.assertGreater(len(traces[0]), 2 * 2612)
        self.assertEqual(bindings[0], bindings[1])
        self.assertEqual(bindings[1], (ROOT / current.BINDING).read_bytes())

    def test_same_size_bytes_and_changes_after_metadata_still_require_capture(self):
        owner = self.owner()
        binding = json.loads((ROOT / owner.BINDING).read_bytes())
        target = "docs/hia-source-capture-20261209.md"
        self.assertIn(target, binding["sources"])
        with tempfile.TemporaryDirectory(prefix="hia-public-preflight-bytes-") as folder:
            root = Path(folder).resolve()
            for name in sorted(set(binding["sources"]) | {owner.BINDING}):
                source, path = ROOT / name, root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(source.read_bytes())
                path.chmod(source.stat().st_mode & 0o7777)
            path = root / target
            raw = path.read_bytes()
            self.assertTrue(raw)
            for when in ("before_metadata", "after_metadata"):
                with self.subTest(changed=when):
                    before = path.stat()
                    changed, captured = False, []
                    preflight, capture = owner.preflight_source_metadata, owner.checked

                    def mutate():
                        nonlocal changed
                        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
                        after = path.stat()
                        for field in ("st_dev", "st_ino", "st_mode", "st_uid", "st_nlink",
                                      "st_size", "st_mtime_ns"):
                            self.assertEqual(getattr(before, field), getattr(after, field))
                        changed = True

                    def filter_then_change(*args):
                        result = preflight(*args)
                        if when == "after_metadata":
                            mutate()
                        return result

                    def recorded(root, name, expected=None, mode=None):
                        captured.append(name)
                        return capture(root, name, expected, mode)

                    try:
                        if when == "before_metadata":
                            mutate()
                        with patch.object(owner, "preflight_source_metadata", filter_then_change), \
                                patch.object(owner, "checked", recorded):
                            with self.assertRaisesRegex(ValueError, "complete public source identity differs"):
                                owner.bind_sources(root)
                        self.assertTrue(changed)
                        self.assertIn(target, captured)
                    finally:
                        path.write_bytes(raw)


class MainSourceCaptureChainTests(unittest.TestCase):
    """Exercise the active generated readers as well as the bootstrap owner."""

    HERE = "authoring/main_runtime_composition/"

    @classmethod
    def setUpClass(cls):
        def loaded(name):
            spec = importlib.util.spec_from_file_location("main_capture_" + Path(name).stem, ROOT / name)
            value = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(value)
            return value
        cls.owner = loaded(cls.HERE + "read_relation.py")
        cls.compose = loaded(cls.HERE + "compose.py")
        cls.prepare = loaded(".github/scripts/hia_native_prepare.py")
        cls.configuration = loaded("authoring/public_observation_composition/author_configuration.py")

    def fixture(self, directory):
        root = Path(directory).resolve()
        for name in (self.HERE + "rust_inputs.json", self.HERE + "read_relation.py"):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / name).read_bytes())
            path.chmod(0o644)
        (root / "source").write_bytes(b"complete main source\x00\xff")
        (root / "source").chmod(0o644)
        return root

    def entries(self, root):
        return (
            ("relation", root / "source", lambda: self.owner.read(root, "source", {})),
            ("prepare", root / "source", lambda: self.prepare.regular(root, "source")),
            ("compose-map", root / self.HERE / "rust_inputs.json", lambda: self.compose.reader(root)),
            ("compose-code", root / self.HERE / "read_relation.py", lambda: self.compose.reader(root)),
            ("configuration-map", root / self.HERE / "rust_inputs.json",
             lambda: self.configuration._main_config_reader(root)),
            ("configuration-code", root / self.HERE / "read_relation.py",
             lambda: self.configuration._main_config_reader(root)),
        )

    def test_generated_helper_bytes_and_active_preparation_binding_are_exact(self):
        helper = self.compose.CAPTURE_REGULAR_SOURCE.encode()
        for name in (".github/scripts/hia_native_prepare.py",
                     "authoring/public_observation_composition/author_configuration.py"):
            self.assertEqual((ROOT / name).read_bytes().count(helper), 1)
        self.assertIs(self.prepare.regular, self.prepare._main_capture_regular)
        self.assertIs(self.configuration.regular, self.configuration._main_capture_regular)
        with tempfile.TemporaryDirectory(prefix="hia-main-active-capture-") as directory:
            root = self.fixture(directory)
            for module, name, invoke in (
                    (self.compose, "_capture_regular", self.compose.reader),
                    (self.configuration, "_main_capture_regular", self.configuration._main_config_reader)):
                actual = getattr(module, name)
                calls = []
                def recorded(base, name, expected_mode=None):
                    calls.append((name, expected_mode))
                    return actual(base, name, expected_mode)
                with patch.object(module, name, recorded):
                    invoke(root)
                self.assertEqual(calls, [(self.HERE + "rust_inputs.json", 0o644),
                                         (self.HERE + "read_relation.py", 0o644)])

    def test_main_stable_bytes_modes_and_hardlinks_retain_the_original_policy(self):
        with tempfile.TemporaryDirectory(prefix="hia-main-stable-capture-") as directory:
            root = self.fixture(directory)
            path = root / "source"
            for raw in (b"", bytes(range(256)) * 8192):
                path.write_bytes(raw)
                self.assertEqual(self.owner.read(root, "source", {}), raw)
                self.assertEqual(self.prepare.regular(root, "source"), (raw, 0o644))
            (root / "link").hardlink_to(path)
            for name in ("source", "link"):
                self.assertEqual(self.owner.read(root, name, {}), raw)
                self.assertEqual(self.prepare.regular(root, name), (raw, 0o644))
            path.chmod(0o640)
            self.assertEqual(self.prepare.regular(root, "source"), (raw, 0o640))
            with self.assertRaises(ValueError):
                self.owner.read(root, "source", {})

    def test_all_six_real_open_cuts_refuse_writerless_fifo_replacement(self):
        child = r'''
from pathlib import Path
import importlib.util,io,json,os,sys,tempfile
from unittest.mock import patch
source=Path(sys.argv[1]);kind=sys.argv[2];name=sys.argv[3]
relative={"relation":"authoring/main_runtime_composition/read_relation.py",
          "prepare":".github/scripts/hia_native_prepare.py",
          "compose":"authoring/main_runtime_composition/compose.py",
          "configuration":"authoring/public_observation_composition/author_configuration.py"}[kind]
spec=importlib.util.spec_from_file_location("actual_main_capture",source/relative)
owner=importlib.util.module_from_spec(spec);spec.loader.exec_module(owner)
with tempfile.TemporaryDirectory(prefix="hia-main-open-cut-") as folder:
    root=Path(folder).resolve()
    for item in ("authoring/main_runtime_composition/rust_inputs.json",
                 "authoring/main_runtime_composition/read_relation.py"):
        path=root/item;path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes((source/item).read_bytes());path.chmod(0o644)
    (root/"source").write_bytes(b"actual regular bytes");(root/"source").chmod(0o644)
    target=root/name;changed=False
    raw_io,raw_os=io.open,os.open
    def replace(path):
        global changed
        if isinstance(path,(str,bytes,os.PathLike)) and Path(os.fsdecode(path))==target and not changed:
            target.unlink();os.mkfifo(target,0o644);changed=True
    def io_open(path,*args,**kwargs):
        replace(path);return raw_io(path,*args,**kwargs)
    def os_open(path,*args,**kwargs):
        replace(path);return raw_os(path,*args,**kwargs)
    descriptors=len(os.listdir("/proc/self/fd"))
    with patch.object(io,"open",io_open),patch.object(os,"open",os_open):
        try:
            if kind=="relation":owner.read(root,name,{})
            elif kind=="prepare":owner.regular(root,name)
            elif kind=="compose":owner.reader(root)
            else:owner._main_config_reader(root)
        except (ValueError,OSError):assert changed
        else:raise AssertionError("actual FIFO source was accepted")
    assert len(os.listdir("/proc/self/fd"))==descriptors
    print(json.dumps({"replacement_executed":changed,"rejected":True,"descriptor_leak":False}))
'''
        for kind, target in (("relation", "source"), ("prepare", "source"),
                             ("compose", self.HERE + "rust_inputs.json"),
                             ("compose", self.HERE + "read_relation.py"),
                             ("configuration", self.HERE + "rust_inputs.json"),
                             ("configuration", self.HERE + "read_relation.py")):
            with self.subTest(entry=kind, source=target):
                result = subprocess.run([sys.executable, "-I", "-B", "-c", child, str(ROOT), kind, target],
                                        capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(json.loads(result.stdout), {
                    "replacement_executed": True, "rejected": True, "descriptor_leak": False})

    def test_actual_main_entries_reject_late_identity_mutations_and_close_descriptors(self):
        original_read = os.read
        for mutation in ("same-inode", "regular-replacement", "symlink-replacement", "mode", "link-count"):
            for entry in range(6):
                with tempfile.TemporaryDirectory(prefix="hia-main-late-capture-") as directory:
                    root = self.fixture(directory)
                    name, path, invoke = self.entries(root)[entry]
                    raw, before = path.read_bytes(), path.stat()
                    changed = False
                    def mutate_after_read(descriptor, count):
                        nonlocal changed
                        chunk = original_read(descriptor, count)
                        if not changed and os.readlink("/proc/self/fd/" + str(descriptor)) == str(path):
                            changed = True
                            if mutation == "same-inode":
                                path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                                os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
                            elif mutation in ("regular-replacement", "symlink-replacement"):
                                replacement = root / "replacement"
                                replacement.write_bytes(raw)
                                replacement.chmod(0o644)
                                path.unlink()
                                if mutation == "regular-replacement":
                                    replacement.replace(path)
                                else:
                                    path.symlink_to(replacement)
                            elif mutation == "mode":
                                path.chmod(0o600)
                            else:
                                (root / "new-link").hardlink_to(path)
                        return chunk
                    descriptors = len(os.listdir("/proc/self/fd"))
                    with self.subTest(entry=name, mutation=mutation), patch.object(os, "read", mutate_after_read):
                        with self.assertRaises((ValueError, OSError)):
                            invoke()
                    self.assertTrue(changed)
                    self.assertEqual(len(os.listdir("/proc/self/fd")), descriptors)

    def test_all_main_entries_bound_growth_and_close_descriptors_after_read_errors(self):
        original_read = os.read
        for failure in ("growth", "read-error"):
            for entry in range(6):
                with tempfile.TemporaryDirectory(prefix="hia-main-bound-capture-") as directory:
                    root = self.fixture(directory)
                    name, path, invoke = self.entries(root)[entry]
                    size, captured, changed = path.stat().st_size, 0, False
                    def interrupted_read(descriptor, count):
                        nonlocal captured, changed
                        selected = os.readlink("/proc/self/fd/" + str(descriptor)) == str(path)
                        if selected and failure == "read-error":
                            changed = True
                            raise OSError("controlled real-descriptor read failure")
                        chunk = original_read(descriptor, count)
                        if selected:
                            captured += len(chunk)
                            if not changed:
                                changed = True
                                with path.open("ab") as output:
                                    output.write(b"x" * 65536)
                        return chunk
                    descriptors = len(os.listdir("/proc/self/fd"))
                    with self.subTest(entry=name, failure=failure), patch.object(os, "read", interrupted_read):
                        with self.assertRaises((ValueError, OSError)):
                            invoke()
                    self.assertTrue(changed)
                    self.assertLessEqual(captured, size + 1)
                    self.assertEqual(len(os.listdir("/proc/self/fd")), descriptors)

    def test_terminal_identity_and_independent_fresh_reads_are_retained(self):
        with tempfile.TemporaryDirectory(prefix="hia-main-terminal-capture-") as directory:
            root = self.fixture(directory)
            path = root / "source"
            captures = {}
            self.owner.read(root, "source", captures)
            before = path.stat()
            path.write_bytes(b"complete main sourcf\x00\xff")
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
            with self.assertRaises(ValueError):
                self.owner.terminal(root, captures)
            self.assertEqual(self.prepare.regular(root, "source"), (path.read_bytes(), 0o644))
            with patch.object(os, "open", wraps=os.open) as opened:
                self.prepare.regular(root, "source")
                self.prepare.regular(root, "source")
            self.assertEqual(opened.call_count, 2)

    def test_main_capture_relation_restores_complete_previous_sources(self):
        relation = json.loads((ROOT / "authoring/source_capture_20261209/RELATION.json").read_bytes())
        proof = relation["main_source_capture"]
        self.assertFalse(proof["current_product_qualified"])
        self.assertFalse(proof["historical_qualification_transferred"])
        self.assertTrue(proof["active_prepare_regular_binding_replaced_explicitly"])
        self.assertEqual(set(proof["files"]), {
            self.HERE + "read_relation.py", self.HERE + "compose.py",
            self.HERE + "rust_inputs.json", self.HERE + "ADMISSION_PROGRAMS.json",
            "authoring/public_observation_composition/author_configuration.py",
            "native/public_observation_config_validation_composition.json"})
        for name, row in proof["files"].items():
            with self.subTest(source=name):
                raw = (ROOT / name).read_bytes()
                self.assertEqual(self.compose.pin(raw), row["current"])
                reverse = raw.decode()
                for change in reversed(row["changes"]):
                    self.assertEqual(reverse.count(change["after"]), 1)
                    reverse = reverse.replace(change["after"], change["before"], 1)
                self.assertEqual(self.compose.pin(reverse.encode()), row["prior"])
                forward = reverse
                for change in row["changes"]:
                    self.assertEqual(forward.count(change["before"]), 1)
                    forward = forward.replace(change["before"], change["after"], 1)
                self.assertEqual(forward.encode(), raw)


class ConvergedProviderCaptureTests(unittest.TestCase):
    """Keep both native campaigns behind the complete preceding source gates."""

    @classmethod
    def setUpClass(cls):
        name = "authoring/ssh_master_async/current_compiler_provider.py"
        spec = importlib.util.spec_from_file_location("converged_capture_provider", ROOT / name)
        cls.api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.api)

    def test_complete_main_members_and_derived_metadata_restore_both_original_domains(self):
        api = self.api
        proof = api.source_capture_relation()["main_source_capture"]
        current = (ROOT / "native/runtime_mcp_sources.json").read_bytes()
        before = api.capture_binding_predecessor(current)
        self.assertEqual(api.pin(before), api.CAPTURE_PRIOR_BINDING)
        self.assertEqual(len(json.loads(before)["sources"]), 2609)
        original = api.binding_predecessor(current)
        self.assertEqual(api.pin(original), api.PRIOR_BINDING)
        self.assertEqual(len(json.loads(original)["sources"]), 2594)
        self.assertEqual(len(json.loads(current)["sources"]), 2613 + len(api.SELECTION_ADDITIONS))
        for name, row in proof["files"].items():
            with self.subTest(source=name):
                previous = api.main_source_predecessor(name, (ROOT / name).read_bytes())
                self.assertEqual(api.pin(previous), {key: row["prior"][key] for key in ("bytes", "sha256")})
        composition = "native/public_observation_config_validation_composition.json"
        self.assertEqual(json.loads(before)["current_catalog_validator"]["composition_identity"],
                         {key: proof["files"][composition]["prior"][key] for key in ("bytes", "sha256")})

    def test_current_main_bindings_and_composition_identity_cannot_be_relabelled(self):
        api = self.api
        raw = (ROOT / "native/runtime_mcp_sources.json").read_bytes()
        current = json.loads(raw)
        for name in api.MAIN_CAPTURE_MEMBERS:
            changed = json.loads(raw)
            changed["sources"][name]["sha256"] = "0" * 64
            with self.subTest(source=name), self.assertRaises(ValueError):
                api.capture_binding_predecessor(api.encode(changed))
        for key in ("bytes", "sha256"):
            changed = json.loads(raw)
            changed["current_catalog_validator"]["composition_identity"][key] = (
                0 if key == "bytes" else "0" * 64)
            with self.subTest(metadata=key), self.assertRaises(ValueError):
                api.capture_binding_predecessor(api.encode(changed))
        self.assertEqual(json.loads(raw), current)

    def test_real_changed_main_source_cannot_enter_the_preceding_provider_binding(self):
        api = self.api
        correction = api.source_capture_relation()
        names = (set(api.CAPTURE_ADDITIONS) | set(api.SELECTION_ADDITIONS)
                 | set(correction["files"]) | set(api.PROVIDER_REPLACEMENTS)
                 | set(correction["source_graph_preservation"]["previously_unregistered_inputs"])
                 | set(api.MAIN_CAPTURE_MEMBERS)
                 | {api.CAPTURE_MAP, api.CAPTURE_OWNER, api.CAPTURE_HELPER})
        binding = (ROOT / "native/runtime_mcp_sources.json").read_bytes()
        with tempfile.TemporaryDirectory(prefix="hia-converged-provider-inputs-") as directory:
            root = Path(directory).resolve()
            for name in names:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((ROOT / name).read_bytes())
                path.chmod(0o644)
            provider = root / "authoring/ssh_master_async/current_compiler_provider.py"
            spec = importlib.util.spec_from_file_location("private_converged_capture_provider", provider)
            private = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(private)
            self.assertEqual(private.pin(private.capture_binding_predecessor(binding)), api.CAPTURE_PRIOR_BINDING)
            for name in api.MAIN_CAPTURE_MEMBERS:
                path = root / name
                raw = path.read_bytes()
                try:
                    path.write_bytes(raw + b"\n")
                    with self.subTest(source=name), self.assertRaises(ValueError):
                        private.capture_binding_predecessor(binding)
                finally:
                    path.write_bytes(raw)


if __name__ == "__main__":
    unittest.main()
