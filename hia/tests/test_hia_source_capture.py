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
                 | {api.CAPTURE_MAP, api.CAPTURE_OWNER, api.CAPTURE_HELPER, api.REGISTRY_CAPTURE_MEMBER})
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


REGISTRY_MEMO_CONTROL_PROGRAM = b'hia-asm.v1 hepta.hia.program.v8 memo-controls\nfn f0() -> (buffer) effects() entry(b0)\nblock b0()\nv0:buffer = const() {"value":[1,2]}\nret(v0)\nend\nfn f1(v0:u8) -> (u8) effects() entry(b0)\nblock b0(v0:u8)\nv1:u8 = const() {"value":7}\nv2:u8 = const() {"value":9}\nbranch v0 b1(v1) b2(v2)\nblock b1(v3:u8)\njump b3(v3)\nblock b2(v4:u8)\njump b3(v4)\nblock b3(v5:u8)\nret(v5)\nend\nfn f2() -> (u8) effects() entry(b0)\nblock b0()\nv0:u8 = call() {"function":"f2"}\nret(v0)\nend\nfn f3() -> (u8) effects() entry(b0)\nblock b0()\nunsupported syntax remains lazy\nend\nfn f4(v0:u8,v1:u8,v2:u8,v3:u8) -> (u8) effects() entry(b0)\nblock b0(v0:u8,v1:u8,v2:u8,v3:u8)\nv4:u8 = call(v0,v1,v2,v3) {"function":"f9"}\nret(v4)\nend\nfn f5(v0:buffer,v1:usize,v2:u8) -> (u8) effects() entry(b0)\nblock b0(v0:buffer,v1:usize,v2:u8)\n_ = buffer.store(v0,v1,v2)\nv3:u8 = buffer.load(v0,v1)\nret(v3)\nend\n'


class RegistrySourceCaptureTests(unittest.TestCase):
    """Descriptor captures and pure per-instance instruction-match reuse."""

    @classmethod
    def setUpClass(cls):
        import types
        cls.name = "scripts/hia_native_route_registry.py"
        cls.current_raw = (ROOT / cls.name).read_bytes()
        correction = json.loads((ROOT / "authoring/source_capture_20261209/RELATION.json").read_bytes())
        cls.proof = correction["registry_source_owner"]
        cls.row = cls.proof["files"][cls.name]
        previous = cls.current_raw.decode()
        for change in reversed(cls.row["changes"]):
            if previous.count(change["after"]) != change["count"]:
                raise ValueError("registry full inverse anchor differs")
            previous = previous.replace(change["after"], change["before"], change["count"])
        cls.previous_raw = previous.encode()
        cls.current = types.ModuleType("current_registry_capture_controls")
        cls.previous = types.ModuleType("previous_registry_capture_controls")
        for module, raw in ((cls.current, cls.current_raw), (cls.previous, cls.previous_raw)):
            module.__file__ = str(ROOT / cls.name)
            exec(compile(raw, module.__file__, "exec", dont_inherit=True), module.__dict__)

    @staticmethod
    def identity(raw):
        return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

    def test_complete_registry_source_and_both_existing_provider_domains_restore_exactly(self):
        self.assertEqual(set(self.proof["files"]), {self.name})
        self.assertFalse(self.proof["current_product_qualified"])
        self.assertFalse(self.proof["historical_qualification_transferred"])
        self.assertEqual(self.identity(self.current_raw), self.row["current"])
        self.assertEqual(self.identity(self.previous_raw), self.row["prior"])
        restored = self.previous_raw.decode()
        for change in self.row["changes"]:
            self.assertEqual(restored.count(change["before"]), change["count"])
            restored = restored.replace(change["before"], change["after"], change["count"])
        self.assertEqual(restored.encode(), self.current_raw)
        name = "authoring/ssh_master_async/current_compiler_provider.py"
        spec = importlib.util.spec_from_file_location("registry_capture_provider_controls", ROOT / name)
        provider = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(provider)
        self.assertEqual(provider.registry_source_predecessor(self.current_raw), self.previous_raw)
        binding = (ROOT / "native/runtime_mcp_sources.json").read_bytes()
        self.assertEqual(provider.pin(provider.capture_binding_predecessor(binding)), provider.CAPTURE_PRIOR_BINDING)
        self.assertEqual(provider.pin(provider.binding_predecessor(binding)), provider.PRIOR_BINDING)
        changed = json.loads(binding)
        changed["sources"][self.name]["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            provider.capture_binding_predecessor(provider.encode(changed))
        with self.assertRaises(ValueError):
            provider.registry_source_predecessor(self.current_raw + b"\n")

    def test_existing_stable_byte_mode_hardlink_and_parent_alias_policies_are_preserved(self):
        with tempfile.TemporaryDirectory(prefix="hia-registry-stable-") as directory:
            root = Path(directory).resolve()
            target = root / "source"
            for raw, mode in ((b"", 0o644), (bytes(range(256)) * 8192, 0o640)):
                target.write_bytes(raw)
                target.chmod(mode)
                for owner in (self.previous, self.current):
                    self.assertEqual(owner.read(root, "source"), raw)
            (root / "hardlink").hardlink_to(target)
            (root / "directory").mkdir()
            (root / "directory/file").write_bytes(b"original parent alias policy")
            (root / "directory-link").symlink_to(root / "directory", target_is_directory=True)
            (root / "symlink").symlink_to(target)
            for owner in (self.previous, self.current):
                self.assertEqual(owner.read(root, "hardlink"), raw)
                self.assertEqual(owner.read(root, "directory-link/file"), b"original parent alias policy")
                for name in ("missing", "directory", "symlink"):
                    with self.subTest(owner=owner.__name__, name=name), self.assertRaises(ValueError):
                        owner.read(root, name)

    def test_actual_writerless_fifo_open_cut_is_refused_without_descriptor_leak(self):
        child = r'''
from pathlib import Path
import importlib.util,io,json,os,sys,tempfile
from unittest.mock import patch
spec=importlib.util.spec_from_file_location("registry_fifo",sys.argv[1])
owner=importlib.util.module_from_spec(spec);spec.loader.exec_module(owner)
with tempfile.TemporaryDirectory(prefix="hia-registry-fifo-") as directory:
 root=Path(directory).resolve();target=root/"source"
 target.write_bytes(b"actual regular input");target.chmod(0o644)
 original_io,original_os=io.open,os.open;changed=False
 def replace(path):
  global changed
  if isinstance(path,(str,bytes,os.PathLike)) and Path(os.fsdecode(path))==target and not changed:
   target.unlink();os.mkfifo(target,0o644);changed=True
 def io_open(path,*args,**kwargs):replace(path);return original_io(path,*args,**kwargs)
 def os_open(path,*args,**kwargs):replace(path);return original_os(path,*args,**kwargs)
 descriptors=len(os.listdir("/proc/self/fd"))
 with patch.object(io,"open",io_open),patch.object(os,"open",os_open):
  try:owner.read(root,"source")
  except (ValueError,OSError):assert changed
  else:raise AssertionError("actual writerless FIFO accepted")
 assert len(os.listdir("/proc/self/fd"))==descriptors
 print(json.dumps({"fifo_replaced":changed,"rejected":True,"descriptor_leak":False}))
'''
        try:
            result = subprocess.run([sys.executable, "-I", "-B", "-c", child, str(ROOT / self.name)],
                                    capture_output=True, timeout=3, check=False)
        except subprocess.TimeoutExpired:
            self.fail("registry blocked at the real writerless FIFO open cut")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout), {
            "fifo_replaced": True, "rejected": True, "descriptor_leak": False})

    def test_late_descriptor_and_path_mutations_growth_and_errors_are_refused(self):
        original_read = os.read
        for mutation in ("same-inode", "regular-replacement", "symlink-replacement", "mode",
                         "link-count", "growth", "read-error"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(prefix="hia-registry-late-") as directory:
                root = Path(directory).resolve()
                target = root / "source"
                raw = b"original source\x00\xff"
                target.write_bytes(raw)
                target.chmod(0o644)
                before = target.stat()
                changed, captured = False, 0
                def intercepted(descriptor, count):
                    nonlocal changed, captured
                    selected = os.readlink("/proc/self/fd/" + str(descriptor)) == str(target)
                    if selected and mutation == "read-error":
                        changed = True
                        raise OSError("controlled actual descriptor read failure")
                    chunk = original_read(descriptor, count)
                    if selected:
                        captured += len(chunk)
                        if not changed:
                            changed = True
                            if mutation == "same-inode":
                                target.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                                os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))
                            elif mutation in ("regular-replacement", "symlink-replacement"):
                                alternate = root / "alternate"
                                alternate.write_bytes(raw)
                                alternate.chmod(0o644)
                                target.unlink()
                                if mutation == "regular-replacement":
                                    alternate.replace(target)
                                else:
                                    target.symlink_to(alternate)
                            elif mutation == "mode":
                                target.chmod(0o600)
                            elif mutation == "link-count":
                                (root / "new-link").hardlink_to(target)
                            else:
                                with target.open("ab") as stream:
                                    stream.write(b"x" * 65536)
                    return chunk
                descriptors = len(os.listdir("/proc/self/fd"))
                with patch.object(os, "read", intercepted), self.assertRaises((ValueError, OSError)):
                    self.current.read(root, "source")
                self.assertTrue(changed)
                self.assertLessEqual(captured, len(raw) + 1)
                self.assertEqual(len(os.listdir("/proc/self/fd")), descriptors)

    def test_each_registry_read_captures_current_bytes_instead_of_metadata_cached_bytes(self):
        with tempfile.TemporaryDirectory(prefix="hia-registry-fresh-") as directory:
            root = Path(directory).resolve()
            target = root / "source"
            target.write_bytes(b"first")
            before = target.stat()
            self.assertEqual(self.current.read(root, "source"), b"first")
            target.write_bytes(b"other")
            os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))
            self.assertEqual(self.current.read(root, "source"), b"other")

    def test_instruction_match_memo_has_a_complete_exact_class_inverse(self):
        import ast
        def definitions(raw):
            lines = raw.decode().splitlines(keepends=True)
            return {node.name: "".join(lines[node.lineno - 1:node.end_lineno])
                    for node in ast.parse(raw).body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
        old, new = definitions(self.previous_raw), definitions(self.current_raw)
        self.assertEqual(set(old), set(new))
        for name in set(old) - {"read", "HiaSelector"}:
            self.assertEqual(old[name], new[name], name)
        changed = new["HiaSelector"]
        field = "        self._instruction_matches = {}\n"
        self.assertEqual(changed.count(field), 1)
        changed = changed.replace(field, "", 1)
        begin = changed.index("                matches = self._instruction_matches.get(line)\n")
        end = changed.index("                match = matches[0]\n", begin)
        changed = changed[:begin] + changed[end:]
        patterns = [r"ret\((.*?)\)", r"jump (b\d+)\((.*?)\)",
                    r"branch (v\d+) (b\d+)\((.*?)\) (b\d+)\((.*?)\)",
                    r"(?:(v\d+):(\w+)|_) = ([\w.]+)\((.*?)\)(?: (.*))?"]
        for index, pattern in enumerate(patterns):
            before = "                match = matches[" + str(index) + "]\n"
            self.assertEqual(changed.count(before), 1)
            changed = changed.replace(before, '                match = re.fullmatch(r"' + pattern + '", line)\n', 1)
        self.assertEqual(changed, old["HiaSelector"])

    def test_memo_preserves_budgets_lazy_errors_mutable_values_and_execution_effects(self):
        def error(call):
            try:
                call()
            except Exception as exception:
                return type(exception).__name__, str(exception)
            self.fail("expected original selector rejection did not occur")
        outcomes = []
        for owner in (self.previous, self.current):
            value = owner.HiaSelector(REGISTRY_MEMO_CONTROL_PROGRAM, "f9")
            first = value.run("f0", [])
            first.append(3)
            self.assertEqual(value.run("f0", []), [1, 2])
            for flag, expected in ((False, 9), (True, 7), (True, 7), (False, 9)):
                self.assertEqual(value.run("f1", [flag]), expected)
            budgets = []
            for available in range(9):
                budget = [available]
                try:
                    result = {"returned": value.run("f1", [True], budget=budget)}
                except ValueError as exception:
                    result = {"error": str(exception)}
                budgets.append((result, budget[0]))
            errors = [error(lambda: value.run("f3", [])), error(lambda: value.run("f2", [])),
                      error(lambda: value.run("f0", [], depth=64)),
                      error(lambda: value.run("f4", [0, 17, 2, 3], stop_child=True)),
                      error(lambda: value.run("f4", [0, 17, 2, 3]))]
            self.assertEqual(errors, [
                ("ValueError", "unsupported selector instruction: unsupported syntax remains lazy"),
                ("ValueError", "selector recursion budget exceeded"),
                ("ValueError", "selector recursion budget exceeded"), ("ChildRequest", "17"),
                ("ValueError", "selector function missing")])
            buffer = bytearray(b"abc")
            self.assertEqual(value.run("f5", [buffer, 1, 120]), 120)
            self.assertEqual(buffer, b"axc")
            self.assertEqual(error(lambda: value.run("f5", [buffer, 3, 120])),
                             ("ValueError", "selector buffer extent differs"))
            self.assertEqual(error(lambda: value.run("f5", [buffer, 1, 256])),
                             ("ValueError", "invalid selector store"))
            value.functions["f0"]["blocks"]["b0"][1][0] = 'v0:buffer = const() {"value":[8,9]}'
            self.assertEqual(value.run("f0", []), [8, 9])
            other = owner.HiaSelector(REGISTRY_MEMO_CONTROL_PROGRAM, "f9")
            self.assertEqual(other.run("f0", []), [1, 2])
            if hasattr(value, "_instruction_matches"):
                self.assertIsNot(value._instruction_matches, other._instruction_matches)
            outcomes.append((budgets, errors))
        self.assertEqual(outcomes[0], outcomes[1])

    def test_complete_registry_result_and_all_physical_read_sequences_remain_equal(self):
        observed, traces = [], []
        for owner in (self.previous, self.current, self.current):
            original_read = owner.read
            trace = []
            def capture(root, name):
                raw = original_read(root, name)
                trace.append((name, self.identity(raw)))
                return raw
            with patch.object(owner, "read", capture):
                observed.append(owner.source_registry(ROOT))
            self.assertEqual(len(trace), 49)
            traces.append(trace)
        self.assertEqual(observed[0], observed[1])
        self.assertEqual(observed[0], observed[2])
        self.assertEqual(traces[0], traces[1])
        self.assertEqual(traces[0], traces[2])


class ProviderPhysicalCaptureTests(unittest.TestCase):
    """Keep the provider's original input policy with bounded FD capture."""

    @classmethod
    def setUpClass(cls):
        cls.name = "authoring/ssh_master_async/current_compiler_provider.py"
        spec = importlib.util.spec_from_file_location("provider_physical_capture_controls", ROOT / cls.name)
        cls.owner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.owner)
        correction = json.loads((ROOT / "authoring/source_capture_20261209/RELATION.json").read_bytes())
        cls.proof = correction["provider_physical_capture"]
        prior = dict(cls.owner.__dict__)
        exec(compile(cls.proof["function_change"]["before"], "<original-provider-physical>", "exec", dont_inherit=True), prior)
        cls.previous = staticmethod(prior["physical"])

    def test_current_function_and_complete_provider_inverse_keep_the_original_policy(self):
        import ast
        raw = (ROOT / self.name).read_bytes()
        lines = raw.decode().splitlines(keepends=True)
        node = next(node for node in ast.parse(raw).body if isinstance(node, ast.FunctionDef) and node.name == "physical")
        current = "".join(lines[node.lineno - 1:node.end_lineno])
        self.assertEqual(current, self.proof["function_change"]["after"])
        self.assertEqual(self.owner.pin(current.encode()), self.proof["current_function"])
        self.assertEqual(self.owner.pin(self.proof["function_change"]["before"].encode()), self.proof["prior_function"])
        self.assertFalse(self.proof["current_product_qualified"])
        self.assertEqual(self.proof["original_identity_fields"], [
            "st_dev", "st_ino", "st_mode", "st_size", "st_nlink", "st_mtime_ns", "st_ctime_ns"])
        previous = self.owner.provider_predecessor(self.name, raw)
        old_lines = previous.decode().splitlines(keepends=True)
        old_node = next(node for node in ast.parse(previous).body if isinstance(node, ast.FunctionDef) and node.name == "physical")
        self.assertEqual("".join(old_lines[old_node.lineno - 1:old_node.end_lineno]),
                         self.proof["function_change"]["before"])

    def test_ordinary_modes_and_full_identity_match_and_original_aliases_remain_refused(self):
        with tempfile.TemporaryDirectory(prefix="hia-provider-stable-") as directory:
            root = Path(directory).resolve()
            target = root / "source"
            for raw, mode in ((b"", 0o644), (bytes(range(256)) * 8192, 0o640), (b"executable ordinary mode", 0o755)):
                target.write_bytes(raw)
                target.chmod(mode)
                self.assertEqual(self.previous(target), self.owner.physical(target))
                self.assertEqual(self.owner.physical(target)[0], raw)
            (root / "alias").symlink_to(target)
            (root / "directory").mkdir()
            (root / "directory/file").write_bytes(b"parent canonicality")
            (root / "parent-alias").symlink_to(root / "directory", target_is_directory=True)
            for function in (self.previous, self.owner.physical):
                for name in ("alias", "directory", "parent-alias/file"):
                    with self.subTest(name=name), self.assertRaises(ValueError):
                        function(root / name)
            (root / "hardlink").hardlink_to(target)
            for function in (self.previous, self.owner.physical):
                for name in ("source", "hardlink"):
                    with self.subTest(name=name), self.assertRaises(ValueError):
                        function(root / name)

    def test_actual_provider_open_cut_refuses_a_writerless_fifo_and_closes_its_descriptor(self):
        child = r'''
from pathlib import Path
import importlib.util,json,os,sys,tempfile
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('provider_physical_after',sys.argv[1])
owner=importlib.util.module_from_spec(spec);spec.loader.exec_module(owner)
with tempfile.TemporaryDirectory(prefix='hia-provider-fifo-after-') as directory:
 root=Path(directory).resolve();target=root/'source';target.write_bytes(b'ordinary selected source');target.chmod(0o644)
 original_open=os.open;changed=False;flags_seen=None
 def actual_cut(path,flags,*args,**kwargs):
  global changed,flags_seen
  if Path(path)==target and not changed:
   flags_seen=flags;target.unlink();os.mkfifo(target,0o644);changed=True
  return original_open(path,flags,*args,**kwargs)
 descriptors=len(os.listdir('/proc/self/fd'))
 with patch.object(os,'open',actual_cut):
  try:owner.physical(target)
  except (ValueError,OSError):assert changed
  else:raise AssertionError('actual provider FIFO accepted')
 assert len(os.listdir('/proc/self/fd'))==descriptors
 print(json.dumps({'cut_executed':changed,'no_follow':bool(flags_seen & os.O_NOFOLLOW),
                   'nonblocking':bool(flags_seen & os.O_NONBLOCK),'refused':True,'descriptor_leak':False}))
'''
        try:
            result = subprocess.run([sys.executable, "-I", "-B", "-c", child, str(ROOT / self.name)],
                                    capture_output=True, timeout=3, check=False)
        except subprocess.TimeoutExpired:
            self.fail("provider physical input blocked opening the actual writerless FIFO")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout), {"cut_executed": True, "no_follow": True,
                         "nonblocking": True, "refused": True, "descriptor_leak": False})

    def test_provider_late_changes_growth_shrink_and_read_failure_are_bounded_and_refused(self):
        original_read = os.read
        for mutation in ("same-inode", "regular-replacement", "symlink-replacement", "mode",
                         "link-count", "growth", "shrink", "read-error"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(prefix="hia-provider-late-") as directory:
                root = Path(directory).resolve()
                target = root / "source"
                raw = b"actual selected bytes\x00\xff"
                target.write_bytes(raw)
                target.chmod(0o644)
                first = target.stat()
                changed, captured = False, 0
                def read(descriptor, count):
                    nonlocal changed, captured
                    selected = os.readlink("/proc/self/fd/" + str(descriptor)) == str(target)
                    if selected and mutation == "read-error":
                        changed = True
                        raise OSError("controlled actual provider descriptor failure")
                    chunk = original_read(descriptor, count)
                    if selected:
                        captured += len(chunk)
                        if not changed:
                            changed = True
                            if mutation == "same-inode":
                                target.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                                os.utime(target, ns=(first.st_atime_ns, first.st_mtime_ns))
                            elif mutation in ("regular-replacement", "symlink-replacement"):
                                alternate = root / "alternate"
                                alternate.write_bytes(raw)
                                alternate.chmod(0o644)
                                target.unlink()
                                if mutation == "regular-replacement":
                                    alternate.replace(target)
                                else:
                                    target.symlink_to(alternate)
                            elif mutation == "mode":
                                target.chmod(0o600)
                            elif mutation == "link-count":
                                (root / "other-link").hardlink_to(target)
                            elif mutation == "shrink":
                                target.write_bytes(raw[:-1])
                            else:
                                with target.open("ab") as stream:
                                    stream.write(b"grew" * 16384)
                    return chunk
                descriptors = len(os.listdir("/proc/self/fd"))
                with patch.object(os, "read", read), self.assertRaises((ValueError, OSError)):
                    self.owner.physical(target)
                self.assertTrue(changed)
                self.assertLessEqual(captured, len(raw) + 1)
                self.assertEqual(len(os.listdir("/proc/self/fd")), descriptors)


class InheritedSparseClosureTests(unittest.TestCase):
    """Cover the fixed source domain without changing the inherited job limits."""

    def test_all_five_current_sparse_checkouts_include_every_fixed_binding_member(self):
        import re
        raw = (ROOT / ".github/workflows/hia-runtime-native.yml").read_text()
        binding = json.loads((ROOT / "native/runtime_mcp_sources.json").read_bytes())
        self.assertEqual(len(binding["sources"]), 2623)
        jobs = raw.split("\njobs:\n", 1)[1]
        observed = []
        for match in re.finditer(r"^  ([A-Za-z_][A-Za-z0-9_-]*):[^\n]*\n(.*?)(?=^  [A-Za-z_]|\Z)", jobs, re.M | re.S):
            if "          sparse-checkout: |\n" not in match[2]:
                continue
            observed.append(match[1])
            block = match[2].split("          sparse-checkout: |\n", 1)[1].split("      - name:", 1)[0]
            directories = [line.strip() for line in block.splitlines() if line.strip()]
            self.assertEqual(directories.count("docs"), 1)
            missing = [name for name in binding["sources"] if "/" in name
                       and not any(name == directory or name.startswith(directory + "/") for directory in directories)]
            self.assertEqual(missing, [], match[1])
        self.assertEqual(observed, ["archive_controls", "prepare", "native", "native_collect", "qualify"])

    def test_complete_workflow_preimage_and_every_missing_docs_edit_are_checked(self):
        name = ".github/workflows/hia-runtime-native.yml"
        projection = ".github/scripts/hia_native_prepare_projection.json"
        current = (ROOT / name).read_bytes()
        mapping = json.loads((ROOT / projection).read_bytes())
        row = mapping["files"][name]
        edit = row["edits"][-1]
        self.assertEqual(edit["count"], 5)
        self.assertEqual(edit["current"], edit["old"] + "            docs\n")
        self.assertEqual(current.count(edit["current"].encode()), 5)
        previous = current.replace(edit["current"].encode(), edit["old"].encode())
        self.assertEqual({"bytes": len(previous), "sha256": hashlib.sha256(previous).hexdigest(),
                          "git_blob": hashlib.sha1(b"blob " + str(len(previous)).encode() + b"\0" + previous).hexdigest()},
                         {"bytes": 51546, "sha256": "c49f72949284f0818816e35155b9c9bc8f901acc9b0bc6787adcfcfe179c8efc",
                          "git_blob": "fb08dd971fc4120b51007cd78b5cfbd1bb05a6c8"})
        historical = load_reader(".github/scripts/hia_native_prepare.py", "historical_workflows")
        original = historical(ROOT)
        self.assertEqual(hashlib.sha256(original[name]).hexdigest(),
                         "eb1e77d1512dbc119f093ca09d66d94f71f4aa20072eeee563c888fdac90beda")
        with tempfile.TemporaryDirectory(prefix="hia-sparse-complete-inverse-") as directory:
            root = Path(directory).resolve()
            for source in (projection, *mapping["files"]):
                path = root / source
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((ROOT / source).read_bytes())
                path.chmod(0o644)
            self.assertEqual(historical(root), original)
            pieces = current.split(edit["current"].encode())
            self.assertEqual(len(pieces), 6)
            for omitted in range(5):
                changed = pieces[0]
                for index, piece in enumerate(pieces[1:]):
                    changed += (edit["old"] if index == omitted else edit["current"]).encode() + piece
                (root / name).write_bytes(changed)
                with self.subTest(job=omitted), self.assertRaises(ValueError):
                    historical(root)
            (root / name).write_bytes(current)
            self.assertEqual(historical(root), original)


class RebuiltReaderFollowupControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            "rebuilt_reader_followup_controls", ROOT / "authoring/ssh_master_async/current_compiler_provider.py")
        cls.api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.api)
        cls.binding = (ROOT / "native/runtime_mcp_sources.json").read_bytes()

    def private_inputs(self, directory):
        root = Path(directory).resolve()
        names = set(self.api.READER_FOLLOWUP_PRIOR_SOURCES) | {
            self.api.PROVIDER_RELATION, self.api.CAPTURE_MAP, self.api.CAPTURE_OWNER}
        for name in names:
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
            target.chmod(0o644)
        return root

    def test_current_binding_keeps_every_complete_predecessor(self):
        api = self.api
        immediate, current, previous = api.reader_followup_binding_predecessor(self.binding)
        self.assertEqual(api.pin(immediate), api.READER_FOLLOWUP_PRIOR_BINDING)
        self.assertEqual(len(json.loads(immediate)["sources"]), 2623)
        self.assertEqual(set(json.loads(immediate)["sources"]), set(json.loads(self.binding)["sources"]))
        self.assertEqual(set(current), set(previous))
        rebuilt = api.rebuilt_binding_predecessor(self.binding)
        self.assertEqual(api.pin(rebuilt), api.REBUILT_PRIOR_BINDING)
        old_names = set(json.loads(rebuilt)["sources"])
        current_names = set(json.loads(self.binding)["sources"])
        self.assertEqual(len(old_names), 2617)
        self.assertEqual(len(api.REBUILT_ADDITIONS), 6)
        self.assertEqual(current_names - old_names, set(api.REBUILT_ADDITIONS))
        self.assertEqual(old_names - current_names, set())
        self.assertEqual(api.pin(api.capture_binding_predecessor(self.binding)), api.CAPTURE_PRIOR_BINDING)
        self.assertEqual(api.pin(api.binding_predecessor(self.binding)), api.PRIOR_BINDING)
        for name, pin in api.READER_FOLLOWUP_PRIOR_SOURCES.items():
            self.assertEqual(api.pin(api.reader_followup_source_predecessor(name, current[name])), pin)

    def test_changed_complete_members_are_physically_reread_on_each_call(self):
        api = self.api
        with tempfile.TemporaryDirectory(prefix="hia-rebuilt-reader-followup-") as directory:
            root = self.private_inputs(directory)
            with patch.object(api, "_EXECUTED_PATH", root / api.SELF):
                previous, _, _ = api.reader_followup_binding_predecessor(self.binding)
                self.assertEqual(api.pin(previous), api.READER_FOLLOWUP_PRIOR_BINDING)
                for name in (*api.READER_FOLLOWUP_PRIOR_SOURCES, api.PROVIDER_RELATION):
                    target = root / name
                    raw, before = target.read_bytes(), target.stat()
                    changed = bytes([raw[0] ^ 1]) + raw[1:]
                    target.write_bytes(changed)
                    os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))
                    try:
                        with self.subTest(member=name), self.assertRaises((ValueError, UnicodeError)):
                            api.reader_followup_binding_predecessor(self.binding)
                    finally:
                        target.write_bytes(raw)
                previous, _, _ = api.reader_followup_binding_predecessor(self.binding)
                self.assertEqual(api.pin(previous), api.READER_FOLLOWUP_PRIOR_BINDING)

    def test_missing_extra_renamed_and_relabelled_binding_records_are_refused(self):
        api = self.api
        original = json.loads(self.binding)
        for name in (*api.READER_FOLLOWUP_PRIOR_SOURCES, api.PROVIDER_RELATION):
            for kind in ("missing", "changed", "renamed"):
                changed = json.loads(self.binding)
                if kind == "missing":
                    del changed["sources"][name]
                elif kind == "changed":
                    changed["sources"][name]["sha256"] = "0" * 64
                else:
                    changed["sources"][name + ".other"] = changed["sources"].pop(name)
                with self.subTest(member=name, kind=kind), self.assertRaises(ValueError):
                    api.reader_followup_binding_predecessor(api.encode(changed))
        for key, value in (("current_product_qualified", True), ("unexpected_field", {})):
            changed = json.loads(self.binding)
            changed[key] = value
            with self.subTest(metadata=key), self.assertRaises(ValueError):
                api.reader_followup_binding_predecessor(api.encode(changed))
        self.assertEqual(json.loads(self.binding), original)

    def test_followup_proof_cannot_redefine_the_original_relation_or_source_pins(self):
        api = self.api
        with tempfile.TemporaryDirectory(prefix="hia-rebuilt-reader-proof-") as directory:
            root = self.private_inputs(directory)
            relation_path = root / api.PROVIDER_RELATION
            original = relation_path.read_bytes()
            with patch.object(api, "_EXECUTED_PATH", root / api.SELF):
                relation, observed, previous = api.reader_followup_relation()
                self.assertEqual(observed, original)
                self.assertEqual(api.pin(previous), api.READER_FOLLOWUP_PRIOR_PROVIDER_RELATION)
                for name in api.READER_FOLLOWUP_PRIOR_SOURCES:
                    changed = json.loads(original)
                    changed["reader_followup_413"]["files"][name]["prior"]["sha256"] = "0" * 64
                    relation_path.write_bytes(api.encode(changed))
                    try:
                        with self.subTest(member=name), self.assertRaises(ValueError):
                            api.reader_followup_relation()
                    finally:
                        relation_path.write_bytes(original)
                for key in ("native_qualified", "unexpected_previous_field"):
                    changed = json.loads(original)
                    changed[key] = True
                    relation_path.write_bytes(api.encode(changed))
                    try:
                        with self.subTest(previous_metadata=key), self.assertRaises(ValueError):
                            api.reader_followup_relation()
                    finally:
                        relation_path.write_bytes(original)

    def test_six_campaign_files_and_complete_original_capture_methods_remain_retained(self):
        import ast
        api = self.api
        _, _, previous = api.reader_followup_binding_predecessor(self.binding)
        mapping = json.loads(previous[api.CAPTURE_MAP])
        for name in api.REBUILT_ADDITIONS:
            raw = (ROOT / name).read_bytes()
            expected = {**api.pin(raw), "mode": 0o644,
                        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
            self.assertEqual(mapping["additions"][name], expected)
        name = "tests/test_hia_source_capture.py"
        current = (ROOT / name).read_bytes()
        prior = api.reader_followup_source_predecessor(name, current)
        def methods(raw):
            lines = raw.decode().splitlines(keepends=True)
            return {(group.name, node.name): "".join(lines[node.lineno - 1:node.end_lineno])
                    for group in ast.parse(raw).body if isinstance(group, ast.ClassDef)
                    for node in group.body if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")}
        old, new = methods(prior), methods(current)
        self.assertEqual(len(old), 25)
        self.assertTrue(set(old) <= set(new))
        changed = ("ConvergedProviderCaptureTests", "test_real_changed_main_source_cannot_enter_the_preceding_provider_binding")
        before = "                 | {api.CAPTURE_MAP, api.CAPTURE_OWNER, api.CAPTURE_HELPER})\n"
        after = "                 | {api.CAPTURE_MAP, api.CAPTURE_OWNER, api.CAPTURE_HELPER, api.REGISTRY_CAPTURE_MEMBER})\n"
        for key, body in old.items():
            actual = new[key]
            if key == changed:
                self.assertEqual(actual.count(after), 1)
                actual = actual.replace(after, before, 1)
            self.assertEqual(actual, body)



if __name__ == "__main__":
    unittest.main()
