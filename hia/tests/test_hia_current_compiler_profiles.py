# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""An explicit current profile cannot fall back or escape source custody."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


service = module("current_profile_service", "scripts/public_hia_service_compiler.py")
public = module("current_profile_public", "scripts/public_current_member_compiler.py")
SELECTED = "native/current_hia_compiler_d5e29598.json"


class CurrentCompilerProfileTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-current-profile-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.runtime = self.root / "runtime"
        self.hepta = self.root / "hepta"
        (self.runtime / "native").mkdir(parents=True)
        self.hepta.mkdir()
        self.cold = self.root / "cold.json"
        self.area = self.root / "compiler"

    def profile(self, name, commit="1" * 40, tree="2" * 40):
        value = {
            "schema": "hepta.runtime.public-hia-service-compiler.v1",
            "compile_entry": "tools.qualify_hia_selfhost.compile_stage",
            "source_capacity": 1 << 20, "output_capacity": 1 << 20,
            "workspace_capacity": 1 << 20, "source_commit": commit,
            "source_tree": tree, "compiler": {"bytes": 645560, "sha256": "a" * 64},
        }
        path = self.runtime / name
        path.write_text(json.dumps(value) + "\n")
        return path

    def service_compiler(self, name):
        return service.CurrentServiceCompiler(
            self.runtime, self.hepta, self.cold, self.area, compiler_profile=name)

    def test_invalid_profile_names_never_read_a_profile(self):
        for name in ("", "/tmp/profile.json", "../native/profile.json",
                     "native/../profile.json", "./native/profile.json",
                     "native/sub/profile.json", "native/profile.json/extra",
                     "native/profile.json\0", "native\\profile.json", None, True):
            with self.subTest(name=name), patch.object(service, "read_regular") as read:
                with self.assertRaisesRegex(ValueError, "named native source file"):
                    self.service_compiler(name)
                read.assert_not_called()

    def test_symlink_profile_cannot_redirect_to_the_default(self):
        self.profile(service.PROFILE)
        (self.runtime / SELECTED).symlink_to(Path(service.PROFILE).name)
        with self.assertRaisesRegex(ValueError, "ordinary single-link input"):
            self.service_compiler(SELECTED)

    def test_hardlinked_profile_cannot_alias_the_default(self):
        original = self.profile(service.PROFILE)
        (self.runtime / SELECTED).hardlink_to(original)
        with self.assertRaisesRegex(ValueError, "ordinary single-link input"):
            self.service_compiler(SELECTED)

    def test_same_image_digest_does_not_substitute_another_source_tuple(self):
        def git(*args):
            return subprocess.check_output(["git", "-C", str(self.hepta), *args],
                                           stderr=subprocess.PIPE).decode().strip()
        git("init", "-q")
        (self.hepta / "source.txt").write_text("actual source\n")
        git("add", "source.txt")
        git("-c", "user.name=Profile test", "-c", "user.email=test@example.invalid",
            "commit", "-qm", "Bind test source")
        self.profile(service.PROFILE, git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}"))
        self.profile(SELECTED)
        with patch.object(service.SourceBoundCompilerModules, "install") as install:
            with self.assertRaisesRegex(ValueError, "compiler checkout identity differs"):
                self.service_compiler(SELECTED)
            install.assert_not_called()
        self.assertFalse(self.area.exists())

    def test_public_profile_must_be_in_the_complete_source_binding(self):
        self.profile(SELECTED)
        sources = {name: {} for name in (public.SELF, public.CURRENT,
            public.COMPILER_PROFILE, public.LEGACY_BUILD, public.LEGACY_LOADER,
            public.SOURCE_RELATION, public.LEGACY_BUILD_FIXTURE)}
        (self.runtime / public.BINDING).write_text(json.dumps({
            "schema": "hepta.runtime.public-source-closure.v2", "sources": sources}))
        with patch.object(public.CurrentPublicCompiler, "check_runtime") as check:
            with self.assertRaisesRegex(ValueError, "absent from the full source binding"):
                public.CurrentPublicCompiler(self.runtime, self.hepta, self.cold, self.area,
                    expected_runtime_commit="1" * 40, expected_runtime_tree="2" * 40,
                    expected_hepta_commit="3" * 40, expected_hepta_tree="4" * 40,
                    compiler_profile=SELECTED)
            check.assert_not_called()
        self.assertFalse(self.area.exists())

    def test_recheck_fences_the_selected_profile_after_admission(self):
        default = self.profile(service.PROFILE)
        selected = self.profile(SELECTED, "3" * 40, "4" * 40)
        owner = service.CurrentServiceCompiler.__new__(service.CurrentServiceCompiler)
        owner.inputs = types.SimpleNamespace(unchanged=lambda: None)
        owner.runtime = self.runtime
        owner.profile_path = selected
        owner.profile_raw = selected.read_bytes()
        owner.source_identity = {"commit": "3" * 40, "tree": "4" * 40}
        owner.sources = {"source.txt": "captured"}
        owner.git_identity = lambda: owner.source_identity
        owner.read_source_tree = lambda: owner.sources
        owner.bootstrap = lambda: None
        owner.loaded_sources = lambda: {}
        owner._recheck()
        default.write_text("unrelated old profile\n")
        owner._recheck()
        selected.write_text("changed selected profile\n")
        with self.assertRaisesRegex(ValueError, "compiler source changed"):
            owner._recheck()


if __name__ == "__main__":
    unittest.main()
