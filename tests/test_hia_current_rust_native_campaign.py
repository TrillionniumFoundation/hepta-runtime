#!/usr/bin/env python3
"""Exercise real private-release archive admission and common-report refusals.

Fixtures test data custody only. They do not claim a Rust build, SSH endpoint,
native installation, or any completed MCP call.
"""
from __future__ import annotations

import copy
import importlib.util
import io
import json
from pathlib import Path, PurePosixPath
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


def load(name):
    path = ROOT / "tests" / name
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py"), path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


campaign = load("hia_current_rust_native_campaign.py")
public = load("hia_installed_public_jobs_integration.py")


class CompleteArchive(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hia-rust-release-custody-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.destination = self.root / "extracted"
        self.payloads = {"bin/hepta-runtime": b"original runtime bytes\n",
            "bin/hepta-runtime-jobctl": b"original job helper bytes\n",
            "deploy/contract.json": b'{"complete":"original"}\n'}
        self.files = {name: {**campaign.pin(raw), "mode": "0755" if name.startswith("bin/") else "0644"}
                      for name, raw in self.payloads.items()}
        self.manifest = json.dumps({"files": self.files}, sort_keys=True).encode() + b"\n"

    def rows(self):
        payloads = {"hepta-runtime/" + name: raw for name, raw in self.payloads.items()}
        payloads["hepta-runtime/manifest.json"] = self.manifest
        directories = {str(parent) for name in payloads for parent in PurePosixPath(name).parents
                       if str(parent) != "."}
        result = []
        for name in sorted(directories):
            member = tarfile.TarInfo(name)
            member.type, member.mode = tarfile.DIRTYPE, 0o755
            result.append((member, b""))
        for name, raw in payloads.items():
            member = tarfile.TarInfo(name)
            member.size, member.mode = len(raw), 0o755 if "/bin/" in name else 0o644
            result.append((member, raw))
        return result

    def archive(self, rows=None):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as archive:
            for member, raw in self.rows() if rows is None else rows:
                archive.addfile(member, io.BytesIO(raw) if member.isfile() else None)
        return stream.getvalue()

    def unpack(self, rows=None):
        return campaign.unpack_release(self.archive(rows), self.manifest, self.files, self.destination)

    def test_all_complete_bytes_modes_and_inside_manifest_survive(self):
        manifest, expected = self.unpack()
        self.assertEqual(manifest.read_bytes(), self.manifest)
        before = campaign.release_inventory(self.destination, expected, public.ordinary)
        self.assertEqual(set(before), {"hepta-runtime/" + name for name in self.files}
                         | {"hepta-runtime/manifest.json"})
        for name, raw in self.payloads.items():
            self.assertEqual((manifest.parent / name).read_bytes(), raw)

    def test_same_length_payload_tampering_fails_before_any_executable_write(self):
        rows = self.rows()
        index = next(i for i, (member, _) in enumerate(rows) if member.name.endswith("/bin/hepta-runtime"))
        member, raw = rows[index]
        rows[index] = (member, b"X" + raw[1:])
        with self.assertRaisesRegex(ValueError, "complete private release payload differs"):
            self.unpack(rows)
        self.assertFalse(self.destination.exists())

    def test_symlink_hardlink_and_special_file_cannot_supply_a_member(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE):
            rows = self.rows()
            index = next(i for i, (member, _) in enumerate(rows) if member.name.endswith("/bin/hepta-runtime"))
            member = copy.copy(rows[index][0])
            member.type, member.size, member.linkname = kind, 0, "/outside/runtime"
            rows[index] = (member, b"")
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "linked, special or unexpected"):
                self.unpack(rows)
            self.assertFalse(self.destination.exists())

    def test_traversal_absolute_and_ambiguous_member_names_are_refused(self):
        for name in ("../escape", "/escape", "hepta-runtime/../escape", "hepta-runtime//bin/runtime",
                     "hepta-runtime/./bin/runtime", "hepta-runtime\\bin\\runtime"):
            rows = self.rows()
            member = tarfile.TarInfo(name)
            member.mode = 0o644
            rows.append((member, b""))
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.unpack(rows)
            self.assertFalse(self.destination.exists())

    def test_duplicate_missing_and_additional_members_do_not_pass(self):
        original = self.rows()
        variants = [original + [copy.deepcopy(original[-1])], original[:-1]]
        member = tarfile.TarInfo("hepta-runtime/unlisted")
        member.mode = 0o644
        variants.append(original + [(member, b"")])
        for rows in variants:
            with self.subTest(count=len(rows)), self.assertRaises(ValueError):
                self.unpack(rows)
            self.assertFalse(self.destination.exists())

    def test_permissions_and_declared_length_are_not_repaired(self):
        for field, value in (("mode", 0o644), ("mode", 0o4755), ("size", 1)):
            rows = self.rows()
            member = next(member for member, _ in rows if member.name.endswith("/bin/hepta-runtime"))
            setattr(member, field, value)
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, "size or mode differs"):
                self.unpack(rows)
            self.assertFalse(self.destination.exists())

    def test_the_inside_manifest_must_match_the_complete_outside_copy(self):
        rows = self.rows()
        index = next(i for i, (member, _) in enumerate(rows) if member.name.endswith("/manifest.json"))
        member, raw = rows[index]
        rows[index] = (member, b"X" + raw[1:])
        with self.assertRaises(ValueError):
            self.unpack(rows)
        self.assertFalse(self.destination.exists())

    def test_terminal_custody_detects_same_bytes_on_a_new_inode(self):
        manifest, expected = self.unpack()
        before = campaign.release_inventory(self.destination, expected, public.ordinary)
        path = manifest.parent / "bin/hepta-runtime"
        raw = path.read_bytes()
        path.rename(self.root / "old-runtime")
        path.write_bytes(raw)
        path.chmod(0o755)
        after = campaign.release_inventory(self.destination, expected, public.ordinary)
        self.assertEqual(before["hepta-runtime/bin/hepta-runtime"]["sha256"],
                         after["hepta-runtime/bin/hepta-runtime"]["sha256"])
        self.assertNotEqual(before, after)

    def test_terminal_custody_rejects_extra_directories_and_symlinks(self):
        manifest, expected = self.unpack()
        extra = manifest.parent / "extra"
        extra.mkdir()
        with self.assertRaises(ValueError):
            campaign.release_inventory(self.destination, expected, public.ordinary)
        extra.rmdir()
        binary = manifest.parent / "bin/hepta-runtime"
        retained = self.root / "runtime-retained"
        binary.rename(retained)
        binary.symlink_to(retained)
        with self.assertRaises((OSError, RuntimeError, ValueError)):
            campaign.release_inventory(self.destination, expected, public.ordinary)


class CompleteChildReports(unittest.TestCase):
    def setUp(self):
        self.sources = {"runtime": {"commit": "a" * 40}, "hepta": {"commit": "b" * 40}}
        self.profile = "committed_seven_roots_and_derived_native_frontend"
        self.native = {"schema": "hepta.runtime.current-native-campaign.v2", "status": "PASS",
            "cleanup_errors": [], "sources": self.sources, "profile": self.profile,
            "checks": {"acceptance": True, "lifecycle": True,
                "same_parent_and_complete_installed_images_retained": True}}
        self.parent_pin, self.release_pin = campaign.pin(b"parent"), campaign.pin(b"release")
        self.rust = {"schema": "hepta.runtime.current-rust-native-installed-consumer.v2", "status": "PASS",
            "cleanup_errors": [], "sources": self.sources,
            "checks": {key: True for key in (
                "same_sources_private_rust_release_cold_package_and_installation",
                "original_eleven_tool_scenario_with_rollback_after_rust_restart",
                "original_responses_recovered_without_new_or_rewritten_jobs",
                "final_complete_sources_and_installation_unchanged",
                "current_mode8_and_complete_installed_profile_retained")},
            "claims": {key: True for key in ("actual_rust_mcp_entry", "all_eleven_native_hia_tools",
                "rollback_after_rust_restart", "original_request_recovery")},
            "worker_installation_admission": {"schema": "hepta.runtime.current-mode8-installation.v1",
                "authority": {"native": True, "count": 1}},
            "current_installed_profile": {"fixture": "private state, retained authority"},
            "parent": {"path": "/fixture/parent", **self.parent_pin},
            "private_rust_release": {"manifest": {"path": "/fixture/release", **self.release_pin}}}

    def admit(self, native=None, rust=None):
        campaign.native_result(self.native if native is None else native, self.sources, self.profile)
        campaign.rust_result(self.rust if rust is None else rust, self.sources, self.parent_pin, self.release_pin)

    def test_complete_original_consumers_bind_the_same_pair_parent_and_release(self):
        self.admit()

    def test_failed_cleanup_or_another_source_cannot_be_relabelled(self):
        for original in (self.native, self.rust):
            for field, value in (("status", "HOLD"), ("cleanup_errors", ["original job unknown"]),
                                  ("sources", {"runtime": {"commit": "c" * 40}})):
                changed = copy.deepcopy(original)
                changed[field] = value
                with self.subTest(schema=original["schema"], field=field), self.assertRaises(ValueError):
                    self.admit(**{"native" if original is self.native else "rust": changed})

    def test_every_original_check_is_required_and_integer_true_is_rejected(self):
        for original in (self.native, self.rust):
            for key in original["checks"]:
                changed = copy.deepcopy(original)
                changed["checks"][key] = 1
                with self.subTest(schema=original["schema"], key=key), self.assertRaises(ValueError):
                    self.admit(**{"native" if original is self.native else "rust": changed})
            changed = copy.deepcopy(original)
            del changed["checks"][next(iter(changed["checks"]))]
            with self.assertRaises(ValueError):
                self.admit(**{"native" if original is self.native else "rust": changed})

    def test_rust_cannot_substitute_another_parent_release_or_partial_tool_scenario(self):
        for name in self.rust["claims"]:
            changed = copy.deepcopy(self.rust)
            changed["claims"][name] = False
            with self.subTest(claim=name), self.assertRaises(ValueError):
                self.admit(rust=changed)
        for path in (("parent",), ("private_rust_release", "manifest")):
            changed = copy.deepcopy(self.rust)
            row = changed
            for key in path:
                row = row[key]
            row["sha256"] = "0" * 64
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.admit(rust=changed)


    def test_legacy_campaign_and_rust_schemas_are_not_promoted(self):
        for name, original, legacy in (("native", self.native, "hepta.runtime.current-native-campaign.v1"),
            ("rust", self.rust, "hepta.runtime.current-rust-native-installed-consumer.v1")):
            changed = copy.deepcopy(original)
            changed["schema"] = legacy
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.admit(**{name: changed})

    def test_complete_mode8_admission_and_private_profile_cannot_be_omitted(self):
        for name in ("worker_installation_admission", "current_installed_profile"):
            changed = copy.deepcopy(self.rust)
            del changed[name]
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.admit(rust=changed)

    def test_nested_boolean_integer_installation_transplant_is_rejected(self):
        changed = copy.deepcopy(self.rust)
        changed["worker_installation_admission"]["authority"]["native"] = 1
        with self.assertRaises(ValueError):
            campaign.rust_result(changed, self.sources, self.parent_pin, self.release_pin,
                admission=self.rust["worker_installation_admission"], profile=self.rust["current_installed_profile"])

    def test_exact_actual_private_profile_binding_is_required(self):
        campaign.rust_result(self.rust, self.sources, self.parent_pin, self.release_pin,
            admission=self.rust["worker_installation_admission"], profile=self.rust["current_installed_profile"])
        changed = copy.deepcopy(self.rust["current_installed_profile"])
        changed["replacement"] = True
        with self.assertRaises(ValueError):
            campaign.rust_result(self.rust, self.sources, self.parent_pin, self.release_pin,
                admission=self.rust["worker_installation_admission"], profile=changed)




class PreservedWorkflowGates(unittest.TestCase):
    def test_complete_original_private_release_job_is_an_unchanged_prefix(self):
        original = (ROOT / ".github/workflows/release.yml").read_text()
        current = (ROOT / ".github/workflows/hia-current-rust-native-campaign.yml").read_text()
        release, native = current.split("\n  installed-rust-native:\n")
        self.assertEqual(release.split("permissions:", 1)[1], original.split("permissions:", 1)[1])
        self.assertIn("branches: ['codex/hia-common-rust-native-qualified-*']", release)
        self.assertNotIn("schedule:", current)
        self.assertIn("    needs: verify-release\n", native)
        self.assertIn("    timeout-minutes: 360\n", native)
        self.assertIn("        timeout-minutes: 330\n", native)
        for name in ("test_hia_current_native_protocol", "test_hia_current_native_acceptance",
                     "test_hia_current_native_lifecycle", "test_hia_current_native_campaign",
                     "test_hia_current_native_agent", "test_hia_native_complete_transport.py"):
            self.assertIn(name, native)
        self.assertIn("tests/hia_current_rust_native_campaign.py", native)
        self.assertIn("!${{ runner.temp }}/hia-current-rust-native/**/private/**", native)
        self.assertNotIn("GITHUB_ACTIONS:", native)
        self.assertNotIn("RUNNER_ENVIRONMENT:", native)


if __name__ == "__main__":
    unittest.main(verbosity=2)
