#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Offline environment/admission controls; no daemon, Runtime or HIA execution."""
from __future__ import annotations

import copy
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy"))
import package_private_release as base
import package_hia_release_pair as pair
import qualify_hia_installed_mcp as gate


def module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


helper = module("operator_original_helper_controls", "tests/hia_native_helper_mcp_integration.py")
installed = module("operator_original_installed_controls", "tests/test_hia_installed_mcp.py")
packaging = module("operator_original_packaging_controls", "tests/test_private_release_pair.py")


class EnvironmentControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def args(self, **fields):
        return SimpleNamespace(allow_disposable_sshd=False, **fields)

    def selected(self, args, environment):
        # Metadata-only owner substitution lets the same controls run as root
        # in a container; no real private fixture or SSH is instantiated.
        uid = os.getuid() or 12345
        original_stat = Path.stat
        def observed(path, *args, **kwargs):
            row = original_stat(path, *args, **kwargs)
            if path == self.root:
                values = list(row)
                values[4] = uid
                return os.stat_result(values)
            return row
        with mock.patch.object(helper.os, "getuid", return_value=uid), mock.patch.object(Path, "stat", observed):
            return gate.qualification_workspace(args, environment, helper)

    def private(self, **extra):
        return self.args(environment_profile=gate.PRIVATE_LOCAL_ENVIRONMENT,
            allow_private_local_sshd=True, private_local_root=self.root, **extra)

    def test_original_github_default_is_preserved(self):
        args = self.args()
        args.allow_disposable_sshd = True
        workspace, selected = self.selected(args, {"GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_TEMP": str(self.root)})
        self.assertEqual(workspace, self.root)
        self.assertEqual(selected.environment_profile, gate.GITHUB_ENVIRONMENT)
        self.assertFalse(selected.allow_private_local_sshd)

    def test_original_github_requires_both_actual_environment_and_authorization(self):
        args = self.args()
        for environment in ({}, {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_TEMP": str(self.root)}):
            with self.subTest(environment=environment), self.assertRaises((ValueError, RuntimeError)):
                self.selected(args, environment)
        args.allow_disposable_sshd = True
        with self.assertRaises((ValueError, RuntimeError)):
            self.selected(args, {"GITHUB_ACTIONS": "true", "RUNNER_TEMP": str(self.root)})

    def test_explicit_private_profile_selects_the_original_owned_workspace(self):
        workspace, selected = self.selected(self.private(), {})
        self.assertEqual(workspace, self.root)
        self.assertEqual(selected.environment_profile, helper.PRIVATE_LOCAL_ENVIRONMENT)
        self.assertFalse(selected.allow_disposable_sshd)

    def test_private_profile_requires_its_own_authorization(self):
        args = self.private()
        args.allow_private_local_sshd = False
        with self.assertRaises((ValueError, RuntimeError)):
            self.selected(args, {})

    def test_private_and_disposable_modes_cannot_be_mixed(self):
        args = self.private()
        args.allow_disposable_sshd = True
        with self.assertRaises((ValueError, RuntimeError)):
            self.selected(args, {})

    def test_default_profile_cannot_silently_accept_private_fields(self):
        args = self.args(allow_private_local_sshd=True, private_local_root=self.root)
        args.allow_disposable_sshd = True
        with self.assertRaises((ValueError, RuntimeError)):
            self.selected(args, {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_TEMP": str(self.root)})

    def test_existing_dev_fields_are_not_erased_to_allow_a_mix(self):
        for fields in ({"existing_dev_root": self.root}, {"existing_dev_ssh_target": "ssh://user@127.0.0.1:22"}):
            with self.subTest(fields=fields), self.assertRaises((ValueError, RuntimeError)):
                self.selected(self.private(**fields), {})

    def test_local_report_cannot_claim_github_observation(self):
        for environment in ({"GITHUB_ACTIONS": "true"}, {"GITHUB_ACTIONS": "false"}, {"RUNNER_ENVIRONMENT": "dev"}):
            with self.subTest(environment=environment), self.assertRaises((ValueError, RuntimeError)):
                self.selected(self.private(), environment)

    def test_producer_selector_overrides_remain_refused(self):
        for key in ("HEPTA_HIA_ASSEMBLY_CORE_MANIFEST", "HIA_TRANSPORT_ARGUMENTS_SHA256"):
            with self.subTest(key=key), self.assertRaises((ValueError, RuntimeError)):
                self.selected(self.private(), {key: "foreign"})

    def test_private_workspace_with_other_writers_is_refused(self):
        self.root.chmod(0o777)
        with self.assertRaises((ValueError, RuntimeError)):
            self.selected(self.private(), {})

    def test_unknown_environment_is_not_an_implicit_existing_dev_selection(self):
        with self.assertRaises(ValueError):
            self.selected(self.args(environment_profile="unknown"), {})


class SourceMCPAdmissionControls(unittest.TestCase):
    def fixture(self):
        report, identities = packaging.ReleaseControls().common()
        report["environment_profile"] = gate.PRIVATE_LOCAL_ENVIRONMENT
        report["environment_observation"] = {"GITHUB_ACTIONS": None, "RUNNER_ENVIRONMENT": None}
        report["private_local_ssh_fixture_sha256"] = "a" * 64
        report["checks"]["private_same_user_host_and_resource_properties_observed"] = True
        return report, {**identities, "fixture_sha256": "a" * 64}

    def test_operator_metadata_requires_explicit_separate_admission(self):
        report, identities = self.fixture()
        self.assertIsNone(gate.admit_private_source_mcp(report, **identities))
        identities.pop("fixture_sha256")
        with self.assertRaisesRegex(ValueError, "genuine GitHub"):
            pair.admit_mcp(report, **identities)

    def test_original_binary_source_cold_and_control_binding_remains_required(self):
        original, identities = self.fixture()
        mutations = (lambda r: r.update(runtime_binary_sha256="0" * 64),
            lambda r: r.update(cold_report_sha256="0" * 64), lambda r: r.update(client_sha256="0" * 64),
            lambda r: r["sources_after"]["runtime"].update(commit="0" * 40),
            lambda r: r["checks"].pop("restart_exact_replay_without_new_job"),
            lambda r: r.update(cleanup_errors=["unconfirmed original owner"]),
            lambda r: r["scope"].update(whole_worker_native=True))
        for mutate in mutations:
            report = copy.deepcopy(original)
            mutate(report)
            with self.assertRaises(ValueError):
                gate.admit_private_source_mcp(report, **identities)

    def test_private_fixture_observation_cannot_be_substituted(self):
        original, identities = self.fixture()
        for mutate in (lambda r: r.update(private_local_ssh_fixture_sha256="b" * 64),
                       lambda r: r.update(environment_profile=gate.GITHUB_ENVIRONMENT),
                       lambda r: r["environment_observation"].update(GITHUB_ACTIONS="true"),
                       lambda r: r["checks"].update(private_same_user_host_and_resource_properties_observed=1)):
            report = copy.deepcopy(original)
            mutate(report)
            with self.assertRaises(ValueError):
                gate.admit_private_source_mcp(report, **identities)

    def test_malformed_expected_fixture_digest_is_rejected(self):
        report, identities = self.fixture()
        for digest in ("g" * 64, "a" * 63, None):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                gate.admit_private_source_mcp(report, **{**identities, "fixture_sha256": digest})


class InstalledOperatorAdmissionControls(unittest.TestCase):
    def fixture(self):
        report, arguments = installed.InstalledReportControls().fixture()
        controller = {name: {"path": "/synthetic-controller/" + name + ".py", "bytes": 10,
            "mode": "0644", "sha256": arguments["client_sha256"]}
            for name in ("qualifier", "release_base", "pair_contract", "installed_entry")}
        report.update(environment_profile=gate.PRIVATE_LOCAL_ENVIRONMENT,
            environment_observation={"GITHUB_ACTIONS": None, "RUNNER_ENVIRONMENT": None},
            private_local_ssh_fixture_sha256="a" * 64, operator_controller=controller,
            operator_controller_after=copy.deepcopy(controller))
        arguments.update(environment_profile=gate.PRIVATE_LOCAL_ENVIRONMENT,
            private_fixture_sha256="a" * 64, operator_controller=controller)
        return report, arguments

    def test_installed_operator_observation_is_distinct_from_github(self):
        report, arguments = self.fixture()
        self.assertTrue(gate.admit_report(report, **arguments)["installed_MCP_verified"])
        for key in ("environment_profile", "private_fixture_sha256", "operator_controller"):
            arguments.pop(key)
        with self.assertRaisesRegex(ValueError, "runner provenance"):
            gate.admit_report(report, **arguments)

    def test_controller_rebinding_after_execution_is_refused(self):
        report, arguments = self.fixture()
        report["operator_controller_after"]["installed_entry"]["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            gate.admit_report(report, **arguments)

    def test_original_all_twenty_controls_and_budgets_still_required(self):
        original, arguments = self.fixture()
        for key in pair.REQUIRED_CHECKS | gate.EXTRA_CHECKS:
            report = copy.deepcopy(original)
            del report["checks"][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                gate.admit_report(report, **arguments)
        report = copy.deepcopy(original)
        report["budgets"]["transport_seconds"] = 181
        with self.assertRaises(ValueError):
            gate.admit_report(report, **arguments)

    def test_private_environment_or_fixture_drift_refused(self):
        original, arguments = self.fixture()
        for mutate in (lambda r: r.update(private_local_ssh_fixture_sha256="b" * 64),
                       lambda r: r["environment_observation"].update(GITHUB_ACTIONS="true"),
                       lambda r: r.update(environment_profile="existing-dev-ssh-v1")):
            report = copy.deepcopy(original)
            mutate(report)
            with self.assertRaises(ValueError):
                gate.admit_report(report, **arguments)

    def test_four_controller_sources_are_retained_separately_from_binary_build(self):
        controller = gate.controller_inventory()
        self.assertEqual(set(controller), {"qualifier", "release_base", "pair_contract", "installed_entry"})
        for row in controller.values():
            self.assertEqual(base.capture(Path(row["path"]))[1], {key: row[key] for key in ("bytes", "mode", "sha256")})


if __name__ == "__main__":
    unittest.main(verbosity=2)
