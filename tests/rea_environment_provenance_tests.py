#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# Licensed under the Apache License, Version 2.0.
"""Synthetic Git-object and refusal tests; no historical private paths or network."""

from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ledger = load("rea_compatibility_ledger")
provenance = load("rea_environment_provenance")


class DocumentaryProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        subprocess.run(["git", "init", "--quiet", str(self.root)], check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       env=provenance.git_environment())
        (self.root / "probe.py").write_bytes(b"synthetic read-only probe")
        observations = []
        for index, host in enumerate(("fixture-a", "fixture-b")):
            value = {"qualification": "DISCOVERY_ONLY",
                     "path": "/synthetic-account-" + str(index) + "/bin"}
            observations.append({"host": host, "job_id": "job-" + str(index),
                                 "exit_code": 0, "output_complete": True, "output_durable": True,
                                 "stdout_sha256": ledger.sha256(
                                     (json.dumps(value, sort_keys=True) + "\n").encode()),
                                 "observation": value})
        self.original = {
            "schema": provenance.ORIGINAL_SCHEMA,
            "probe": {"path": "probe.py", "sha256": ledger.sha256(b"synthetic read-only probe")},
            "observations": observations,
            "components": {"engine": {"qualification": "NOT_ESTABLISHED",
                                       "observed_hosts": ["fixture-a", "fixture-b"]}},
            "selected_path_observation": {"scope": "path existence only",
                                          "observation": {"path": "/synthetic-account-0/tool"}},
        }
        self.derived = deepcopy(self.original)
        changes = [
            {"pointer": "/observations/0/observation/path", "replacement": "/REDACTED/bin"},
            {"pointer": "/observations/1/observation/path", "replacement": "/REDACTED/bin"},
            {"pointer": "/selected_path_observation/observation/path", "replacement": "/REDACTED/tool"},
        ]
        for change in changes:
            provenance.replace_string(self.derived, change["pointer"], change["replacement"])
        self.original_raw = (json.dumps(self.original, indent=2) + "\n").encode()
        self.derived_raw = (json.dumps(self.derived, indent=2) + "\n").encode()
        original_blob = self.put("blob", self.original_raw)
        derived_blob = self.put("blob", self.derived_raw)
        original_commit = self.commit(original_blob)
        derived_commit = self.commit(derived_blob, original_commit)
        self.contract = {
            "schema": "hepta.rea.historical-deidentification.v1",
            "original_source": {"path": "fixture.json", "commit": original_commit,
                                "blob": original_blob, "bytes": len(self.original_raw),
                                "sha256": ledger.sha256(self.original_raw)},
            "deidentified_source": {"commit": derived_commit, "parent": original_commit,
                                    "blob": derived_blob, "bytes": len(self.derived_raw),
                                    "sha256": ledger.sha256(self.derived_raw)},
            "original_stdout": {"records": provenance.record_bindings(self.original)},
            "derivation": {"changed_string_count": 3, "changed_strings": changes},
            "representation": {"sha256": ledger.digest_json(self.derived)},
        }
        self.environment = self.wrap(self.derived)
        self.contract_patch = mock.patch.object(provenance, "HISTORICAL_CONTRACT", self.contract)
        self.contract_patch.start()
        self.addCleanup(self.contract_patch.stop)
        self.loader_patch = mock.patch.object(ledger, "environment_provenance_module", return_value=provenance)
        self.loader_patch.start()
        self.addCleanup(self.loader_patch.stop)

    def put(self, kind, raw):
        result = subprocess.run(["git", "-C", str(self.root), "hash-object", "-t", kind,
                                 "-w", "--stdin"], input=raw, check=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=provenance.git_environment())
        return result.stdout.decode().strip()

    def commit(self, blob, parent=None):
        tree = subprocess.run(["git", "-C", str(self.root), "mktree"], check=True,
                              input=("100644 blob " + blob + "\tfixture.json\n").encode(),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=provenance.git_environment()).stdout.decode().strip()
        text = "tree " + tree + "\n"
        if parent is not None:
            text += "parent " + parent + "\n"
        text += ("author Fixture <fixture@example.invalid> 0 +0000\n"
                 "committer Fixture <fixture@example.invalid> 0 +0000\n\nfixture\n")
        return self.put("commit", text.encode())

    def wrap(self, value):
        result = deepcopy(value)
        result["schema"] = provenance.DERIVED_SCHEMA
        result[provenance.PROVENANCE_KEY] = deepcopy(self.contract)
        return result

    def verify(self, environment=None):
        return provenance.verify(self.root, self.environment if environment is None else environment,
                                 parse_json=ledger.parse_json, digest_json=ledger.digest_json,
                                 validate_original=ledger.validate_environment)

    def test_real_synthetic_git_objects_and_v2_dispatch_pass_offline(self):
        with mock.patch.object(provenance, "fetch_source", side_effect=AssertionError("network path used")):
            receipt = self.verify()
            self.assertIs(ledger.validate_environment(self.root, self.environment), self.environment)
        self.assertEqual(receipt["original_stdout_records"], 2)
        self.assertEqual(receipt["changed_strings"], 3)
        self.assertFalse(receipt["original_durable_stdout_files_recovered"])
        self.assertEqual(receipt["new_probe_runs"], 0)
        self.assertEqual(receipt["provider_qualification"], "NOT_ESTABLISHED")
        self.assertEqual(receipt["selected_path_stdout_identity"], "NOT_PRESENT_IN_ORIGINAL_RECORD")

    def test_v1_original_passes_but_redacted_v1_never_downgrades(self):
        self.assertIs(ledger.validate_environment(self.root, self.original), self.original)
        for document in (deepcopy(self.derived), deepcopy(self.environment)):
            document["schema"] = provenance.ORIGINAL_SCHEMA
            with self.subTest(has_provenance=provenance.PROVENANCE_KEY in document), \
                    self.assertRaisesRegex(ledger.LedgerError, "stdout identity mismatch"):
                ledger.validate_environment(self.root, document)

    def test_missing_original_blob_fails_without_network_or_derived_fallback(self):
        oid = self.contract["original_source"]["blob"]
        (self.root / ".git/objects" / oid[:2] / oid[2:]).unlink()
        with mock.patch.object(provenance, "fetch_source", side_effect=AssertionError("fetch attempted")), \
                self.assertRaisesRegex(provenance.ProvenanceError, "unavailable.*offline"):
            self.verify()

    def test_original_stdout_is_rechecked_after_source_authentication(self):
        bad = deepcopy(self.original)
        bad["observations"][0]["observation"]["path"] = "/synthetic-other/bin"
        with mock.patch.object(provenance, "source_documents",
                               return_value=(json.dumps(bad).encode(), self.derived_raw)), \
                self.assertRaisesRegex(ledger.LedgerError, "stdout identity mismatch"):
            self.verify()

    def test_declared_source_or_mapping_cannot_self_authorize(self):
        for section, key, replacement in (
            ("original_source", "commit", "0" * 40),
            ("original_source", "blob", "0" * 40),
            ("original_source", "sha256", "0" * 64),
            ("deidentified_source", "parent", "0" * 40),
            ("representation", "sha256", "0" * 64),
            ("derivation", "changed_string_count", 0),
        ):
            bad = deepcopy(self.environment)
            bad[provenance.PROVENANCE_KEY][section][key] = replacement
            with self.subTest(section=section, key=key), \
                    self.assertRaisesRegex(provenance.ProvenanceError, "fixed approved contract"):
                self.verify(bad)

    def test_actual_blob_size_digest_and_commit_path_are_checked(self):
        for field, replacement, message in (
            ("bytes", len(self.original_raw) + 1, "size mismatch"),
            ("sha256", "0" * 64, "digest mismatch"),
            ("blob", self.contract["deidentified_source"]["blob"], "commit/path/blob"),
        ):
            changed = deepcopy(self.contract)
            changed["original_source"][field] = replacement
            with self.subTest(field=field), \
                    mock.patch.object(provenance, "HISTORICAL_CONTRACT", changed), \
                    self.assertRaisesRegex(provenance.ProvenanceError, message):
                value = deepcopy(self.environment)
                value[provenance.PROVENANCE_KEY] = changed
                self.verify(value)

    def test_deidentification_commit_must_have_the_exact_original_parent(self):
        changed = deepcopy(self.contract)
        changed["deidentified_source"]["commit"] = self.commit(changed["deidentified_source"]["blob"])
        value = deepcopy(self.environment)
        value[provenance.PROVENANCE_KEY] = changed
        with mock.patch.object(provenance, "HISTORICAL_CONTRACT", changed), \
                self.assertRaisesRegex(provenance.ProvenanceError, "parent identity"):
            self.verify(value)

    def test_duplicate_missing_extra_and_outside_mapping_changes_are_refused(self):
        for mutation in ("duplicate", "missing", "extra", "outside"):
            changed = deepcopy(self.contract)
            rows = changed["derivation"]["changed_strings"]
            if mutation == "duplicate":
                rows[1] = deepcopy(rows[0])
            elif mutation == "missing":
                rows.pop()
            elif mutation == "extra":
                rows.append({"pointer": "/nonexistent", "replacement": "fixture"})
            else:
                rows[-1] = {"pointer": "/selected_path_observation/scope", "replacement": "different"}
            value = deepcopy(self.environment)
            value[provenance.PROVENANCE_KEY] = changed
            with self.subTest(mutation=mutation), \
                    mock.patch.object(provenance, "HISTORICAL_CONTRACT", changed), \
                    self.assertRaises(provenance.ProvenanceError):
                self.verify(value)

    def test_derived_digest_is_separate_and_checked(self):
        changed = deepcopy(self.contract)
        changed["representation"]["sha256"] = "0" * 64
        value = deepcopy(self.environment)
        value[provenance.PROVENANCE_KEY] = changed
        with mock.patch.object(provenance, "HISTORICAL_CONTRACT", changed), \
                self.assertRaisesRegex(provenance.ProvenanceError, "representation digest mismatch"):
            self.verify(value)

    def test_host_job_order_count_stdout_and_unknown_fields_cannot_change(self):
        for mutation in ("host", "job", "order", "count", "stdout", "extra", "missing", "outside"):
            value = deepcopy(self.environment)
            if mutation == "host":
                value["observations"][0]["host"] = "other"
            elif mutation == "job":
                value["observations"][0]["job_id"] = "other"
            elif mutation == "order":
                value["observations"].reverse()
            elif mutation == "count":
                value["observations"].pop()
            elif mutation == "stdout":
                value["observations"][0]["stdout_sha256"] = "0" * 64
            elif mutation == "extra":
                value["unrecognized"] = True
            elif mutation == "missing":
                value.pop("components")
            else:
                value["components"]["engine"]["qualification"] = "PASS"
            with self.subTest(mutation=mutation), self.assertRaises(provenance.ProvenanceError):
                self.verify(value)

    def test_no_original_private_string_is_reported_on_refusal(self):
        value = deepcopy(self.environment)
        value["observations"][0]["observation"]["path"] = "/synthetic-account-0/bin"
        try:
            self.verify(value)
        except provenance.ProvenanceError as error:
            self.assertNotIn("synthetic-account", str(error))
        else:
            self.fail("unredacted representation was accepted")

    def test_git_reads_disable_lazy_fetch_and_replacement_objects(self):
        with mock.patch.dict(provenance.os.environ,
                             {"GIT_OBJECT_DIRECTORY": "/not-admitted", "GIT_NO_LAZY_FETCH": "0"}):
            env = provenance.git_environment()
        self.assertEqual(env["GIT_NO_LAZY_FETCH"], "1")
        self.assertEqual(env["GIT_NO_REPLACE_OBJECTS"], "1")
        self.assertNotIn("GIT_OBJECT_DIRECTORY", env)

    def test_explicit_fetch_has_fixed_scope_and_keeps_token_out_of_argv(self):
        token = "synthetic-token-not-a-credential"
        completed = subprocess.CompletedProcess([], 0, b"", b"not printed")
        with mock.patch.dict(provenance.os.environ, {"HEPTA_REA_SOURCE_TOKEN": token}), \
                mock.patch.object(provenance, "git_read", return_value=b"fixture-head\n"), \
                mock.patch.object(provenance, "source_documents", return_value=(b"", b"")), \
                mock.patch.object(provenance.subprocess, "run", return_value=completed) as run:
            receipt = provenance.fetch_source(self.root)
        args, kwargs = run.call_args
        self.assertNotIn(token, repr(args))
        self.assertNotIn("HEPTA_REA_SOURCE_TOKEN", kwargs["env"])
        self.assertIn("--depth=2", args[0])
        self.assertIn("--no-tags", args[0])
        self.assertIn("--no-write-fetch-head", args[0])
        self.assertIn(provenance.REPOSITORY, args[0])
        self.assertEqual(args[0][-1], self.contract["deidentified_source"]["commit"])
        self.assertTrue(receipt["checkout_head_unchanged"])
        self.assertFalse(receipt["private_strings_emitted"])

    def test_explicit_fetch_failure_never_reports_git_stderr(self):
        completed = subprocess.CompletedProcess([], 1, b"", b"synthetic-secret")
        with mock.patch.object(provenance, "git_read", return_value=b"fixture-head\n"), \
                mock.patch.object(provenance.subprocess, "run", return_value=completed), \
                self.assertRaisesRegex(provenance.ProvenanceError, "credentials omitted") as raised:
            provenance.fetch_source(self.root)
        self.assertNotIn("synthetic-secret", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
