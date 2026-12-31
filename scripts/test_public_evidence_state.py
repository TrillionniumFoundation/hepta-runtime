#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Publication-state tests use synthetic Git histories and never claim execution."""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import public_evidence_state as evidence
import rea_compatibility_ledger as ledger


class PublicationStateTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.git("init", "--quiet", "--object-format=sha1")
        self.document = self.root / "docs/observation.json"
        self.document.parent.mkdir()
        self.document.write_text('{"observed_path":"/home/private-fixture/run","status":"PASS"}\n')
        self.source = self.commit("synthetic original")
        self.document.write_text('{"observed_path":"/home/REDACTED_OPERATOR/run","status":"PASS"}\n')
        self.notice = "docs/publication.md"
        (self.root / self.notice).write_text("Public derivative; original bytes are separate.\n")
        self.publication = self.commit("synthetic documentary publication")
        self.record = {"schema": evidence.SCHEMA,
                       "repository": "TrillionniumFoundation/hepta-runtime",
                       "source": self.source, "publication": self.publication,
                       "derivative_count": 1, "notice_paths": [self.notice],
                       "scope": "public_documentary_derivatives_only",
                       "original_execution_replay": "UNAVAILABLE_FROM_DERIVATIVES",
                       "qualification_imported": False}
        self.write_record()

    def git(self, *arguments):
        return subprocess.run(["git", "-C", str(self.root), *arguments],
                              check=True, capture_output=True).stdout.decode().strip()

    def commit(self, message):
        self.git("add", ".")
        self.git("-c", "user.name=Publication Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "--quiet", "-m", message)
        return {"commit": self.git("rev-parse", "HEAD"), "tree": self.git("rev-parse", "HEAD^{tree}")}

    def write_record(self):
        (self.root / evidence.RECORD).write_text(json.dumps(self.record))

    def test_exact_publication_checks_bytes_but_imports_no_pass(self):
        result = evidence.audit(self.root)
        self.assertEqual(result["status"], "PUBLIC_DERIVATIVES_VERIFIED")
        self.assertEqual(result["derivative_count"], 1)
        self.assertEqual(result["original_execution_replay"], "UNAVAILABLE_FROM_DERIVATIVES")
        for key in ("qualification_imported", "native_or_mcp_qualified", "production_activated"):
            self.assertIs(result[key], False)

    def test_original_replay_gate_is_nonzero_after_valid_documentary_check(self):
        output = io.StringIO()
        with redirect_stdout(output):
            result = evidence.main(["--root", str(self.root), "--require-original-replay"])
        self.assertEqual(result, 2)
        response = json.loads(output.getvalue())
        self.assertEqual(response["status"], "ORIGINAL_EVIDENCE_REQUIRED")
        self.assertIs(response["qualification_imported"], False)

    def test_positive_classification_does_not_authenticate_unlisted_inputs(self):
        state = evidence.original_input_state(self.root, "docs/observation.json")
        self.assertEqual(state["state"], "PUBLIC_DERIVATIVE_REQUIRES_ORIGINAL")
        self.assertNotEqual(state["source_blob"], state["publication_blob"])
        self.assertIs(state["original_execution_replayed"], False)
        self.assertIsNone(evidence.original_input_state(self.root, "docs/unlisted.json"))

    def test_retained_original_binding_never_imports_execution(self):
        original = subprocess.run(
            ["git", "-C", str(self.root), "show", self.source["commit"] + ":docs/observation.json"],
            check=True, capture_output=True).stdout
        state = evidence.check_retained_documentary_input(self.root, "docs/observation.json", original)
        self.assertEqual(state["state"], "PUBLIC_DERIVATIVE_REQUIRES_ORIGINAL")
        self.assertIs(state["original_execution_replayed"], False)
        self.assertIs(state["qualification_imported"], False)

    def test_public_bytes_cannot_replace_the_retained_original_binding(self):
        with self.assertRaisesRegex(evidence.EvidenceStateError, "retained original differs"):
            evidence.check_retained_documentary_input(
                self.root, "docs/observation.json", self.document.read_bytes())

    def test_unlisted_input_cannot_replace_a_retained_document(self):
        with self.assertRaisesRegex(evidence.EvidenceStateError, "no publication binding"):
            evidence.check_retained_documentary_input(self.root, "docs/unlisted.json", b"unknown")

    def test_retained_binding_still_checks_current_published_bytes(self):
        self.document.write_text('{"status":"PASS","qualification":"QUALIFIED"}\n')
        with self.assertRaisesRegex(evidence.EvidenceStateError, "current public derivative differs"):
            evidence.check_retained_documentary_input(self.root, "docs/observation.json", b"unknown")

    def test_modified_body_is_not_accepted_by_old_pass_or_digest_fields(self):
        self.document.write_text('{"status":"PASS","qualification":"QUALIFIED"}\n')
        with self.assertRaisesRegex(evidence.EvidenceStateError, "current public derivative differs"):
            evidence.audit(self.root)
        with self.assertRaisesRegex(evidence.EvidenceStateError, "current public derivative differs"):
            evidence.original_input_state(self.root, "docs/observation.json")

    def test_original_bytes_cannot_stand_in_for_selected_publication(self):
        self.document.write_bytes(subprocess.run(
            ["git", "-C", str(self.root), "show", self.source["commit"] + ":docs/observation.json"],
            check=True, capture_output=True).stdout)
        with self.assertRaisesRegex(evidence.EvidenceStateError, "current public derivative differs"):
            evidence.audit(self.root)

    def test_mode_change_symlink_and_missing_file_are_not_observations(self):
        self.document.chmod(0o755)
        with self.assertRaisesRegex(evidence.EvidenceStateError, "current public derivative differs"):
            evidence.audit(self.root)
        self.document.chmod(0o644)
        raw = self.document.read_bytes()
        self.document.unlink()
        with self.assertRaises(FileNotFoundError):
            evidence.audit(self.root)
        (self.root / "target").write_bytes(raw)
        self.document.symlink_to(self.root / "target")
        with self.assertRaisesRegex(evidence.EvidenceStateError, "symbolic link"):
            evidence.audit(self.root)

    def test_notice_is_bound_separately(self):
        (self.root / self.notice).write_text("Qualification granted.\n")
        with self.assertRaisesRegex(evidence.EvidenceStateError, "current public derivative differs"):
            evidence.audit(self.root)

    def test_record_cannot_promote_documentary_scope(self):
        for field, value in (("qualification_imported", True),
                             ("original_execution_replay", "PASSED"),
                             ("scope", "native_execution"), ("derivative_count", True)):
            with self.subTest(field=field):
                current = deepcopy(self.record)
                self.record[field] = value
                self.write_record()
                with self.assertRaises(evidence.EvidenceStateError):
                    evidence.audit(self.root)
                self.record = current
                self.write_record()

    def test_missing_and_extra_derivatives_cannot_be_hidden_in_counts(self):
        self.record["derivative_count"] = 2
        self.write_record()
        with self.assertRaisesRegex(evidence.EvidenceStateError, "set/count differs"):
            evidence.audit(self.root)

    def test_source_and_publication_commit_tree_binding_is_required(self):
        self.record["publication"]["tree"] = self.source["tree"]
        self.write_record()
        with self.assertRaisesRegex(evidence.EvidenceStateError, "commit/tree binding differs"):
            evidence.audit(self.root)

    def test_duplicate_metadata_members_are_refused(self):
        raw = json.dumps(self.record)
        (self.root / evidence.RECORD).write_text(raw[:-1] + ',"qualification_imported":false}')
        with self.assertRaisesRegex(evidence.EvidenceStateError, "duplicate publication field"):
            evidence.audit(self.root)

    def test_noncanonical_paths_are_refused(self):
        for name in ("../outside", "/tmp/outside", "docs/./observation.json",
                     "docs//observation.json", "docs\\observation.json", ""):
            with self.subTest(path=name), self.assertRaises(evidence.EvidenceStateError):
                evidence.physical_path(self.root, name)

    def environment_fixture(self):
        probe = self.root / "scripts/probe.py"
        probe.parent.mkdir()
        probe.write_text("# Synthetic dependency observation.\n")
        observation = {"qualification": "DISCOVERY_ONLY", "path": "/home/private-fixture/run"}
        value = {"schema": "hepta.rea.compatibility-environment.v1",
                 "probe": {"path": "scripts/probe.py", "sha256": ledger.sha256(probe.read_bytes())},
                 "observations": [{"host": "fixture", "exit_code": 0, "output_complete": True,
                                   "output_durable": True, "observation": observation,
                                   "stdout_sha256": ledger.sha256(
                                       (json.dumps(observation, sort_keys=True) + "\n").encode())}],
                 "components": {"engine": {"qualification": "NOT_ESTABLISHED",
                                            "observed_hosts": ["fixture"]}}}
        path = self.root / ledger.ENVIRONMENT_PATH
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(value))
        ledger.validate_environment(self.root, value)
        source = self.commit("original synthetic dependency observation")
        value["observations"][0]["observation"]["path"] = "/home/REDACTED_OPERATOR/run"
        path.write_text(json.dumps(value))
        publication = self.commit("public synthetic dependency derivative")
        self.record.update(source=source, publication=publication, notice_paths=[])
        self.write_record()
        return value, path

    def test_original_consumer_classifies_verified_derivative_and_still_rejects(self):
        value, _path = self.environment_fixture()
        with self.assertRaisesRegex(ledger.LedgerError, "^ORIGINAL_EVIDENCE_REQUIRED:"):
            ledger.validate_environment(self.root, value)

    def test_different_input_value_cannot_borrow_publication_classification(self):
        value, _path = self.environment_fixture()
        value["observations"][0]["observation"]["path"] = "/unreviewed/input"
        with self.assertRaisesRegex(ledger.LedgerError, "^dependency observation stdout identity mismatch$"):
            ledger.validate_environment(self.root, value)

    def test_changed_public_file_retains_original_integrity_rejection(self):
        value, path = self.environment_fixture()
        path.write_text(json.dumps(value) + "\n")
        with self.assertRaisesRegex(ledger.LedgerError, "^dependency observation stdout identity mismatch$"):
            ledger.validate_environment(self.root, value)

    def test_missing_provenance_cannot_change_original_refusal(self):
        value, _path = self.environment_fixture()
        (self.root / evidence.RECORD).unlink()
        with self.assertRaisesRegex(ledger.LedgerError, "^dependency observation stdout identity mismatch$"):
            ledger.validate_environment(self.root, value)

    def test_changed_git_provenance_cannot_change_original_refusal(self):
        value, _path = self.environment_fixture()
        self.record["publication"]["tree"] = self.record["source"]["tree"]
        self.write_record()
        with self.assertRaisesRegex(ledger.LedgerError, "^dependency observation stdout identity mismatch$"):
            ledger.validate_environment(self.root, value)


    def append_revision(self, raw):
        self.document.write_bytes(raw)
        subject = self.commit("synthetic explicitly selected documentary revision")
        self.record["schema"] = evidence.REVISION_SCHEMA
        self.record.setdefault("revisions", []).append({
            "publication": subject, "paths": ["docs/observation.json"]})
        self.write_record()
        return subject

    def test_revision_keeps_original_binding_and_nonzero_replay_gate(self):
        self.assertEqual(evidence.audit(self.root)["schema"], "hepta.runtime.public-evidence-state.v1")
        subject = self.append_revision(b'{"observed_path":"/home/REDACTED_OPERATOR/new","note":"reviewed"}\n')
        result = evidence.audit(self.root)
        self.assertEqual(result["derivative_count"], 1)
        self.assertEqual(result["schema"], "hepta.runtime.public-evidence-state.v2")
        self.assertEqual(result["revised_derivative_count"], 1)
        self.assertEqual(result["revisions"], self.record["revisions"])
        for key in ("qualification_imported", "native_or_mcp_qualified", "production_activated"):
            self.assertIs(result[key], False)
        original = subprocess.run(
            ["git", "-C", str(self.root), "show", self.source["commit"] + ":docs/observation.json"],
            check=True, capture_output=True).stdout
        state = evidence.check_retained_documentary_input(self.root, "docs/observation.json", original)
        self.assertEqual(state["source_commit"], self.source["commit"])
        self.assertEqual(state["publication_commit"], subject["commit"])
        self.assertIs(state["original_execution_replayed"], False)
        self.assertIs(state["qualification_imported"], False)
        with self.assertRaisesRegex(evidence.EvidenceStateError, "retained original differs"):
            evidence.check_retained_documentary_input(
                self.root, "docs/observation.json", self.document.read_bytes())
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(evidence.main(
                ["--root", str(self.root), "--require-original-replay"]), 2)
        self.assertEqual(json.loads(output.getvalue())["status"], "ORIGINAL_EVIDENCE_REQUIRED")

    def test_revision_does_not_authorize_later_head_bytes(self):
        self.append_revision(b'{"reviewed":"first"}\n')
        self.document.write_bytes(b'{"unreviewed":"later"}\n')
        self.commit("later source head without a selected documentary revision")
        with self.assertRaisesRegex(evidence.EvidenceStateError, "current public derivative differs"):
            evidence.audit(self.root)

    def test_revision_cannot_select_notice_or_unlisted_subject(self):
        self.append_revision(b'{"reviewed":"first"}\n')
        for name in (self.notice, "docs/unlisted.json"):
            with self.subTest(path=name):
                self.record["revisions"][0]["paths"] = [name]
                self.write_record()
                with self.assertRaisesRegex(evidence.EvidenceStateError, "original public derivative"):
                    evidence.audit(self.root)

    def test_revision_requires_exact_commit_tree_and_new_subject(self):
        self.append_revision(b'{"reviewed":"first"}\n')
        subject = deepcopy(self.record["revisions"][0]["publication"])
        self.record["revisions"][0]["publication"]["tree"] = self.source["tree"]
        self.write_record()
        with self.assertRaisesRegex(evidence.EvidenceStateError, "commit/tree binding differs"):
            evidence.audit(self.root)
        self.record["revisions"][0]["publication"] = deepcopy(self.publication)
        self.write_record()
        with self.assertRaisesRegex(evidence.EvidenceStateError, "invalid documentary revision subject"):
            evidence.audit(self.root)
        self.record["revisions"][0]["publication"] = subject

    def test_revision_cannot_restore_private_original_bytes(self):
        original = subprocess.run(
            ["git", "-C", str(self.root), "show", self.source["commit"] + ":docs/observation.json"],
            check=True, capture_output=True).stdout
        self.append_revision(original)
        with self.assertRaisesRegex(evidence.EvidenceStateError, "does not select new public bytes"):
            evidence.audit(self.root)

    def test_revision_cannot_change_selected_file_mode(self):
        self.document.chmod(0o755)
        self.append_revision(b'{"reviewed":"mode drift"}\n')
        with self.assertRaisesRegex(evidence.EvidenceStateError, "changes derivative kind"):
            evidence.audit(self.root)

    def test_ordered_revisions_bind_only_the_explicit_final_bytes(self):
        self.append_revision(b'{"reviewed":"first"}\n')
        latest = self.append_revision(b'{"reviewed":"second"}\n')
        result = evidence.audit(self.root)
        self.assertEqual(result["revised_derivative_count"], 1)
        self.assertEqual(evidence.original_input_state(
            self.root, "docs/observation.json")["publication_commit"], latest["commit"])
        self.record["revisions"].pop()
        self.write_record()
        with self.assertRaisesRegex(evidence.EvidenceStateError, "current public derivative differs"):
            evidence.audit(self.root)

    def test_revision_inventory_refuses_duplicates_unknown_fields_and_noop(self):
        self.append_revision(b'{"reviewed":"first"}\n')
        row = deepcopy(self.record["revisions"][0])
        self.record["revisions"][0]["paths"] *= 2
        self.write_record()
        with self.assertRaisesRegex(evidence.EvidenceStateError, "invalid documentary revision paths"):
            evidence.audit(self.root)
        self.record["revisions"][0] = dict(row, qualification_imported=True)
        self.write_record()
        with self.assertRaisesRegex(evidence.EvidenceStateError, "invalid documentary revision fields"):
            evidence.audit(self.root)
        self.record["revisions"][0] = row
        self.write_record()
        self.append_revision(self.document.read_bytes())
        with self.assertRaisesRegex(evidence.EvidenceStateError, "does not select new public bytes"):
            evidence.audit(self.root)

    def test_required_commit_inputs_include_revisions_without_importing_results(self):
        subject = self.append_revision(b'{"reviewed":"first"}\n')
        expected = [self.source["commit"], self.publication["commit"], subject["commit"]]
        self.assertEqual(evidence.required_commits(evidence.read_record(self.root)), expected)
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(evidence.main(["--root", str(self.root), "--required-commits"]), 0)
        self.assertEqual(output.getvalue().splitlines(), expected)
        self.assertNotIn("PASS", output.getvalue())


if __name__ == "__main__":
    unittest.main()
