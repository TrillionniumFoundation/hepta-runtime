#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Synthetic Git-history checks; no historical or native execution is claimed."""
from contextlib import redirect_stdout
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import public_evidence_state as evidence
import rea_compatibility_ledger as ledger
import rea_environment_provenance as provenance


class ReaDocumentarySuccessorTests(unittest.TestCase):
    def git(self, *arguments):
        return subprocess.run(["git", "-C", str(self.root), *arguments],
                              check=True, capture_output=True).stdout.decode().strip()

    def commit(self, message):
        self.git("add", ".")
        self.git("-c", "user.name=Documentary Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "--quiet", "-m", message)
        return {"commit": self.git("rev-parse", "HEAD"), "tree": self.git("rev-parse", "HEAD^{tree}")}

    @staticmethod
    def encode(value):
        return (json.dumps(value, indent=2) + "\n").encode()

    @staticmethod
    def blob(raw):
        return hashlib.sha1(b"blob " + str(len(raw)).encode() + bytes([0]) + raw).hexdigest()

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hepta-documentary-fixture-", dir="/tmp")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.git("init", "--quiet", "--object-format=sha1")
        self.path = self.root / ledger.ENVIRONMENT_PATH
        self.path.parent.mkdir(parents=True)
        self.probe = self.root / "scripts/probe.py"
        self.probe.parent.mkdir()
        self.probe.write_text("# Synthetic source; never executed.\n")
        observation = {"qualification": "DISCOVERY_ONLY", "path": "/home/synthetic-fixture/work"}
        original = {"schema": provenance.ORIGINAL_SCHEMA,
                    "probe": {"path": "scripts/probe.py", "sha256": ledger.sha256(self.probe.read_bytes())},
                    "observations": [{"host": "fixture", "job_id": "synthetic-job-not-executed",
                                      "exit_code": 0, "output_complete": True, "output_durable": True,
                                      "observation": observation,
                                      "stdout_sha256": ledger.sha256(
                                          (json.dumps(observation, sort_keys=True) + "\n").encode())}],
                    "components": {"fixture": {"qualification": "NOT_ESTABLISHED",
                                                "observed_hosts": ["fixture"]}}}
        self.original_raw = self.encode(original)
        self.path.write_bytes(self.original_raw)
        self.source = self.commit("synthetic original documentary input")
        derivative = deepcopy(original)
        derivative["observations"][0]["observation"]["path"] = "/home/REDACTED_OPERATOR/work"
        derivative_raw = self.encode(derivative)
        self.path.write_bytes(derivative_raw)
        self.publication = self.commit("synthetic string projection")
        contract = deepcopy(provenance.HISTORICAL_CONTRACT)
        contract["original_source"] = {"repository": "TrillionniumFoundation/hepta-runtime",
            "commit": self.source["commit"], "path": ledger.ENVIRONMENT_PATH,
            "blob": self.blob(self.original_raw), "bytes": len(self.original_raw),
            "sha256": ledger.sha256(self.original_raw)}
        contract["deidentified_source"] = {"commit": self.publication["commit"],
            "parent": self.source["commit"], "blob": self.blob(derivative_raw),
            "bytes": len(derivative_raw), "sha256": ledger.sha256(derivative_raw)}
        contract["original_stdout"]["records"] = provenance.record_bindings(original)
        contract["derivation"] = {"changed_string_count": 1, "changed_strings": [{
            "pointer": "/observations/0/observation/path", "replacement": "/home/REDACTED_OPERATOR/work"}]}
        contract["representation"]["sha256"] = ledger.digest_json(derivative)
        self.contract = contract
        self.current = {**deepcopy(derivative), "schema": provenance.DERIVED_SCHEMA,
                        provenance.PROVENANCE_KEY: deepcopy(contract)}
        self.path.write_bytes(self.encode(self.current))
        record = {"schema": evidence.SCHEMA, "repository": "TrillionniumFoundation/hepta-runtime",
                  "source": self.source, "publication": self.publication, "derivative_count": 1,
                  "notice_paths": [], "scope": "public_documentary_derivatives_only",
                  "original_execution_replay": "UNAVAILABLE_FROM_DERIVATIVES", "qualification_imported": False}
        (self.root / evidence.RECORD).write_bytes(self.encode(record))
        # Only the fixed source fixture is replaced. All object, parent, path,
        # stdout, projection, and byte-mode verification functions remain real.
        patch_contract = mock.patch.object(provenance, "HISTORICAL_CONTRACT", contract)
        patch_loader = mock.patch.object(evidence, "rea_documentary_verifiers", return_value=(ledger, provenance))
        patch_contract.start(); patch_loader.start()
        self.addCleanup(patch_contract.stop); self.addCleanup(patch_loader.stop)

    def test_successor_retains_separate_current_and_historical_identities(self):
        result = evidence.audit(self.root)
        self.assertEqual(result["status"], "PUBLIC_DERIVATIVES_VERIFIED")
        self.assertEqual(len(result["documentary_successors"]), 1)
        row = result["documentary_successors"][0]
        self.assertEqual(row["selected_publication_blob"], self.contract["deidentified_source"]["blob"])
        self.assertEqual(row["current_blob"], self.blob(self.path.read_bytes()))
        self.assertNotEqual(row["current_blob"], row["selected_publication_blob"])
        self.assertEqual(row["verification"]["original_stdout_records"], 1)
        self.assertEqual(row["verification"]["new_probe_runs"], 0)
        self.assertIs(row["qualification_imported"], False)
        self.assertIs(result["native_or_mcp_qualified"], False)
        self.assertIs(result["production_activated"], False)

    def test_retained_original_still_requires_the_exact_original_blob(self):
        result = evidence.check_retained_documentary_input(self.root, ledger.ENVIRONMENT_PATH, self.original_raw)
        self.assertIs(result["original_execution_replayed"], False)
        self.assertEqual(len(result["documentary_successors"]), 1)
        with self.assertRaisesRegex(evidence.EvidenceStateError, "retained original differs"):
            evidence.check_retained_documentary_input(self.root, ledger.ENVIRONMENT_PATH, self.path.read_bytes())

    def test_original_replay_gate_remains_nonzero(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = evidence.main(["--root", str(self.root), "--require-original-replay"])
        self.assertEqual(code, 2)
        result = json.loads(output.getvalue())
        self.assertEqual(result["status"], "ORIGINAL_EVIDENCE_REQUIRED")
        self.assertIs(result["qualification_imported"], False)

    def test_body_tamper_cannot_use_valid_provenance(self):
        changed = deepcopy(self.current)
        changed["observations"][0]["observation"]["path"] = "/unapproved/work"
        self.path.write_bytes(self.encode(changed))
        with self.assertRaisesRegex(provenance.ProvenanceError, "current documentary representation differs"):
            evidence.audit(self.root)

    def test_contract_tamper_is_not_a_new_allowed_successor(self):
        changed = deepcopy(self.current)
        changed[provenance.PROVENANCE_KEY]["derivation"]["changed_string_count"] = 2
        self.path.write_bytes(self.encode(changed))
        with self.assertRaisesRegex(provenance.ProvenanceError, "fixed approved contract"):
            evidence.audit(self.root)

    def test_executable_mode_is_rejected(self):
        self.path.chmod(0o755)
        with self.assertRaisesRegex(evidence.EvidenceStateError, "current public derivative differs"):
            evidence.audit(self.root)

    def test_missing_original_object_is_rejected_without_fetch(self):
        oid = self.source["commit"]
        (self.root / ".git" / "objects" / oid[:2] / oid[2:]).unlink()
        with self.assertRaises(evidence.EvidenceStateError):
            evidence.audit(self.root)

    def test_current_probe_source_is_still_checked(self):
        self.probe.write_text("# Changed synthetic source.\n")
        with self.assertRaisesRegex(ledger.LedgerError, "dependency probe source changed"):
            evidence.audit(self.root)

    def test_wrong_selected_publication_cannot_borrow_projection(self):
        selected = ("100644", "blob", self.contract["original_source"]["blob"])
        with self.assertRaisesRegex(evidence.EvidenceStateError, "current public derivative differs"):
            evidence.check_current(self.root, ledger.ENVIRONMENT_PATH, selected)

    def test_other_path_cannot_borrow_the_environment_exception(self):
        path = self.root / "docs/unreviewed.json"
        path.write_bytes(self.path.read_bytes())
        selected = ("100644", "blob", self.contract["deidentified_source"]["blob"])
        with self.assertRaisesRegex(evidence.EvidenceStateError, "current public derivative differs"):
            evidence.check_current(self.root, "docs/unreviewed.json", selected)

    def test_duplicate_field_and_unknown_schema_are_rejected(self):
        raw = self.encode(self.current).rstrip()
        self.path.write_bytes(raw[:-1] + b',"schema":"hepta.rea.compatibility-environment.derived.v2"}')
        with self.assertRaisesRegex(ledger.LedgerError, "duplicate JSON member"):
            evidence.audit(self.root)
        changed = deepcopy(self.current); changed["schema"] = "unapproved.v3"
        self.path.write_bytes(self.encode(changed))
        with self.assertRaisesRegex(evidence.EvidenceStateError, "current public derivative differs"):
            evidence.audit(self.root)


if __name__ == "__main__":
    unittest.main()
