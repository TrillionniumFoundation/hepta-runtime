"""Keep stale, skipped and relaxed-budget evidence out of the closure page."""

import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location("hia_current_status", Path(__file__).resolve().parents[1] / "scripts/hia_current_status.py")
status = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(status)


class CurrentStatusTests(unittest.TestCase):
    def candidate(self):
        data = {"schema": status.SCHEMA, "observed_at": "2026-12-02T07:20:00Z",
                "frozen": {"repositories": {"Hepta": "a" * 40, "hepta-runtime": "b" * 40},
                           "artifacts": {key: "c" * 64 for key in
                                         ("compiler", "checker", "catalog", "runtime_image", "worker_sources")}},
                "gates": []}
        frozen = status.digest(data["frozen"])
        data["gates"] = [{"id": key, "conclusion": "success", "complete": True,
                          "frozen_sha256": frozen, "evidence_sha256": "d" * 64,
                          "evidence": "retained/original-result.json",
                          "original_budget_seconds": status.ORIGINAL_SECONDS.get(key, 180),
                          "effective_budget_seconds": status.ORIGINAL_SECONDS.get(key, 180),
                          "elapsed_seconds": status.ORIGINAL_SECONDS.get(key, 180) - 1}
                         for key in sorted(status.REQUIRED)]
        return data

    def test_complete_matching_ledger_closes(self):
        self.assertTrue(status.assess(self.candidate())["all_blockers_closed"])

    def test_omitting_a_gate_never_closes(self):
        data = self.candidate()
        data["gates"].pop()
        self.assertFalse(status.assess(data)["all_blockers_closed"])

    def test_failed_skipped_cancelled_running_and_unknown_never_close(self):
        for outcome in ("failure", "skipped", "cancelled", "in_progress", "unknown", "not_run"):
            with self.subTest(outcome=outcome):
                data = self.candidate()
                data["gates"][0]["conclusion"] = outcome
                self.assertFalse(status.assess(data)["all_blockers_closed"])

    def test_new_head_does_not_inherit_predecessor_pass(self):
        data = self.candidate()
        data["frozen"]["repositories"]["Hepta"] = "e" * 40
        self.assertFalse(status.assess(data)["all_blockers_closed"])

    def test_changed_checker_catalog_or_installed_image_breaks_binding(self):
        for key in ("checker", "catalog", "runtime_image"):
            with self.subTest(key=key):
                data = self.candidate()
                data["frozen"]["artifacts"][key] = "f" * 64
                self.assertFalse(status.assess(data)["all_blockers_closed"])

    def test_relaxed_timeout_fails_even_if_elapsed_is_short(self):
        data = self.candidate()
        data["gates"][0]["effective_budget_seconds"] = 240
        self.assertFalse(status.assess(data)["all_blockers_closed"])

    def test_elapsed_over_original_budget_fails(self):
        data = self.candidate()
        data["gates"][0]["elapsed_seconds"] = 180.006260595
        self.assertFalse(status.assess(data)["all_blockers_closed"])

    def test_relabelling_relaxed_envelope_as_original_is_refused(self):
        data = self.candidate()
        gate = next(item for item in data["gates"] if item["id"] == "runtime_prepare")
        gate.update(original_budget_seconds=1200, effective_budget_seconds=1200,
                    elapsed_seconds=1120)
        self.assertIn("original budget identity differs", status.assess(data)["gates"]["runtime_prepare"])

    def test_missing_artifact_cannot_be_passed_with_matching_null_digest(self):
        data = self.candidate()
        data["frozen"]["artifacts"]["compiler"] = None
        for gate in data["gates"]:
            gate["frozen_sha256"] = status.digest(data["frozen"])
        self.assertFalse(status.assess(data)["all_blockers_closed"])

    def test_duplicates_incomplete_and_nonfinite_are_refused(self):
        data = self.candidate()
        data["gates"].append(copy.deepcopy(data["gates"][0]))
        with self.assertRaises(ValueError):
            status.assess(data)
        for value in (float("nan"), float("inf"), -1, True):
            data = self.candidate()
            data["gates"][0]["elapsed_seconds"] = value
            with self.assertRaises(ValueError):
                status.assess(data)

    def test_original_evidence_is_required(self):
        for key in ("evidence", "evidence_sha256", "complete"):
            data = self.candidate()
            data["gates"][0].pop(key)
            self.assertFalse(status.assess(data)["all_blockers_closed"])

    def test_duplicate_json_fields_are_refused(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "input.json"
            path.write_text('{"schema": "a", "schema": "b"}')
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                status.load(path)

    def test_page_preserves_failures_and_escapes_table_cells(self):
        data = self.candidate()
        data["gates"][0].update(conclusion="failure", detail="old | failure\nremains")
        rendered = status.render(data, status.assess(data))
        self.assertIn("old &#124; failure remains", rendered)
        self.assertIn("**OPEN**", rendered)

    def github_fixture(self, *, second_page=True, candidate="a" * 40):
        data = self.candidate()
        data["github_tracks"] = [{"repository": "Hepta", "candidate_pr": 1001,
                                  "run_ids": [123]}]
        pages = []

        def fetch(path):
            if path.endswith("/commits/main"):
                return {"sha": "e" * 40, "commit": {"tree": {"sha": "f" * 40}}}
            if path.endswith("/pulls/1001"):
                return {"head": {"sha": candidate}, "base": {"sha": "e" * 40}}
            if path.endswith("/actions/runs/123"):
                return {"id": 123, "head_sha": candidate, "status": "completed", "conclusion": "success"}
            page = int(path.rsplit("=", 1)[1])
            pages.append(page)
            ids = range(1, 101) if page == 1 else ([101] if second_page else [])
            return {"total_count": 101, "jobs": [{"id": item, "name": f"gate-{item}",
                                                  "conclusion": "success", "steps": []}
                                                 for item in ids]}
        return data, fetch, pages

    def test_live_observation_reads_all_job_pages_without_promoting_gate(self):
        data, fetch, pages = self.github_fixture()
        data["gates"][0].update(conclusion="failure", complete=False)
        refreshed = status.refresh_github(data, fetch)
        self.assertEqual(pages, [1, 2])
        snapshot = refreshed["github_snapshot"]["Hepta"]
        self.assertTrue(snapshot["complete"])
        self.assertEqual(len(snapshot["runs"][0]["jobs"]), 101)
        self.assertEqual(refreshed["gates"], data["gates"])
        self.assertFalse(status.assess(refreshed)["all_blockers_closed"])

    def test_truncated_live_job_inventory_remains_open(self):
        data, fetch, _ = self.github_fixture(second_page=False)
        refreshed = status.refresh_github(data, fetch)
        self.assertFalse(refreshed["github_snapshot"]["Hepta"]["complete"])
        self.assertFalse(status.assess(refreshed)["all_blockers_closed"])

    def test_live_candidate_drift_does_not_inherit_frozen_results(self):
        data, fetch, _ = self.github_fixture(candidate="f" * 40)
        refreshed = status.refresh_github(data, fetch)
        self.assertIn("Hepta: live candidate differs from frozen commit",
                      status.assess(refreshed)["gates"]["source_bindings"])

    def test_unavailable_live_observation_preserves_original_failures(self):
        data, _, _ = self.github_fixture()
        data["gates"][0]["conclusion"] = "failure"

        def unavailable(_):
            raise ValueError("GitHub observation unavailable")

        refreshed = status.refresh_github(data, unavailable)
        self.assertEqual(refreshed["gates"], data["gates"])
        self.assertFalse(status.assess(refreshed)["all_blockers_closed"])


if __name__ == "__main__":
    unittest.main()
