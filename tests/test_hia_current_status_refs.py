"""Exact branch observations keep the original frozen and gate predicates."""

import copy
import importlib.util
from pathlib import Path
import unittest
import urllib.parse

SPEC = importlib.util.spec_from_file_location(
    "original_status_controls", Path(__file__).with_name("test_hia_current_status.py"))
original = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(original)
status = original.status


class CandidateRefTests(unittest.TestCase):
    REF = "refs/heads/codex/hia-unified-native-runtime-r9-f29-d29-20261204-a0c846c577cc"

    def fixture(self, *, head="a" * 40, reference=None):
        data, old_fetch, pages = original.CurrentStatusTests().github_fixture(candidate=head)
        ref = self.REF if reference is None else reference
        track = data["github_tracks"][0]
        del track["candidate_pr"]
        track["candidate_ref"] = ref
        calls = []
        response = {"ref": ref, "object": {"type": "commit", "sha": head}}
        expected = "/repos/TrillionniumFoundation/Hepta/git/ref/" + urllib.parse.quote(ref[len("refs/"):], safe="/")

        def fetch(path):
            calls.append(path)
            if "/git/ref/" in path:
                self.assertEqual(path, expected)
                return copy.deepcopy(response)
            self.assertNotIn("/pulls/", path)
            return old_fetch(path)
        return data, fetch, response, calls, pages

    def test_exact_ref_and_all_original_job_pages(self):
        data, fetch, _, calls, pages = self.fixture()
        before = copy.deepcopy(data)
        refreshed = status.refresh_github(data, fetch)
        snapshot = refreshed["github_snapshot"]["Hepta"]
        self.assertTrue(snapshot["complete"])
        self.assertEqual(snapshot["candidate_head"], "a" * 40)
        self.assertEqual(snapshot["candidate_ref"], self.REF)
        self.assertNotIn("candidate_pr", snapshot)
        self.assertNotIn("candidate_base", snapshot)
        self.assertEqual(pages, [1, 2])
        self.assertEqual(len(snapshot["runs"][0]["jobs"]), 101)
        self.assertEqual(data, before)
        self.assertEqual(refreshed["gates"], before["gates"])
        self.assertEqual(refreshed["frozen"], before["frozen"])
        self.assertTrue(status.assess(refreshed)["all_blockers_closed"])

    def test_ref_drift_still_fails_the_original_frozen_comparison(self):
        data, fetch, _, _, _ = self.fixture(head="f" * 40)
        refreshed = status.refresh_github(data, fetch)
        self.assertIn("Hepta: live candidate differs from frozen commit",
                      status.assess(refreshed)["gates"]["source_bindings"])
        self.assertFalse(status.assess(refreshed)["all_blockers_closed"])

    def test_ref_observation_cannot_promote_failed_or_unknown_artifacts(self):
        for incomplete_artifact in (False, True):
            with self.subTest(incomplete_artifact=incomplete_artifact):
                data, fetch, _, _, _ = self.fixture()
                if incomplete_artifact:
                    data["frozen"]["artifacts"]["runtime_image"] = None
                else:
                    data["gates"][0].update(conclusion="failure", complete=False)
                before = copy.deepcopy(data)
                refreshed = status.refresh_github(data, fetch)
                self.assertEqual(refreshed["gates"], before["gates"])
                self.assertEqual(refreshed["frozen"], before["frozen"])
                self.assertFalse(status.assess(refreshed)["all_blockers_closed"])

    def test_two_selectors_even_when_one_null_are_rejected_before_io(self):
        for value in (1001, None):
            data, fetch, _, calls, _ = self.fixture()
            data["github_tracks"][0]["candidate_pr"] = value
            with self.assertRaisesRegex(ValueError, "exactly one"):
                status.refresh_github(data, fetch)
            self.assertEqual(calls, [])

    def test_no_selector_is_rejected_before_io(self):
        data, fetch, _, calls, _ = self.fixture()
        del data["github_tracks"][0]["candidate_ref"]
        with self.assertRaisesRegex(ValueError, "exactly one"):
            status.refresh_github(data, fetch)
        self.assertEqual(calls, [])

    def test_invalid_ref_paths_are_rejected_before_io(self):
        values = [None, True, 1, "main", "heads/main", "refs/tags/main", "refs/heads/",
                  "refs/heads/a/", "refs/heads/a.", "refs/heads/.hidden", "refs/heads/a.lock",
                  "refs/heads/a/.hidden/b", "refs/heads/a//b", "refs/heads/a..b",
                  "refs/heads/a@{b", "refs/heads/a?b", "refs/heads/a*b", "refs/heads/a[b",
                  "refs/heads/a:b", "refs/heads/a\\b", "refs/heads/a b", "refs/heads/a\nb",
                  "refs/heads/a\x7fb", "refs/heads/a^b", "refs/heads/a~b"]
        for value in values:
            with self.subTest(value=value):
                data, fetch, _, calls, _ = self.fixture()
                data["github_tracks"][0]["candidate_ref"] = value
                with self.assertRaisesRegex(ValueError, "candidate branch ref is invalid"):
                    status.refresh_github(data, fetch)
                self.assertEqual(calls, [])

    def test_ref_url_escaping_preserves_the_exact_returned_ref(self):
        data, fetch, _, calls, _ = self.fixture(reference="refs/heads/codex/版本#one%two+three")
        refreshed = status.refresh_github(data, fetch)
        self.assertTrue(refreshed["github_snapshot"]["Hepta"]["complete"])
        call = next(c for c in calls if "/git/ref/" in c)
        self.assertIn("%23one%25two%2Bthree", call)
        self.assertNotIn("#", call)

    def test_wrong_returned_ref_is_incomplete(self):
        for value in ("refs/heads/main", "refs/tags/main", None):
            data, fetch, response, _, _ = self.fixture()
            response["ref"] = value
            refreshed = status.refresh_github(data, fetch)
            self.assertFalse(refreshed["github_snapshot"]["Hepta"]["complete"])
            self.assertIn("different branch ref", refreshed["github_snapshot"]["Hepta"]["error"])
            self.assertFalse(status.assess(refreshed)["all_blockers_closed"])

    def test_non_commit_or_missing_target_is_incomplete(self):
        for value in (None, [], {}, {"type": "tag", "sha": "a" * 40},
                      {"type": "tree", "sha": "a" * 40}, {"type": "blob", "sha": "a" * 40}):
            data, fetch, response, _, _ = self.fixture()
            response["object"] = value
            refreshed = status.refresh_github(data, fetch)
            self.assertFalse(refreshed["github_snapshot"]["Hepta"]["complete"])
            self.assertFalse(status.assess(refreshed)["all_blockers_closed"])

    def test_invalid_commit_sha_is_incomplete(self):
        for value in (None, True, 1, "a" * 39, "A" * 40, "g" * 40, "a" * 40 + "\n"):
            data, fetch, response, _, _ = self.fixture()
            response["object"]["sha"] = value
            refreshed = status.refresh_github(data, fetch)
            self.assertFalse(refreshed["github_snapshot"]["Hepta"]["complete"])
            self.assertIn("invalid commit", refreshed["github_snapshot"]["Hepta"]["error"])

    def test_404_and_permission_failure_do_not_reuse_a_stale_snapshot(self):
        for reason in ("GitHub HTTP 404", "GitHub HTTP 403"):
            data, fetch, _, _, _ = self.fixture()
            data["github_snapshot"] = {"Hepta": {"complete": True, "candidate_head": "a" * 40}}

            def unavailable(path):
                if "/git/ref/" in path:
                    raise ValueError(reason)
                return fetch(path)
            refreshed = status.refresh_github(data, unavailable)
            snapshot = refreshed["github_snapshot"]["Hepta"]
            self.assertFalse(snapshot["complete"])
            self.assertNotIn("candidate_head", snapshot)
            self.assertEqual(snapshot["error"], reason)
            self.assertFalse(status.assess(refreshed)["all_blockers_closed"])

    def test_branch_observation_and_pr_observation_coexist_across_repositories(self):
        data, fetch_ref, _, _, _ = self.fixture()
        data["github_tracks"].append({"repository": "hepta-runtime", "candidate_pr": 369, "run_ids": []})

        def fetch(path):
            if path == "/repos/TrillionniumFoundation/hepta-runtime/commits/main":
                return {"sha": "e" * 40, "commit": {"tree": {"sha": "f" * 40}}}
            if path == "/repos/TrillionniumFoundation/hepta-runtime/pulls/369":
                return {"head": {"sha": "b" * 40}, "base": {"sha": "e" * 40}}
            return fetch_ref(path)
        refreshed = status.refresh_github(data, fetch)
        self.assertTrue(all(s["complete"] for s in refreshed["github_snapshot"].values()))
        self.assertEqual(refreshed["github_snapshot"]["hepta-runtime"]["candidate_pr"], 369)
        self.assertTrue(status.assess(refreshed)["all_blockers_closed"])

    def test_neutral_candidate_head_column(self):
        data, fetch, _, _, _ = self.fixture()
        refreshed = status.refresh_github(data, fetch)
        rendered = status.render(refreshed, status.assess(refreshed))
        self.assertIn("| Candidate head |", rendered)
        self.assertNotIn("Candidate PR head", rendered)


if __name__ == "__main__":
    unittest.main()
