"""A future, separately authorized single real pre-COMPLETE fault window.

One registered Q26 transaction reaches local acceptance, then a fixed injected
host failure before publication requires the actual inverse and complete gzip
restoration. Expected 11 controller + 2 patch; no old three-case suite repeats.
This file is frozen source only until a concrete READY profile, exact admission
and complete request receive separate execution authorization.
"""
import argparse
import os
from pathlib import Path
import time
import adapter
from journal import Journal
from registry import GOALS
from request_contract import envelope
from support import FinalizationFailure, Indeterminate, canonical, need, open_dir, parse, read_file, sha, write_new_at


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("request", "request-sha256", "profile", "profile-sha256",
                 "admission", "admission-sha256", "output"):
        ap.add_argument("--" + name, required=True)
    a = ap.parse_args()
    os.umask(0o077)
    output = Path(a.output)
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    fd = open_dir(str(output), private=True)
    started = time.monotonic()
    injection_count = 0
    original = Journal._publish_complete
    def inject_before_publication(self, raw):
        nonlocal injection_count
        need(not self.terminal_visible(), "FIXED_FAULT_MUST_PRECEDE_COMPLETE")
        injection_count += 1
        raise OSError("fixed qualification fault before COMPLETE publication")
    details = None
    try:
        raw = read_file(a.request, 65536, owned=True)
        need(sha(raw) == a.request_sha256, "EXACT_REAL_WINDOW_REQUEST")
        parsed = envelope(raw)
        need(parsed["request"]["op"] == "patch" and
             parsed["request"]["params"]["recipe_id"] == "q26_wsp32_current_profile" and
             parsed["request"]["params"]["expected_goal_sha256"] == GOALS["q26_wsp32_current_profile"][1],
             "SINGLE_REGISTERED_Q26_WINDOW_ONLY")
        profile_raw = read_file(a.profile, 262144, owned=True)
        need(sha(profile_raw) == a.profile_sha256, "EXACT_REAL_WINDOW_PROFILE")
        profile = parse(profile_raw)
        Journal._publish_complete = inject_before_publication
        try:
            adapter.handle(raw, a.profile, a.profile_sha256, a.admission, a.admission_sha256)
        except FinalizationFailure as error:
            details = error.details
        finally:
            Journal._publish_complete = original
        need(details is not None and injection_count == 1 and
             details["status"] == "RESTORED_WITHOUT_COMPLETE" and
             details["cleanup_attempted"] is True and
             details["whole_original_gzip_restored"] is True and
             details["failure_record_retained"] is True and
             details["phase"] == "ROLLED_BACK" and details["host_quarantined"] is False and
             details["native_counts_upper"] == details["native_returned"] == {"controller": 11, "patch": 2},
             "ACTUAL_BOUNDED_FINALIZATION_CLEANUP")
        j = Journal(profile["paths"]["journal_root"], parsed["request"]["session_id"], parsed["request"]["request_id"])
        try:
            try:
                j.read_complete(a.request_sha256, None)
            except Indeterminate:
                pass
            else:
                raise AssertionError("failed publication may not become a completed request")
            need(not j.terminal_visible(), "NO_TERMINAL_WAS_PUBLISHED")
            before = read_file(str(j.path / "artifact/parent_original.bin"), 4194304, owned=True)
            restored = read_file(str(j.path / "artifact/returned_parent.bin"), 4194304, owned=True)
            need(before == restored and sha(restored) == parsed["request"]["params"]["parent_artifact_sha256"],
                 "WHOLE_ORIGINAL_CONTAINER_BYTES_RESTORED")
            expected = parse(read_file(str(j.path / "FINALIZATION_FAILURE.json"), 65536, owned=True))
            need(expected == details, "PERSISTED_FINALIZATION_FAILURE_READBACK")
            result = {"schema": "wsp-local-hia-real-precomplete-window-v2", "status": "PASS",
                "request_sha256": a.request_sha256, "profile_sha256": a.profile_sha256,
                "admission_sha256": a.admission_sha256, "journal_path": str(j.path),
                "injected_failures": injection_count, "native_counts": details["native_returned"],
                "whole_original_gzip_sha256": sha(restored), "whole_original_gzip_bytes": len(restored),
                "cleanup": details, "journal_complete": False,
                "scientific_claim_mode": "previously retained WSP32 execution; no new numerical validation",
                "new_model_solver_DP_training_calls": 0, "production_adoption": False,
                "old_28_host_or_48_native_suite_repeated": False,
                "wall_seconds": time.monotonic() - started}
            write_new_at(fd, "RESULTS.json", canonical(result))
        finally:
            j.close()
        print(canonical({"status": "PASS", "native_counts": details["native_returned"],
                          "journal_complete": False, "production_adoption": False}).decode())
    except BaseException as error:
        write_new_at(fd, "FAILURE.json", canonical({"type": type(error).__name__, "message": str(error)[:2048],
            "injection_count": injection_count, "observed_cleanup": details,
            "native_counts_upper": None if details is None else details.get("native_counts_upper"),
            "retry_permitted": False, "production_adoption": False}))
        raise
    finally:
        Journal._publish_complete = original
        os.close(fd)


if __name__ == "__main__":
    main()
