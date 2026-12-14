"""Local command only. It is not registered in the Runtime MCP server.

Exact operator profile/admission paths come from the frozen invocation, never
from WeightCallParams. A query or duplicate request never imports the backend.
"""
import argparse
import os
from pathlib import Path
from journal import Journal
from registry import load_profile, effect_admission
from request_contract import envelope, bind_to_profile
from support import Conflict, FinalizationFailure, Indeterminate, NotReady, canonical, need, read_file, sha


def handle(request_raw, profile_path, profile_sha256, admission_path=None, admission_sha256=None):
    parsed = envelope(request_raw)
    profile = load_profile(profile_path, profile_sha256)
    parsed = bind_to_profile(parsed, profile)
    request = parsed["request"]
    if request["op"] == "query":
        need(admission_path is None and admission_sha256 is None, "QUERY_HAS_NO_EFFECT_ADMISSION")
        params = request["params"]
        journal = Journal(profile["paths"]["journal_root"], request["session_id"], params["target_request_id"])
        try:
            result = journal.read_complete(params["expected_request_sha256"], profile["identity"])
            return dict(result, operation="query", native_dispatched_by_this_call=False,
                        query_request_sha256=parsed["raw_sha256"], production_adoption=False)
        finally:
            journal.close()
    need(admission_path is not None and admission_sha256 is not None, "EXPLICIT_OPERATOR_EFFECT_ADMISSION_REQUIRED")
    admission_sha = effect_admission(admission_path, admission_sha256, parsed, profile)
    journal = Journal(profile["paths"]["journal_root"], request["session_id"], request["request_id"])
    try:
        if not journal.reserve(parsed["raw"], profile["identity"]):
            previous = journal.read_complete(parsed["raw_sha256"], profile["identity"])
            return dict(previous, operation="patch", native_dispatched_by_this_call=False,
                        duplicate_request=True, production_adoption=False)
        # There is no hook for a caller-selected owner, verdict, metric, path,
        # native image or Python function. Only this fixed implementation loads.
        journal.event("ADMITTED", {"profile_sha256": profile["profile_sha256"],
            "admission_sha256": admission_sha, "canonical_request_sha256": parsed["canonical_sha256"],
            "original_request_sha256": parsed["raw_sha256"]})
        from backend import run_registered
        from finalization import finish_transaction
        lease = run_registered(profile, parsed, admission_sha, journal)
        completed = finish_transaction(lease, journal)
        return dict(completed, operation="patch", native_dispatched_by_this_call=any(lease.result["native_counts_upper"].values()),
                    duplicate_request=False, production_adoption=False)
    finally:
        journal.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--request", required=True)
    ap.add_argument("--request-sha256", required=True)
    ap.add_argument("--profile", required=True)
    ap.add_argument("--profile-sha256", required=True)
    ap.add_argument("--admission")
    ap.add_argument("--admission-sha256")
    args = ap.parse_args()
    os.umask(0o077)
    raw = read_file(args.request, 65536, owned=True)
    need(sha(raw) == args.request_sha256, "FROZEN_REQUEST_BYTES")
    try:
        result = handle(raw, args.profile, args.profile_sha256, args.admission, args.admission_sha256)
    except (NotReady, Conflict, Indeterminate) as error:
        # Neither a missing record nor an interrupted process proves zero
        # effects. Original evidence remains in its permanent request directory.
        result = {"schema": "wsp-local-hia-admission-or-reconciliation-v1",
            "status": type(error).__name__.upper(), "reason": str(error),
            "request_sha256": sha(raw), "retry_permitted": False,
            "scientific_pass": False, "production_adoption": False}
    except FinalizationFailure as error:
        result = {"schema": "wsp-local-hia-uncommitted-finalization-failure-v2",
            "status": error.details["status"], "details": error.details,
            "request_sha256": sha(raw), "retry_permitted": False,
            "scientific_pass": False, "production_adoption": False}
    print(canonical(result).decode())


if __name__ == "__main__":
    main()
