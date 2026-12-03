# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read the two original R4 owner receipts and the failed collector copy."""
from pathlib import Path
import base64, hashlib, importlib.util, json, os, time
HERE = Path(__file__).resolve().parent
HELPER = HERE / "read_fixed_evidence.py"
RAW = HELPER.read_bytes()
if len(RAW) != 27237 or hashlib.sha256(RAW).hexdigest() != "e744ca3beed334b196e1f39e012d57df1d757e48e95f1f144ee3f47e37c60552":
    raise ValueError("complete read-only helper source differs")
spec = importlib.util.spec_from_file_location("fixed_readback_helper", HELPER)
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)
ITEMS = [
    ("view", 15740746088, 5327, "3866688ecd611cf209d4d2f290811f174d4e7caff06cb05575fd7a7f96df8a9d",
     "hia-native-partition-owner-" + h.R4 + "-47133874765-1-view"),
    ("system", 15740541378, 5689, "29fac1827acf9d4769fb16d5a36cc555349eaddc69f6404239845047d2f1f832",
     "hia-native-partition-owner-" + h.R4 + "-47133874765-1-system"),
    ("collector", 15738239490, 13490, "2fc99721abea4af3c4ae644a6b5103013271e8ce9db4d74d25f9b15c9f021fa0",
     "hia-native-partition-owner-admission-" + h.R4 + "-47133874765-1"),
]
def main():
    os.umask(0o077)
    clock = h.Clock(300)
    github = h.GitHub(clock)
    output = Path("owner-readback").absolute()
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.R4-original-owner-refusal-readback.v1", "status": "HOLD",
        "source": h.R4, "run": h.R4_RUN, "collector_job": 144365137755,
        "original_collector_status": "FAIL", "original_partitions_pass_does_not_imply_owner_admission": True,
        "original_qualification_reexecuted": False, "production_activated": False, "artifacts": {}}
    retained = [0]
    try:
        job = github.api("/actions/jobs/144365137755")
        run = github.api("/actions/runs/" + str(h.R4_RUN))
        h.need(job["id"] == 144365137755 and job["run_id"] == h.R4_RUN
               and job["status"] == "completed" and job["conclusion"] == "failure"
               and run["head_sha"] == h.R4, "fixed original failure job differs")
        report["actual_original_job"] = job
        for item in ITEMS:
            metadata = github.artifact(item, h.R4_RUN, h.R4)
            path = h.download(github, item, output)
            row = h.complete_zip(path, "preparation", clock, retained)
            h.need(row["whole_zip_before_after_sha256"] == item[3], "fixed whole ZIP changed")
            row["official_metadata"] = metadata
            report["artifacts"][item[0]] = row
        own = {}
        for kind in ("view", "system"):
            members = report["artifacts"][kind]["selected_full_members"]
            h.need(set(members) == {"initial.json", "process-owner.json", "schedule.json",
                                    "worker.stdout", "worker.stderr"}, "original owner file domain differs")
            value = h.decode(base64.b64decode(members["process-owner.json"]["base64"], validate=True))
            flags = {
                "schema": value["schema"] == "hepta.runtime.native-partition-owner.v1",
                "status": value["status"] == "OWNED_PARTITION_COMPLETED",
                "identity_terminal_equal": value["identity"] == value["terminal_identity"],
                "error": value["error"] is None,
                "interrupted_signal": value["interrupted_signal"] is None,
                "child_returncode": type(value["child_returncode"]) is int and value["child_returncode"] == 0,
                "quiescent_before_cleanup": value["quiescent_before_cleanup"] is True,
                "cleanup_complete": value["cleanup"]["complete"] is True,
                "cleanup_echild": value["cleanup"]["observed_echild"] is True,
                "cleanup_remaining": value["cleanup"]["remaining_children"] == [],
                "cleanup_errors": value["cleanup"]["errors"] == [],
                "job_timeout_minutes": type(value["job_timeout_minutes"]) is int and value["job_timeout_minutes"] == 15,
                "additional_qualification_seconds": type(value["additional_qualification_seconds"]) is int and value["additional_qualification_seconds"] == 0,
                "whole_runtime_replaced": value["whole_runtime_replaced"] is False,
                "production_activated": value["production_activated"] is False,
                "stream_pins": value["streams"] == {name: {key: members[name][key] for key in ("bytes", "sha256")}
                                  for name in ("worker.stdout", "worker.stderr")},
            }
            copies = [r for name, r in report["artifacts"]["collector"]["selected_full_members"].items()
                      if name.endswith("/process-owner.json") and
                      h.decode(base64.b64decode(r["base64"], validate=True))["binding"]["group"] == kind]
            h.need(len(copies) == 1 and copies[0] == members["process-owner.json"],
                   "collector original owner copy differs")
            own[kind] = {"original": value, "direct_predicates_excluding_collector_expected_identity": flags,
                         "collector_copy_exact": True}
        report["owners"] = own
        report["status"] = "COMPLETE_ORIGINAL_OWNER_BYTES_REFUSAL_PRESERVED"
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        report["seconds"] = time.monotonic() - clock.started
        raw = h.encoded(report)
        h.durable(output / "complete-owner-readback.json", raw)
    clock.remaining()
    payload = base64.b64encode(raw).decode()
    count = (len(payload) + 15999) // 16000
    print("HIA_R4_OWNER_PACKET " + json.dumps({**h.pin(raw), "parts": count}, sort_keys=True), flush=True)
    for i in range(count):
        print("HIA_R4_OWNER_PART " + str(i) + " " + payload[i * 16000:(i + 1) * 16000], flush=True)
    print("HIA_R4_OWNER_READBACK " + json.dumps({"status": report["status"],
          "seconds": time.monotonic() - clock.started,
          "predicates": {k: v["direct_predicates_excluding_collector_expected_identity"] for k, v in own.items()},
          "identities": {k: v["original"]["identity"] for k, v in own.items()},
          "terminal_identities": {k: v["original"]["terminal_identity"] for k, v in own.items()}}, sort_keys=True), flush=True)
    clock.remaining()
if __name__ == "__main__":
    main()
