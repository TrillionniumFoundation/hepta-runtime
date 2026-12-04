"""Retain exact completed collector provenance and every actual continuation outcome."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import sys
import time
import urllib.request


spec = importlib.util.spec_from_file_location("hia_current_native_ci", Path(os.environ["R8_RUNTIME_SOURCE"]) / ".github/scripts/hia_current_native_ci.py")
ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci)


def validate_job(row, seen, run_id, run_attempt, head):
    # The response is fetched from the fixed attempt-specific HTTPS endpoint.
    # GitHub's schema permits omission of the redundant row run_attempt field.
    ci.require(type(row.get("id")) is int and row["id"] not in seen
               and str(row.get("run_id")) == run_id and row.get("head_sha") == head
               and ("run_attempt" not in row or str(row["run_attempt"]) == run_attempt),
               "foreign or duplicate Actions job")


def main():
    ci.require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
               "current summary requires Python -I -B")
    os.umask(0o077)
    output = Path(os.environ["HIA_CURRENT_SUMMARY_OUTPUT"]).absolute()
    output.mkdir(mode=0o700)
    needs = ci.strict_json(os.environ["HIA_CURRENT_NEEDS"])
    report = {"schema": "hepta.runtime.r8-original-continuation-summary.v1", "status": "HOLD", "needs": needs,
              "run_id": os.environ["GITHUB_RUN_ID"], "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
              "control_source": os.environ["GITHUB_SHA"], "jobs": [], "api_pages": [],
              "historical_qualification_inherited": False, "whole_release_qualified": False}
    try:
        report.update(original_run=47315807199, original_invocation="47239181793-1",
                      native_producer_run=47239181793, native_producer_api_conclusion="cancelled",
                      completed_collector_job=144983929823, completed_collector_seconds=877,
                      completed_collector_budget_seconds=900, original_batch_and_bytes_failures_preserved=True,
                      original_api_conclusion="failure", semantic_runtime_source="6f91f697f1025281f428267b1a871d46bc71fdec",
                      original_run_result_reclassified=False, artifact_continuation=True)
        ci.require(set(needs) == {'archive_controls', 'current_installed', 'original_batch', 'original_bytes', 'qualify', 'transport', 'transport_controls'}, "current gate dependency set differs")
        ci.require(os.environ["GITHUB_REPOSITORY"] == ci.RUNTIME_REPOSITORY
                   and report["run_id"].isdigit() and report["run_attempt"].isdigit(), "invalid workflow identity")
        ci.require(os.environ.get("GITHUB_API_URL", "https://api.github.com") == "https://api.github.com", "unexpected Actions API origin")
        seen, total = set(), None
        deadline = time.monotonic() + 120
        for page in range(1, 101):
            url = ("https://api.github.com/repos/" + ci.RUNTIME_REPOSITORY + "/actions/runs/" + report["run_id"]
                   + "/attempts/" + report["run_attempt"] + "/jobs?per_page=100&page=" + str(page))
            request = urllib.request.Request(url, headers={"Authorization": "Bearer " + os.environ["GH_TOKEN"],
                "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
            remaining = deadline - time.monotonic()
            ci.require(remaining > 0, "job inventory observation deadline exceeded")
            with urllib.request.urlopen(request, timeout=min(30, remaining)) as response:
                ci.require(response.status == 200 and response.geturl() == url, "unexpected Actions jobs response")
                raw = response.read((4 << 20) + 1)
            ci.require(len(raw) <= 4 << 20 and time.monotonic() < deadline, "job inventory is oversized or late")
            value = ci.strict_json(raw)
            ci.require(type(value.get("total_count")) is int and 0 < value["total_count"] <= 10000
                       and type(value.get("jobs")) is list and len(value["jobs"]) <= 100, "invalid Actions job inventory")
            if total is None:
                total = value["total_count"]
            ci.require(total == value["total_count"], "job inventory changed during pagination")
            page_path = output / ("jobs-page-" + str(page) + ".json")
            with page_path.open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            page_pin, readback = ci.read_file(page_path, 4 << 20)
            ci.require(readback == raw, "complete original Actions response changed during retention")
            report["api_pages"].append({"page": page, **page_pin})
            for row in value["jobs"]:
                validate_job(row, seen, report["run_id"], report["run_attempt"], report["control_source"])
                seen.add(row["id"])
                report["jobs"].append(row)
            if len(value["jobs"]) < 100:
                break
        ci.require(len(seen) == total and time.monotonic() < deadline, "complete attempt job inventory was not observed")
        report["inventory_complete"] = True
        report["attempt_identity_source"] = "fixed actual attempt-specific API endpoint; row run_attempt crosschecked when present"
        report["counts"] = {name: sum(row.get("conclusion") == name for row in report["jobs"])
                             for name in ("success", "failure", "cancelled", "timed_out", "skipped")}
        report["running_summary_jobs"] = [row["id"] for row in report["jobs"] if row.get("status") != "completed"]
        report["all_required_dependencies_succeeded"] = all(value.get("result") == "success" for value in needs.values())
        if report["all_required_dependencies_succeeded"]:
            report["status"] = "CONTINUED_ORIGINAL_COMPONENT_CHAIN_PASS"
    except BaseException as error:
        report["error"] = repr(error)
    pin = ci.save(output / "report.json", report)
    summary = Path(os.environ["GITHUB_STEP_SUMMARY"])
    with summary.open("a", encoding="utf-8") as stream:
        stream.write("## Current native component chain\n\nStatus: `" + report["status"] + "`\n\n")
        stream.write("| Required scope | Result |\n| --- | --- |\n")
        for name, value in needs.items():
            stream.write("| " + name + " | " + str(value.get("result")) + " |\n")
        stream.write("\nThe original d3e2 Runtime compiler scope and current sole-parent F/D scope retain separate identities. "
                     "A skipped, cancelled or failed dependency does not inherit another run's result. "
                     "Historical 1146, whole release, installed production and performance claims remain separate.\n")
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"), **pin}, sort_keys=True))
    return int(report["status"] != "CONTINUED_ORIGINAL_COMPONENT_CHAIN_PASS")


if __name__ == "__main__":
    raise SystemExit(main())
