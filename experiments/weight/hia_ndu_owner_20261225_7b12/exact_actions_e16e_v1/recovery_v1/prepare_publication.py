import json
from pathlib import Path
from recovery import digest, wire
from qualification_backend import durable

ROOT = Path(__file__).resolve().parent

def prepare():
    private = ROOT / "private_evidence"
    private.mkdir(mode=0o700, exist_ok=True)
    for original, archived in (("RESULT.json", "RESULT.private.json"), ("ATTEMPTS.jsonl", "ATTEMPTS.private.jsonl")):
        source, destination = ROOT / original, private / archived
        if source.exists():
            if destination.exists() and source.read_bytes() != destination.read_bytes():
                destination.rename(private / (digest(destination.read_bytes()) + "." + archived))
            source.replace(destination)
            destination.chmod(0o600)
    result = json.loads((private / "RESULT.private.json").read_bytes())
    history = [json.loads(line) for line in (private / "ATTEMPTS.private.jsonl").read_bytes().splitlines()]
    checks = {"refused", "no_native_call", "boot_quarantine", "exact_196_words", "original_operations_unchanged",
              "duplicate_decision_no_quality_or_native", "exact_candidate", "concurrent_pending_candidate_not_consumed"}
    observations = []
    for receipt in result["commands"]:
        command = receipt["argv"]
        observed = dict(mode=command[command.index("--child") + 1], exit=receipt["exit"], expected_exit=receipt["expected_exit"])
        if receipt["stdout"]:
            scenario = json.loads(receipt["stdout"])
            observed["checks"] = {name: scenario[name] for name in sorted(checks & scenario.keys())}
            observed["attempt_observations"] = []
            for attempt in scenario.get("attempts", []):
                record = dict(attempt=attempt["attempt"], phase=attempt["phase"])
                detail = json.loads(attempt["result"]) if attempt["result"] else {}
                if "error_type" in detail:
                    record["error_type"] = detail["error_type"]
                observed["attempt_observations"].append(record)
        observations.append(observed)
    summary = {name: result[name] for name in ("completed", "cpu_seconds", "wall_seconds", "native_calls",
        "intentional_sigkill_count", "candidate_first_materialized_by_native", "synthetic_parameters_only",
        "production_owner_used", "formal_worker_readmission_claimed", "native_image_sha256", "original_source_pins", "source_pins")}
    summary.update(schema="hepta.wsp.recovery.public-qualification.v1", command_exit=0 if result["completed"] else None,
        subprocess_count=len(observations), single_cpu=True, observations=observations, private_failure_ledger_retained=True,
        total_qualification_cpu_seconds=round(sum(attempt["cpu_seconds"] for attempt in history), 6),
        run_history=[dict(run=index + 1, completed=attempt["completed"], cpu_seconds=attempt["cpu_seconds"],
                          source_pins=attempt.get("source_pins")) for index, attempt in enumerate(history)],
        scope=dict(parameters="synthetic 196-word F64LE snapshots, 147 edits", crash_model="subprocess SIGKILL",
                   admission="isolated test capability; not a new formal Worker admission", production_adoption=False),
        history_limit="First run precreated candidate CAS; later runs require native first materialization.",
        attempt_observation_semantics="Snapshots at subprocess exit; repeated observations are not additional attempts.")
    encoded = wire(summary)
    forbidden = (b"/workspace", b"/home/", b"/tmp/", b"argv", b"temporary_root", b"owner_identity", b'"artifact":')
    if any(token in encoded for token in forbidden):
        raise ValueError("public summary contains excluded fields")
    durable(ROOT / "QUALIFICATION_SUMMARY.json", encoded)
    print(json.dumps(dict(completed=summary["completed"], processes=len(observations), private_failure_ledger_retained=True)))

if __name__ == "__main__":
    prepare()
