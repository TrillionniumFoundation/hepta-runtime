"""Bounded evidence preparation; no native, model, solver, or new value calls.

Copies original artifact bytes into private task storage. Only three checkpoint
JSON documents are decoded. Retained NPZ and value arrays stay opaque bytes.
"""
import argparse
import os
from pathlib import Path
import sys
import time
from fixture_io import canonical, load_json, need, read_bound, sha, write_new
from wiring_integrity import core_sources, wiring_protocol

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--protocol", type=Path, required=True)
    ap.add_argument("--protocol-sha256", required=True)
    ap.add_argument("--core", type=Path, required=True)
    ap.add_argument("--input-paths", type=Path, required=True)
    ap.add_argument("--authority-sources", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    a = ap.parse_args()
    os.umask(0o077); a.output.mkdir(parents=False, exist_ok=False)
    started = time.monotonic(); ledger = []; outputs = {}; completed = False
    counts = {"source_input_read_attempts": 0, "source_input_reads_completed": 0,
              "archive_bytes_authenticated": 0, "archive_members_authenticated": 0,
              "checkpoint_snapshots_decoded": 0, "head_words_bound": 0,
              "head_comparison_pairs": 0, "private_array_deserializations": 0,
              "model_calls": 0, "solver_calls": 0, "native_calls": 0,
              "training_updates": 0, "new_candidate_searches": 0}
    write_new(a.output / "PREPARATION_STARTED.json", canonical({
        "schema": "wsp-real-evidence-preparation-start-v2", "protocol_sha256": a.protocol_sha256,
        "pid": os.getpid(), "no_retry": True, "counts": counts}))
    try:
        protocol, protocol_raw = wiring_protocol(a.protocol, a.protocol_sha256)
        core_sources(a.core)
        sys.path.insert(0, str(a.core.resolve(strict=True)))
        from fit53_adapter import Snapshot
        from evidence_owner import checkpoint_facts
        from retained_authority import RetainedAuthority
        here = a.protocol.resolve().parent
        pins_raw = read_bound(here / "INPUT_PINS.json", protocol["files"]["INPUT_PINS.json"])
        pins = load_json(pins_raw)
        paths = load_json(a.input_paths.read_bytes())
        need(set(paths) == set(pins["external_inputs"]), "exact four transport input roles required")
        data = {}
        for name, item in pins["external_inputs"].items():
            counts["source_input_read_attempts"] += 1
            data[name] = read_bound(Path(paths[name]), item, ledger)
            counts["source_input_reads_completed"] += 1
        sources_raw = read_bound(a.authority_sources, pins["authority_sources"], ledger)
        authorities = {}
        for kind in ("Q26", "B35"):
            counts["archive_bytes_authenticated"] += len(data[kind + "_ARCHIVE"])
            authorities[kind] = RetainedAuthority(kind, data[kind + "_ARCHIVE"], sources_raw, pins)
            counts["archive_members_authenticated"] += len(authorities[kind].members)
        need(counts["archive_members_authenticated"] == 48, "full archive membership budget")
        artifacts = {"A": data["A"], "Q26": data["Q26"],
                     "B35": authorities["B35"].members["private/B35_CHECKPOINT.json.gz"]}
        snapshots = {}
        for name, raw in artifacts.items():
            counts["checkpoint_snapshots_decoded"] += 1
            s = Snapshot.read(raw, "gzip")
            need(s.triplet[0] == pins["checkpoints"][name]["sha256"] and
                 s.triplet[1] == pins["checkpoints"][name]["canonical_sha256"], "checkpoint whole/canonical identity")
            snapshots[name] = s
            counts["head_words_bound"] += 196
        need(snapshots["A"].triplet[2] == pins["parent_head_sha256"], "original complete 196-word parent")
        fixtures = {}
        for kind, support in (("Q26", list(range(147))), ("B35", list(range(147, 196)))):
            edit, facts = checkpoint_facts(snapshots["A"], snapshots[kind], support)
            counts["head_comparison_pairs"] += 196
            need(facts["changed_indices"] == support, "actual complete fixed support differs")
            historical = authorities[kind].results
            if kind == "Q26":
                record = historical["candidate_identity"]
                need(facts["actual_delta_squared_exact"] == record["actual_delta_squared_exact"] and
                     facts["actual_delta_linf_exact"] == record["actual_delta_linf_exact"], "Q26 stored-word delta identity")
            else:
                record = historical["stored_word_edits"]["B35"]
                need(facts["actual_delta_squared_exact"] == record["actual_B_delta_squared_exact"] and
                     facts["actual_delta_linf_exact"] == record["actual_B_delta_linf_exact"], "B35 stored-word delta identity")
                need(sha(snapshots[kind].payload[147*8:]) == record["B_binary64_sha256"], "actual complete B row identity")
            goal_raw = read_bound(here / ("GOAL_" + kind + ".json"), protocol["files"]["GOAL_" + kind + ".json"])
            fixtures[kind] = {"kind": kind, "facts": facts, "goal_sha256": sha(goal_raw),
                "authority_protocol_sha256": sha(authorities[kind].protocol_raw),
                "authority_receipt_sha256": sha(authorities[kind].receipt_raw),
                "original_measurement_status": authorities[kind].results["status"],
                "original_value_support": authorities[kind].objective_rows,
                "new_scientific_evaluation": False}
            for name, raw in (("PLAN.json", edit.document), ("SUPPORT.json", edit.support_document),
                              ("forward_patch.bin", edit.forward), ("inverse_patch.bin", edit.inverse)):
                outputs["private/" + kind + "/" + name] = write_new(a.output / "private" / kind / name, raw)
        for name, item in pins["external_inputs"].items():
            counts["source_input_read_attempts"] += 1
            again = read_bound(Path(paths[name]), item, ledger)
            counts["source_input_reads_completed"] += 1
            need(again == data[name], "source input changed across preparation")
        for name, raw in artifacts.items():
            outputs["private/" + name + ".json.gz"] = write_new(a.output / "private" / (name + ".json.gz"), raw)
        for name in ("Q26_ARCHIVE", "B35_ARCHIVE"):
            outputs["private/" + name + ".zip"] = write_new(a.output / "private" / (name + ".zip"), data[name])
        outputs["private/AUTHORITY_SOURCES.zip"] = write_new(a.output / "private/AUTHORITY_SOURCES.zip", sources_raw)
        binding = {"schema": "wsp-real-retained-fixture-input-binding-v2",
            "qualification_protocol_sha256": a.protocol_sha256,
            "input_pins_sha256": sha(pins_raw), "authority_sources_sha256": sha(sources_raw),
            "fixtures": fixtures, "prepared_private_files": outputs,
            "parent_artifact_transport_copy_equals_original_known_whole_bytes": True,
            "trust_original_executor_for_per_state_scientific_truth": True,
            "new_per_state_forward_or_value_recomputation": False,
            "historical_WSP22_result_unchanged_not_used_as_fixture": True,
            "counts": counts}
        binding_raw = canonical(binding)
        write_new(a.output / "INPUT_BINDING.json", binding_raw)
        write_new(a.output / "PREPARATION_RECEIPT.json", canonical({
            "schema": "wsp-real-retained-evidence-preparation-receipt-v2", "status": "complete",
            "input_binding_sha256": sha(binding_raw), "input_binding_bytes": len(binding_raw),
            "counts": counts, "read_ledger": ledger, "elapsed_seconds": time.monotonic()-started,
            "native_loading": 0, "private_parameter_values_emitted_publicly": False}))
        completed = True
    except BaseException as e:
        write_new(a.output / "PREPARATION_FAILURE.json", canonical({"counts": counts,
            "read_ledger": ledger, "error_type": type(e).__name__, "error": str(e)[:4096],
            "no_retry": True, "native_calls": 0}))
        raise
    finally:
        print(canonical({"preparation_completed": completed, "counts": counts}).decode())

if __name__ == "__main__":
    main()
