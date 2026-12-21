"""Pure synthetic qualification; no real H, model, world or value payload read."""
import copy
import time
import traceback
from pathlib import Path
from screen_io import canonical, need, pin, read_bound, read_obj, save, write_once
from screen_adapter import HeadOnly, nonq_identity, require_profile
from screen_compare import GlobalNoopBarrier, action_changes, compare_case, differences
from screen_cases import byte_array, load_case

HERE = Path(__file__).resolve().parents[1]


def fixture_model():
    return {"schema": "joint-policy-v1", "public_dimensions": 43,
            "head_dimensions": [85, 48, 4], "family": "analytic", "n_grid": 31,
            "coordinates": [i / 16 - 1 for i in range(33)],
            "confusion": [[1., 0.], [0., 1.]], "core": {"tables": []},
            "network": {"w1": [[0.] * 85 for _ in range(48)], "b1": [0.] * 48,
                        "w2": [[0.] * 48 for _ in range(4)], "b2": [0.] * 4}}


def fixture_case(np, directory):
    record = {"case_id": "synthetic", "ordinal": 0, "states": 2, "role": "synthetic"}
    def add(name, raw):
        path = directory / name
        write_once(path, raw)
        item = {"relative_path": str(path.relative_to(HERE)), **pin(raw)}
        record[name] = item
        return item
    parent = np.zeros((2, 50), dtype="<f8")
    parent[:, 6] = .5
    hidden = np.arange(96, dtype="<f8").reshape(2, 48)
    q = np.arange(6, dtype="<f8").reshape(2, 3)
    expected = parent.copy()
    expected[:, 1:4] = q
    hpin = add("PARENT_H48.f64le", hidden.tobytes())
    fpin = add("PARENT_FORWARD50.f64le", parent.tobytes())
    qpin = add("e6_Q3.f64le", q.tobytes())
    add("e6_ACTIONS.u8", bytes([3, 3]))
    add("CURRENT_H_BINDING.json", canonical({"model_sha256": "synthetic-parent",
        "same_call_tanh_observation": True, "H": hpin, "forward": fpin}))
    summary = {"case_id": "synthetic", "states": 2, "role": "synthetic", "arms": {"e6": {
        "forward": {"shape": [2, 50], "Q3": qpin,
                    "full_forward50_sha256": pin(expected.tobytes())["sha256"]}}}}
    add("CASE_SUMMARY.json", canonical(summary))
    world = {"root": 0, "states": [{"tick": 0}, {"tick": 1}],
             "masks": [[True] * 6] * 2, "raw_laws": {"independent": {}, "learned": {}}}
    record["world"] = add("WORLD.json.gz", canonical(world))
    paths = {key: ["0", "0"] for key in ("calls", "continuations", "task_fees", "root_occupancy")}
    add("VALUES_PATHS_EXACT.json.gz", canonical({"actions": {"e6": [3, 3]},
        "values": {"e6": {law: ["0", "0"] for law in ("independent", "learned")}},
        "paths": {"e6": {law: paths for law in ("independent", "learned")}}}))
    return record, hidden, q, summary


def main():
    cpu, wall = time.process_time(), time.monotonic()
    output = HERE / "synthetic_v1"
    output.mkdir(exist_ok=False)
    results = []

    def check(name, operation, raises=False):
        try:
            value = operation()
        except ValueError as exc:
            if not raises:
                raise
            results.append({"name": name, "pass": True, "expected_rejection": str(exc)})
            return
        need(not raises and value is not False, "assertion or missing rejection: " + name)
        results.append({"name": name, "pass": True})

    try:
        inputs = read_obj(HERE / "INPUTS_FROZEN.json")
        for record in inputs["files"]:
            if record["relative_path"].startswith("dependencies/"):
                read_bound(HERE, record)
        import numpy as np
        import torch
        torch.set_num_threads(1)
        model = fixture_model()
        engine = HeadOnly(np, HERE / "dependencies", model)
        profile = engine.modules["common"].readonly_profile(np, torch)
        save(output / "NUMERIC_PROFILE.json", profile)
        # The expected profile is metadata only, without real model/cache payloads.
        expected_profile = read_obj(HERE / "inputs/NUMERIC_PROFILE.json")
        check("same_numeric_epoch_metadata", lambda: require_profile(profile, expected_profile))
        changed_profile = copy.deepcopy(profile)
        changed_profile["torch_threads"] = 2
        check("changed_profile_rejected", lambda: require_profile(changed_profile, profile), True)
        first = engine.modules["mathematics"].first_legal
        check("lowest_legal_tie", lambda: first([0.] * 6, [True] * 6) == 0)
        check("masked_low_index_tie", lambda: first([0.] * 6, [False, True, False, False, True, False]) == 1)
        check("illegal_high_score", lambda: first([0., 99., 0., 0., 1., 0.], [True, False, True, True, True, True]) == 4)
        check("high_index_must_strictly_win", lambda: first([0., 1., 0., 0., 0., 1.], [True] * 6) == 1)
        check("one_ulp_breaks_high_index_tie", lambda: first([0., 1., 0., 0., 0., np.nextafter(1., 2.)], [True] * 6) == 5)
        hidden = np.zeros((2, 48), dtype="<f8")
        hidden[1, 0] = 1.
        parent = np.zeros((2, 50), dtype="<f8")
        parent[:, 6] = .5
        masks = [[True] * 6 for _ in range(2)]
        actual, actions = engine.head(model, hidden, parent, masks)
        check("original_full4x48_noop_words", lambda: actual.tobytes() == parent.tobytes())
        check("original_full4x48_noop_actions", lambda: actions == [0, 0])
        saved = {"expected": parent, "actions": bytes([0, 0])}
        positive = copy.deepcopy(model)
        positive["network"]["w2"][0][0] = .25
        altered, changed_actions = engine.head(positive, hidden, parent, masks)
        comparison = compare_case(np, output / "nonroot_change", "synthetic", altered,
                                  changed_actions, saved, False)
        check("nonroot_change_not_hidden_by_root", lambda: comparison["actions_changed"] == 1 and
              not comparison["root_action_changed"] and changed_actions == [0, 1])
        negative = copy.deepcopy(model)
        negative["network"]["w2"][0][0] = -.25
        same_policy, same_actions = engine.head(negative, hidden, parent, masks)
        check("different_logits_can_preserve_policy", lambda: same_actions == actions and
              len(differences(np, same_policy, parent)) == 1)
        signed = parent.copy()
        signed[0, 1] = -0.
        check("signed_zero_numeric_equal_word_different", lambda: np.array_equal(signed, parent) and
              len(differences(np, signed, parent)) == 1)
        bad_body = copy.deepcopy(model)
        bad_body["network"]["w1"][0][0] = 1.
        check("changed_body_rejected", lambda: nonq_identity(bad_body, model), True)
        bad_belief = copy.deepcopy(model)
        bad_belief["network"]["w2"][3][0] = -0.
        check("Belief_signed_zero_change_rejected", lambda: nonq_identity(bad_belief, model), True)
        wrong_fixed = parent.copy()
        wrong_fixed[1, 6] = .25
        check("original_head_fixed_word_mismatch_rejected", lambda: engine.head(model, hidden, wrong_fixed, masks), True)
        barrier = GlobalNoopBarrier(["first", "second"])
        check("endpoint_before_any_noop_rejected", barrier.admit_endpoint, True)
        check("wrong_noop_order_rejected", lambda: barrier.record("second", True, True), True)
        barrier.record("first", True, True)
        check("endpoint_after_partial_noop_rejected", barrier.admit_endpoint, True)
        check("same_actions_insufficient_for_noop", lambda: barrier.record("second", False, True), True)
        barrier.record("second", True, True)
        check("all_worlds_noop_opens_barrier", barrier.admit_endpoint)
        check("duplicate_noop_case_rejected", lambda: barrier.record("second", True, True), True)
        check("array_extent_mismatch_rejected", lambda: byte_array(np, b"\0" * 16, (2, 48)), True)
        check("nonfinite_array_rejected", lambda: byte_array(np, np.array([float("nan")]).tobytes(), (1,)), True)
        rec, h, q, summary = fixture_case(np, output / "case_fixture")
        check("saved_case_lossless_reconstruction", lambda: load_case(np, HERE, rec, "synthetic-parent")["actions"] == bytes([3, 3]))
        check("wrong_current_parent_identity_rejected", lambda: load_case(np, HERE, rec, "historical-parent"), True)
        bad = copy.deepcopy(rec)
        path = output / "H_states_reversed.f64le"
        write_once(path, h[::-1].tobytes())
        bad["PARENT_H48.f64le"] = {"relative_path": str(path.relative_to(HERE)), **pin(path.read_bytes())}
        check("wrong_historical_or_reordered_hidden_rejected", lambda: load_case(np, HERE, bad, "synthetic-parent"), True)
        badq = copy.deepcopy(rec)
        path = output / "Q_transposed.f64le"
        write_once(path, q.T.copy().tobytes())
        badq["e6_Q3.f64le"] = {"relative_path": str(path.relative_to(HERE)), **pin(path.read_bytes())}
        summary["arms"]["e6"]["forward"]["Q3"] = badq["e6_Q3.f64le"]
        path = output / "Q_transposed_summary.json"
        write_once(path, canonical(summary))
        badq["CASE_SUMMARY.json"] = {"relative_path": str(path.relative_to(HERE)), **pin(path.read_bytes())}
        check("wrong_Q_axes_fail_full50_digest", lambda: load_case(np, HERE, badq, "synthetic-parent"), True)
        from screen import inherit_binding
        check("partial_worlds_cannot_inherit", lambda: inherit_binding({}, "synthetic", [], {}), True)
        changed = [{"actions_changed": 0}] * 176 + [{"actions_changed": 1}]
        check("one_changed_state_forbids_inheritance", lambda: inherit_binding({}, "synthetic", changed, {}), True)
        result = {"schema": "hepta.q147.policy-identity.synthetic-qualification.v1",
                  "status": "PASS", "cases": results, "pass_count": len(results),
                  "synthetic_head_rows_completed": engine.ledger.counts["full_shape_4x48_head_GEMVs"],
                  "synthetic_head_rows_reserved": engine.reserved_rows,
                  "intentional_head_failure_retained_as_qualification": True,
                  "real_head": 0, "full_Actor": 0, "DP": 0, "fit": 0, "real_cache_reads": 0,
                  "real_model_reads": 0, "real_world_reads": 0, "Fresh64": 0,
                  "CPU_seconds": time.process_time() - cpu, "wall_seconds": time.monotonic() - wall}
        save(HERE / "SYNTHETIC_QUALIFICATION.json", result)
    except BaseException:
        save(output / "FAILED.json", {"status": "FAILED_PRESERVED", "completed_cases": results,
                                      "traceback": traceback.format_exc()})
        raise
    print({"status": "PASS", "checks": len(results), "real_head": 0})


if __name__ == "__main__":
    main()
