# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source-pin the fixed first-world snapshot without another model call or DP."""
import argparse
from fractions import Fraction as F
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import time
from risk_contract import *


def read(path, expected=None, cap=4 << 20):
    path = Path(path)
    if path.is_symlink() or path.stat().st_size > cap:
        raise ValueError("bounded pinned source required")
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    if (before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
        raise ValueError("source changed during read")
    if expected is not None and pin(raw) != {k: expected[k] for k in ("bytes", "sha256")}:
        raise ValueError("frozen source pin differs: " + path.name)
    return raw


def load(path, expected=None):
    raw = read(path, expected)
    if raw[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
            body = f.read((32 << 20)+1)
        if len(body) > 32 << 20:
            raise ValueError("bounded decompressed scientific source required")
    else:
        body = raw
    return json.loads(body), pin(raw)


def exact(value):
    if type(value) is not str or len(value) > 12000:
        raise ValueError("bounded canonical rational string required")
    result = F(value)
    if str(result) != value:
        raise ValueError("rational source string is not canonical")
    return result


def assemble(math, result_path):
    protocol, protocol_pin = load(math/"PROTOCOL.json")
    result, result_pin = load(result_path)
    if (result.get("completed") is not True or result.get("protocol") != protocol_pin
            or result.get("consumed_law") != "learned_only"
            or result.get("counts", {}).get("completed_worlds") != 177):
        raise ValueError("complete frozen learned-only 177 preparation required")
    for name, expected in protocol["source_files"].items():
        read(math/name, expected)
    for name, expected in protocol["shared_files"].items():
        read(math.parent/name, expected)
    anchor, anchor_pin = load(math/"ANCHOR.json", protocol["anchor"])
    eta = exact(anchor["eta"])
    assert -1 <= eta <= 3 and anchor["fee_bound"]["bound_below_2"] is True
    assert anchor["fee_bound"]["maximum_decisions"] == 7
    assert anchor["W1_charge_column_all_zero"] is True
    work = Path(protocol["preparation_output"])
    snap, snap_pin = load(work/result["native_first_world_snapshot"]["file"], result["native_first_world_snapshot"])
    data = Path(protocol["dataset_root"])
    dataset, data_pin = load(data/"DATASET.json", protocol["dataset"])
    case = dataset["cases"][0]
    if case["name"] != "development_000" or snap["name"] != case["name"]:
        raise ValueError("only the preselected first development world is admitted")
    assert snap["parent"] == protocol["parent"] and snap["anchor"] == protocol["anchor"]
    assert snap["world"] == case["world"]
    assert snap["risk_source"] == protocol["source_files"]["risk_graph.py"]
    assert snap["original_value_core"] == protocol["original_value_core"]
    assert snap["continuation_semantics"] == "E[V_next], V includes its own and future c; q=(EV-U0_base)/A"
    world, world_pin = load(data/case["world"]["file"], case["world"])
    case_result, case_pin = load(work/result["cases"][0]["case"]["file"], result["cases"][0]["case"])
    assert case_result["name"] == case["name"] and case_result["world"] == case["world"]
    assert len(snap["rows"]) == case_result["augmented"]["augmented_states"]
    assert [[r["state"], r["fee"]] for r in snap["rows"]] == case_result["keys"]
    expected_actions = bytes.fromhex(case_result["teacher_actions_hex"])
    assert bytes(r["teacher_action"] for r in snap["rows"]) == expected_actions
    assert pin(expected_actions) == case_result["teacher_actions"]
    q0_item = dataset["global_arrays"]["out"]
    q0_raw = read(data/q0_item["file"], q0_item)
    assert len(q0_raw) == 76984*4*8
    identity = dict(protocol=protocol_pin, preparation=result_pin, anchor=anchor_pin,
                    snapshot=snap_pin, case=case_pin, world=world_pin, dataset=data_pin,
                    parent=protocol["parent"], original_value_core=protocol["original_value_core"],
                    scientific_contract=pin(read(math/"CONTRACT.zh.md")),
                    source_files=protocol["source_files"], q0=q0_item)
    model, model_pin = load(math.parent/"inputs/e6.json.gz", protocol["parent"])
    network = model["network"]
    readout = struct.pack("<196d", *([v for row in network["w2"] for v in row]+network["b2"]))
    assert readout == read(math.parent/"inputs/parent_head196.f64le")
    identity["readout"] = pin(readout)
    return build_rows(protocol, anchor, snap, case, case_result, world, q0_raw, identity, math)


def build_rows(protocol, anchor, snap, case, case_result, world, q0_raw, identity, math):
    import importlib.util
    import numpy as np
    if np.__version__ != "2.3.5":
        raise ValueError("reuse the exact frozen development NumPy 2.3.5 environment")
    data = Path(protocol["dataset_root"])
    hidden = np.load(io.BytesIO(read(data/case["features"]["file"], case["features"])), allow_pickle=False)
    assert hidden.shape == (case["states"], 49) and hidden.dtype == np.dtype("<f8")
    assert np.all(hidden[:, -1] == 1) and np.max(np.abs(hidden[:, :48])) <= 1
    dataset, _ = load(data/"DATASET.json", protocol["dataset"])
    scores_item = dataset["global_arrays"]["scores"]
    cached_scores = read(data/scores_item["file"], scores_item)
    assert len(cached_scores) == 76984*6*8
    spec = importlib.util.spec_from_file_location("frozen_risk159_decoder", math/"policy.py")
    decoder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(decoder)
    eta, rows, stream = exact(anchor["eta"]), [], hashlib.sha256()
    for n, source in enumerate(snap["rows"]):
        i, fee, p = source["state"], exact(source["fee"]), exact(source["posterior"])
        assert type(i) is int and 0 <= i < case["states"] and 0 <= fee <= 2 and 0 <= p <= 1
        assert p == F(world["raw_laws"]["learned"]["posterior"][i])
        assert source["tick"] == world["states"][i]["tick"]
        assert source["mask"] == world["masks"][i] and all(type(v) is bool for v in source["mask"])
        mask = sum(1 << j for j, legal in enumerate(source["mask"]) if legal)
        assert legal_shape(source["tick"], mask)
        A, U0 = A_of(fee-eta), U0_of(fee, eta)
        teacher_q, ev = [], []
        for j, text in enumerate(source["target"]):
            assert (text is not None) == source["mask"][j+1]
            value = exact(text) if text is not None else F(0)
            expected = value*A+U0 if text is not None else F(0)
            assert -24 <= expected <= 1
            teacher_q.append(value)
            ev.append(expected)
            if text is not None:
                stream.update(canonical([n, j, str(value)])+b"\n")
        q0 = struct.unpack_from("<4d", q0_raw, (case["start"]+i)*32)[:3]
        old_scores = struct.unpack_from("<6d", cached_scores, (case["start"]+i)*48)
        assert struct.pack("<3d", *q0) == struct.pack("<3d", *old_scores[1:4])
        phi = np.r_[hidden[i], float(fee), float(F(6-source["tick"], 6)), float(kappa_of(fee-eta)), float(A)]
        action, f64_scores = decoder.action(np, np.asarray(q0), old_scores[5], phi, p,
                                            source["mask"], "analytic_terminal_only")
        terminal = exact_point(fee, eta, p, ev, source["tick"], 1)
        exact_scores = [F(0), *teacher_q, terminal["PUT"], terminal["CALL"]]
        selected = 0
        for j in range(1, 6):
            if source["mask"][j] and exact_scores[j] > exact_scores[selected]:
                selected = j
        assert selected == source["teacher_action"]
        state_binding = dict(snapshot=identity["snapshot"], index=n, original_state=i,
                             state_sha256=hashlib.sha256(canonical(world["states"][i])).hexdigest(), fee=str(fee))
        rows.append(dict(source_index=n, state=i, fee=str(fee), posterior=str(p), tick=source["tick"], mask=mask,
            expected_next=list(map(str, ev)), teacher_normalized=list(map(str, teacher_q)), teacher_action=selected,
            parent_q0=[str(F.from_float(v)) for v in q0], parent_q0_binary64_hex=[v.hex() for v in q0],
            parent_decoder_action=action, parent_decoder_score_rationals=[str(F.from_float(float(v))) for v in f64_scores],
            state_fee_sha256=hashlib.sha256(canonical(state_binding)).hexdigest()))
    assert stream.hexdigest() == case_result["exact_target_stream_sha256"]
    identity.update(cached_H49=case["features"], cached_scores=scores_item)
    objective = dict(eta=str(eta), gamma="1/4", alpha="19/20", lambda_hinge="5", cost="1/100",
                     protocol=identity["protocol"], anchor=identity["anchor"], profile_sha256=PROFILE_SHA)
    bindings = dict(objective=hashlib.sha256(canonical(objective)).hexdigest(),
        learned_law=hashlib.sha256(canonical(world["raw_laws"]["learned"])).hexdigest(),
        dataset=identity["dataset"]["sha256"], model=identity["parent"]["sha256"],
        evaluator=hashlib.sha256(canonical(dict(core=identity["original_value_core"], sources=identity["source_files"]))).hexdigest())
    return dict(schema="hepta.risk53.frozen-first-world-evidence.v1", profile_sha256=PROFILE_SHA,
        scope="old177-development_000-complete-fee-augmented-support-engineering", eta=str(eta),
        scientific_bindings=bindings, sources=identity, rows=rows, complete_first_world=True,
        augmented_audit=case_result["augmented"], exact_teacher_stream_sha256=stream.hexdigest(),
        parent_mode="cached E6 q0 with original frozen analytic_terminal_only decoder; no residual head forward",
        decoder_only_calls=len(rows), cached_H49_rows_read=case["states"], new_Actor_calls=0,
        new_teacher_DPs=0, new_worlds=0, new_weights=0, gradient_steps=0,
        production_applied=False, quality_improvement_claim=False)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--math-root", required=True, type=Path)
    parser.add_argument("--preparation-result", required=True, type=Path)
    parser.add_argument("--private-output", required=True, type=Path)
    parser.add_argument("--receipt-output", required=True, type=Path)
    a = parser.parse_args()
    a.private_output.mkdir(parents=True, exist_ok=False)
    a.receipt_output.mkdir(parents=True, exist_ok=False)
    start, cpu = time.monotonic(), time.process_time()
    result = dict(completed=False, new_Actor_calls=0, new_teacher_DPs=0, new_worlds=0, new_weights=0,
                  gradient_steps=0, source=pin(Path(__file__).read_bytes()))
    (a.receipt_output/"INTENT.json").write_bytes(canonical(result))
    try:
        bundle = assemble(a.math_root, a.preparation_result)
        raw = gzip.compress(canonical(bundle), mtime=0)
        assert len(raw) <= 4 << 20
        with (a.private_output/"RISK53_EVIDENCE.private.json.gz").open("xb") as f:
            f.write(raw)
        result.update(completed=True, bundle=pin(raw), canonical_bundle=pin(canonical(bundle)),
            eta=bundle["eta"], scientific_bindings=bundle["scientific_bindings"], sources=bundle["sources"],
            rows=len(bundle["rows"]), augmented_audit=bundle["augmented_audit"],
            decoder_only_calls=bundle["decoder_only_calls"], cached_H49_rows_read=bundle["cached_H49_rows_read"],
            complete_first_world=True, scope=bundle["scope"], quality_improvement_claim=False)
    except Exception as exc:
        result.update(error_type=type(exc).__name__, error=str(exc)[:2000])
    finally:
        result.update(self_cpu_seconds=time.process_time()-cpu, wall_seconds=time.monotonic()-start)
        (a.receipt_output/"RESULT.json").write_bytes(canonical(result))
        print(json.dumps({k:v for k,v in result.items() if k not in ("sources", "scientific_bindings")},sort_keys=True))
    if not result["completed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
