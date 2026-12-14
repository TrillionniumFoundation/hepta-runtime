"""Recovery-only analysis of pinned PEN export and existing scalar/ATen archives.

This program performs no model inference, training, GPU call, or data selection.
It rechecks original artifact identities and computes exact binary32-value margin
certificates for already-exposed output vectors. It is a new recovery program,
not the lost original audit script or its exact-byte restoration.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
from pathlib import Path
import platform
import statistics
import struct
import sys
import time
import zlib
from fractions import Fraction

CURRENT = "codex-rs/hepta-neuron/"
HIST = "qualification/hcsn_boundary_telemetry_20261201/"
FIELDS = [
    ("mean", (2,), 2, False),
    ("population_sd", (2,), 2, False),
    ("table", (1025, 2), 2050, False),
    ("embed.weight", (24, 2), 48, True),
    ("embed.bias", (24,), 24, True),
    ("gain", (2, 24), 48, True),
    ("head.weight", (10, 48), 480, True),
    ("head.bias", (10,), 10, True),
]
RECORD = struct.Struct("<BH10f")
FIXTURE_INDICES = (0, 1, 24, 512, 1313, 1790, 2048, 3497)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write("\n")


def read_json(path):
    return json.loads(path.read_text())


def flatten(value, shape):
    if not shape:
        assert isinstance(value, (float, int)) and math.isfinite(value)
        return [value]
    assert isinstance(value, list) and len(value) == shape[0]
    result = []
    for child in value:
        result.extend(flatten(child, shape[1:]))
    return result


def scalar(x):
    q = Fraction(x)
    return {"exact": str(q), "float": float(q)}


def numeric_summary(values):
    return {
        "minimum": scalar(min(values)),
        "median": scalar(statistics.median(values)),
        "maximum": scalar(max(values)),
        "mean": scalar(sum(values, Fraction()) / len(values)),
    }


def decode_archive(path, expected_output_sha):
    compressed = path.read_bytes()
    wire = zlib.decompress(compressed)
    assert sha(wire) == expected_output_sha
    assert wire[:8] == b"PENLOG01"
    n, = struct.unpack_from("<I", wire, 8)
    assert n == 3498 and len(wire) == 12 + n * RECORD.size
    rows = list(RECORD.iter_unpack(wire[12:]))
    for pred, spikes, *logits in rows:
        assert all(map(math.isfinite, logits))
        assert pred == max(range(10), key=lambda i: logits[i])
        assert 0 <= spikes <= 8 * 24
    return wire, rows


def run(source_root, protocol_path, out):
    start, cpu = time.perf_counter(), time.process_time()
    assert not out.exists(), "create-only recovery output required"
    protocol_bytes = protocol_path.read_bytes()
    protocol = json.loads(protocol_bytes)
    assert protocol["mode"] == "archive_only_recovery_zero_model_forward"
    assert sha(Path(__file__).read_bytes()) == protocol["code_sha256"]
    sources = protocol["source_identities"]
    for item in sources:
        data = (source_root / item["path"]).read_bytes()
        assert len(data) == item["bytes"] and sha(data) == item["sha256"]
        assert hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest() == item["git_blob"]

    model = (source_root / CURRENT / "fixtures/hcsn-pen-phase-v1.bin").read_bytes()
    assert len(model) == 10664 and model[:8] == b"HCSNPD01"
    assert sha(model) == "2efca33c1270f0f38ca8489db93dbc4ca3326111a48700a3014efe792dcc4f74"
    gpu = read_json(source_root / HIST / "gpu_pen/gpu_result.json")
    scalar_report = read_json(source_root / HIST / "pen_phase_reader/gpu_rust_replay.json")
    aten_report = read_json(source_root / HIST / "pen_phase_reader/gpu_aten_replay.json")
    phase = next(row for row in gpu["rows"] if row["name"] == "phase")
    assert (gpu["train"], gpu["test"], gpu["device_check"]) == (7494, 3498, 10416)
    assert scalar_report["source_result_sha256"] == sha((source_root / HIST / "gpu_pen/gpu_result.json").read_bytes())
    assert scalar_report["model_sha256"] == sha(model) == aten_report["model_sha256"]
    offset, summaries, matched = 8, [], 0
    for name, shape, count, trainable in FIELDS:
        raw = model[offset:offset + 4 * count]
        vals = struct.unpack("<" + "f" * count, raw)
        assert all(map(math.isfinite, vals))
        record = {"name": name, "shape": list(shape), "count": count,
                  "byte_offset": offset, "dtype": "little-endian IEEE754 binary32",
                  "trainable": trainable, "sha256": sha(raw), "all_finite": True,
                  "minimum": min(vals), "maximum": max(vals),
                  "l2_norm_f64_summary": math.sqrt(math.fsum(x*x for x in vals))}
        if trainable:
            expected = struct.pack("<" + "f" * count, *flatten(phase["state"][name], shape))
            assert expected == raw
            matched += count
            record["byte_equal_to_saved_post_adam64_state"] = True
        elif name in ("mean", "population_sd"):
            key = "normalization_mean" if name == "mean" else "normalization_population_sd"
            assert raw == struct.pack("<2f", *scalar_report[key])
            record["byte_equal_to_historical_export_report"] = True
        elif name == "table":
            assert sha(raw) == scalar_report["table_sha256"]
            assert vals[:2] == (0., 1.) and vals[-2:] == (1., 0.)
            assert all(vals[2*i] <= vals[2*(i+1)] and vals[2*i+1] >= vals[2*(i+1)+1] for i in range(1024))
        summaries.append(record)
        offset += 4 * count
    assert offset == len(model) and matched == 610
    model_summary = {
        "recovery_recomputed": True, "model_sha256": sha(model), "bytes": len(model),
        "format": "HCSNPD01", "total_f32_values": 2664, "trainable_values": 610,
        "fixed_values": 2054, "fixed_table_values": 2050, "all_finite": True,
        "all_trainable_bytes_equal_saved_phase_state": True,
        "export_stage": "final state saved after 64 Adam steps, not the earlier ridge checkpoint",
        "fields": summaries,
        "source_reported_training_scores_not_recomputed": [{
            "name": row["name"], "initial": row["initial"], "direct_ridge": row["direct"],
            "post_adam64": row["full"], "source_readout_fit_seconds": row["readout_fit"],
            "source_adam_seconds": row["adam_fit"], "source_adam_cuda_ms": row["adam_cuda_ms"]
        } for row in gpu["rows"]],
        "source_contract": {"train_rows": 7494, "test_rows": 3498, "seed": 8529,
            "ridge_lambda": 1, "readout_scale": 5, "adam_steps": 64,
            "adam_lr": .003, "batch_size": 192, "source_device": gpu["model"],
            "source_torch": gpu["torch"], "fixture_npz_sha256": gpu["fixture_sha"],
            "uci_zip_sha256_declared_by_source": scalar_report["archive_sha256"],
            "uci_zip_downloaded_in_recovery": False,
            "test_role": "original official test, previously and repeatedly exposed; no new holdout"},
        "new_model_forwards": 0, "new_training_steps": 0,
    }

    swire, srows = decode_archive(source_root / HIST / "pen_phase_reader/scalar_predictions.zlib", scalar_report["wire_output_sha256"])
    awire, arows = decode_archive(source_root / HIST / "pen_phase_reader/aten_predictions.zlib", aten_report["wire_output_sha256"])
    assert sha(bytes(row[0] for row in srows)) == scalar_report["rust_class_sha256"]
    assert sha(bytes(row[0] for row in arows)) == aten_report["rust_class_sha256"]
    assert sum(row[1] for row in srows) == sum(row[1] for row in arows) == scalar_report["total_spikes"]
    fixture = (source_root / CURRENT / "fixtures/hcsn-pen-phase-v1-rows.bin").read_bytes()
    assert len(fixture) == 500 and fixture[:8] == b"HCPRAW01"
    assert struct.unpack_from("<I", fixture, 8)[0] == 8
    for i, expected_index in enumerate(FIXTURE_INDICES):
        record = fixture[12+61*i:12+61*(i+1)]
        index, = struct.unpack_from("<H", record)
        assert index == expected_index and max(record[2:18]) <= 100
        assert record[18:] == swire[12+43*index:12+43*(index+1)]

    row_table, smargins, amargins, epsilons = [], [], [], []
    unequal, sties, aties, misses_s, misses_a = [], [], [], [], []
    cert_s = cert_a = both = either = false_certificates = spikes_diff = 0
    coordinate_above = rows_above = 0
    for i, (sr, ar) in enumerate(zip(srows, arows)):
        sp, sc, *sl = sr
        ap, ac, *al = ar
        sq, aq = list(map(Fraction, sl)), list(map(Fraction, al))
        errors = [abs(x-y) for x, y in zip(sq, aq)]
        eps = max(errors)
        ss, aa = sorted(sq, reverse=True), sorted(aq, reverse=True)
        sm, am = ss[0]-ss[1], aa[0]-aa[1]
        st, at = sq.count(ss[0]), aq.count(aa[0])
        cs, ca = sm > 2*eps, am > 2*eps
        if sp != ap: unequal.append(i)
        if st > 1: sties.append(i)
        if at > 1: aties.append(i)
        if not cs: misses_s.append(i)
        if not ca: misses_a.append(i)
        cert_s += cs; cert_a += ca; both += cs and ca; either += cs or ca
        false_certificates += (cs or ca) and sp != ap
        spikes_diff += sc != ac
        coordinate_above += sum(e > Fraction(3,1000) for e in errors)
        rows_above += eps > Fraction(3,1000)
        smargins.append(sm); amargins.append(am); epsilons.append(eps)
        row_table.append({"index": i, "scalar_argmax": sp, "aten_argmax": ap,
            "scalar_top_tie_count": st, "aten_top_tie_count": at,
            "scalar_margin_exact": str(sm), "scalar_margin": float(sm),
            "aten_margin_exact": str(am), "aten_margin": float(am),
            "epsilon_exact": str(eps), "epsilon": float(eps),
            "scalar_margin_gt_2epsilon": cs, "aten_margin_gt_2epsilon": ca,
            "spike_count_equal": sc == ac})
    assert len(unequal) == scalar_report["classification_disagreements"]
    assert spikes_diff == scalar_report["spike_count_disagreements"]
    assert max(epsilons) == Fraction(scalar_report["max_logit_abs"])
    assert false_certificates == 0
    archive_summary = {
        "recovery_recomputed": True, "kind": "analysis of archived vectors, no forward",
        "unique_rows": 3498, "archived_records_checked": 6996, "archived_logits_checked": 69960,
        "scalar_wire_sha256": sha(swire), "aten_wire_sha256": sha(awire),
        "fixture_8_records_byte_equal_to_selected_scalar_archive": True,
        "fixture_indices": list(FIXTURE_INDICES),
        "fixture_class_role": "historical scalar prediction, not ground truth",
        "scalar_margin": numeric_summary(smargins), "aten_margin": numeric_summary(amargins),
        "row_max_epsilon": numeric_summary(epsilons),
        "scalar_unique_top_rows": 3498-len(sties), "aten_unique_top_rows": 3498-len(aties),
        "scalar_exact_tie_indices": sties, "aten_exact_tie_indices": aties,
        "argmax_difference_count": len(unequal), "argmax_difference_indices": unequal,
        "spike_count_difference_rows": spikes_diff,
        "scalar_direction_certified": cert_s, "aten_direction_certified": cert_a,
        "both_directions_certified": both, "either_direction_certified": either,
        "scalar_direction_coverage": cert_s/3498, "aten_direction_coverage": cert_a/3498,
        "scalar_uncertified_indices": misses_s, "aten_uncertified_indices": misses_a,
        "uncertified_in_at_least_one_direction": sorted(set(misses_s)|set(misses_a)),
        "false_certificate_count": false_certificates,
        "max_epsilon_indices": [i for i,e in enumerate(epsilons) if e==max(epsilons)],
        "rows_above_0_003": rows_above, "coordinates_above_0_003": coordinate_above,
        "source_reported_scalar_correct_not_recomputed": scalar_report["rust_correct"],
        "source_reported_aten_correct_not_recomputed": scalar_report["ref_correct"],
        "original_scalar_cpu_reference_gate": scalar_report["cpu_reference_gate"],
        "stability_theorem": "strict top1 margin > 2*observed row infinity difference guarantees the two archived vectors have identical unique argmax",
        "limitations": ["observed epsilon is not a uniform backend error bound",
            "old exposed test outputs, not new holdout", "no complete GPU per-row trace comparison",
            "no full-model forward in this recovery", "no ground-truth labels loaded or accuracy recomputed"],
        "new_model_forwards": 0, "new_training_steps": 0,
    }
    for item in sources:
        assert sha((source_root / item["path"]).read_bytes()) == item["sha256"]
    assert sha(Path(__file__).read_bytes()) == protocol["code_sha256"]
    assert protocol_path.read_bytes() == protocol_bytes
    out.mkdir(parents=True)
    write_json(out / "MODEL_SUMMARY.json", model_summary)
    write_json(out / "ARCHIVE_NUMERIC_STABILITY.json", archive_summary)
    with (out / "ARCHIVE_ROW_STABILITY.csv").open("x", newline="") as stream:
        writer=csv.DictWriter(stream, fieldnames=list(row_table[0]))
        writer.writeheader(); writer.writerows(row_table)
    receipt = {"kind": "recovery_run", "protocol_sha256": sha(protocol_bytes),
        "code_sha256": protocol["code_sha256"], "source_objects_reverified": len(sources),
        "source_bytes_unchanged": True, "new_model_forwards": 0, "new_training_steps": 0,
        "new_gpu_calls": 0, "python": sys.version, "platform": platform.platform(),
        "wall_seconds": time.perf_counter()-start, "cpu_seconds": time.process_time()-cpu,
        "output_hashes": {p.name: sha(p.read_bytes()) for p in out.iterdir()}}
    write_json(out / "RECOVERY_EXECUTION.json", receipt)
    print(json.dumps({"model_trainable_values_matched": matched,
        "archive_rows": 3498, "scalar_certified": cert_s, "aten_certified": cert_a,
        "argmax_disagreements": len(unequal), "cpu_gate": scalar_report["cpu_reference_gate"],
        "wall_seconds": receipt["wall_seconds"], "new_forwards": 0}, indent=2))


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--protocol", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args=parser.parse_args()
    run(args.source_root, args.protocol, args.output)
