# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Two new public wiring controls; no production owner or original-data authority."""
import hashlib
import json
from pathlib import Path
import numpy as np
import retained_inputs as I
import numeric_compare as N
import native_once as C
import public_fixture as F
import state_compare as S


def save(path, raw):
    with Path(path).open("xb") as stream:
        if stream.write(raw) != len(raw):
            raise OSError("short public evidence write")


def emitter(directory, fit):
    target = directory / str(fit)
    target.mkdir(mode=0o700, exist_ok=False)
    def emit(name, array):
        raw = np.ascontiguousarray(array).tobytes()
        save(target / (name + ".bin"), raw)
        metadata = dict(shape=list(array.shape), strides=list(array.strides), dtype=array.dtype.str,
                        bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        save(target / (name + ".json"), F.canonical(metadata))
    return emit


def admit(fixture, work, budget):
    source, archive, commitments = fixture
    return I.admitted_cases(np, source, archive, commitments, S.state_bytes, work, budget)


def five_baselines_one_retained_frame(directory, executable, work, budget):
    fixture = F.make(directory / "fixture")
    cases = admit(fixture, work, budget)
    assert len(cases) == 5 and sum(map(lambda case: len(case["keys"]), cases)) == 2157
    assert cases[0]["raw"][0].tobytes() == np.array(F.literal_raw(11, 0), dtype="<f8").tobytes()
    prefix = directory / "NUMPY"
    prefix.mkdir(mode=0o700)
    baselines = [N.numpy_baseline(np, case, emitter(prefix, case["fit"]), work, budget) for case in cases]
    assert [item["old_mismatched_words"] for item in baselines] == list(F.OLD_DIFFERENCES)
    frame = N.request(np, cases, baselines)
    assert len(frame) == 69036 > 12 + 4096 * 16  # old two-column helper could not admit this frame
    I.bump(work, "native_frame_dispatch_attempts")
    receipt = C.native_once(executable, frame, directory / "native",
        dict(scope="public manufactured five-shape interface only", rows=2157,
             original_array_reads=0, whole_science_owner_qualified=False))
    save(directory / "NATIVE_RECEIPT.json", F.canonical(receipt))
    assert receipt["complete"] and receipt["child_reaped"] and receipt["cleanup_certain"]
    assert receipt["exit_code"] == 0 and receipt["waited_child_cpu_seconds"] is not None
    raw = (directory / "native/NATIVE.bin").read_bytes()
    assert len(raw) == 327884
    native, mode = N.response(np, raw, cases)
    I.bump(work, "native_exp_words_authenticated", len(native))
    I.bump(work, "native_source_RN_FMA_operations_authenticated", 9 * len(native))
    I.bump(work, "native_downstream_RN_operations_authenticated", 6 * len(native))
    result = N.compare(np, cases, baselines, native, work, budget)
    save(directory / "COMPARISONS.json", F.canonical(result))
    assert all(row["all_stage_words_equal"] and row["six_words_equal"] for row in result)
    assert work["numpy_exp_vector_calls_returned"] == 5
    assert work["numpy_exp_accepted_words"] == 2157
    assert work["native_reference_words_compared"] == 40983
    return dict(rows=2157, numpy_vectors=5, native_frames=1, native_receipt=receipt, mode=mode)


def late_binding_and_baseline_refusals(directory, executable, work, budget):
    # Full ZIP outer identity is deliberately recomputed in the fixture. The frozen
    # inner member manifest still catches the last, otherwise-unused member.
    refusals = []
    for name, kw in (("late_member", dict(corrupt_tail=True)),
                     ("duplicate_state", dict(duplicate_last_state=True))):
        fixture = F.make(directory / name, **kw)
        try:
            admit(fixture, work, budget)
        except ValueError as exc:
            refusals.append(dict(case=name, message=str(exc)))
        else:
            raise AssertionError("malformed retained binding admitted")
    assert len(refusals) == 2 and work.get("numpy_exp_vector_calls_attempted", 0) == 0
    fixture = F.make(directory / "bad_fifth_baseline")
    cases = admit(fixture, work, budget)
    cases[-1]["baseline_sha256"] = "0" * 64
    prefix = directory / "NUMPY"
    prefix.mkdir(mode=0o700)
    returned = []
    try:
        for case in cases:
            returned.append(N.numpy_baseline(np, case, emitter(prefix, case["fit"]), work, budget))
    except ValueError as exc:
        refusals.append(dict(case="fifth_baseline", message=str(exc)))
    else:
        raise AssertionError("wrong original full baseline admitted")
    assert len(returned) == 4 and len(refusals) == 3
    assert work["numpy_exp_vector_calls_returned"] == 5 and work["numpy_exp_accepted_words"] == 2157
    assert work["original_baseline_cases_accepted"] == 4
    assert (prefix / "71/six.bin").is_file() and not (prefix / "71/trace19.bin").exists()
    # An incomplete baseline set cannot even construct the native request.
    try:
        N.request(np, cases, returned)
    except ValueError:
        pass
    else:
        raise AssertionError("partial original baseline crossed native barrier")
    assert work.get("native_frame_dispatch_attempts", 0) == 0 and not (directory / "native").exists()
    save(directory / "REFUSALS.json", F.canonical(refusals))
    return dict(refusals=refusals, complete_returned_baselines=4,
                returned_fifth_six_prefix_retained=True, native_frames=0)


CONTROLS = (five_baselines_one_retained_frame, late_binding_and_baseline_refusals)
