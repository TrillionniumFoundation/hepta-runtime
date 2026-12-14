"""Apply and reverse the already validated fit53 guard/QP edit in native HIA.

This integration does not refit, evaluate policies, broaden the development
sample or claim new model ability. It proves that the native word primitive
produces the exact previously evaluated canonical checkpoint and restores its
parent head bytes. Model schema, identity and all file I/O remain host work.

Run with the existing qualified word-patch image, authorized fit53 fixtures,
and a fresh private output directory outside the repository. Only this script
and the aggregate/hash report are intended for publication.
"""
from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import json
from pathlib import Path
import platform
import struct
import time

from qualify import NativePatch, canonical, head_bytes, patch, unpack_words

HERE = Path(__file__).resolve().parent
BASE_GZIP_SHA = "f08c9cf21a819ab3b666447533caa3cfbc022a3da2da4ea11df07d8268513edd"
BASE_JSON_SHA = "608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937"
CANDIDATE_GZIP_SHA = "83258fc4dc7fb193f87091b843efd3ceaf172bc723065d5b111e4dcec8c940f8"
CANDIDATE_JSON_SHA = "c0f827f62727157bb990552e0f8c7edc856c360047b2286c208f6b81736d34bb"
PROTOCOL_SHA = "31c60f7e6704601193e8ee8bdff2c409222c36fc5b98bfda3eadd831ad69d72f"
PATCH_SOURCE_SHA = "9ce705488ea9c2701b91b73695c66d9fbfc1f816729d1fdaaa30488fe2f4665d"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bound_candidate(source):
    protocol_bytes = (source / "PROTOCOL_FROZEN.json").read_bytes()
    results_bytes = (source / "RESULTS.json").read_bytes()
    review_bytes = (source / "MECHANICAL_REVIEW.json").read_bytes()
    if sha(protocol_bytes) != PROTOCOL_SHA:
        raise ValueError("the fixed guard-weight compilation protocol changed")
    results, review = json.loads(results_bytes), json.loads(review_bytes)
    rows = [row for row in results["candidates"] if row["name"] == "minimum_frobenius_qp"]
    reviews = [row for row in review["candidates"] if row["name"] == "minimum_frobenius_qp"]
    if len(rows) != 1 or len(reviews) != 1:
        raise ValueError("the source must identify exactly one fixed QP candidate")
    row, checked = rows[0], reviews[0]
    if (results["protocol_sha256"] != PROTOCOL_SHA or review["protocol_sha256"] != PROTOCOL_SHA
            or review["status"] != "PASS" or not row["accepted_as_capped_compile"]
            or row["target_action_mismatches"] != 0 or not row["original_complete_numpy_forward"]
            or row["serialized_checkpoint_sha256"] != CANDIDATE_JSON_SHA
            or row["checkpoint_gzip_sha256"] != CANDIDATE_GZIP_SHA
            or not checked["accepted"] or checked["changed_by_output_row"] != [49, 49, 0, 0]):
        raise ValueError("the source report no longer binds the previously validated candidate")
    return row, dict(protocol_sha256=sha(protocol_bytes), results_sha256=sha(results_bytes),
                    mechanical_review_sha256=sha(review_bytes))


def check_schema(model):
    if (model.get("schema") != "joint-policy-v1" or model.get("family") != "renewal"
            or model.get("head_dimensions") != [85, 48, 4] or model.get("public_dimensions") != 43):
        raise ValueError("unexpected complete fit53 model schema")
    # head_bytes separately checks the four complete 48-weight rows and biases.
    return head_bytes(model)


def run(args):
    start = time.perf_counter()
    private = args.private_out.resolve()
    if private.is_relative_to(HERE.parents[1]) or private.exists():
        raise ValueError("private output must be a fresh directory outside the git repository")
    if args.report.exists():
        raise ValueError("the integration report is create-only; use a fresh report path")
    root = args.audit_root.resolve()
    source = root / "guard_weight_compile"
    prior, source_identities = bound_candidate(source)
    original_path = root / "fit53_historical/value_edit/inputs/fit_53_A.json.gz"
    candidate_path = source / "private/minimum_frobenius_qp_checkpoint.json.gz"
    original_gzip, candidate_gzip = original_path.read_bytes(), candidate_path.read_bytes()
    original_bytes, candidate_bytes = gzip.decompress(original_gzip), gzip.decompress(candidate_gzip)
    if sha(original_gzip) != BASE_GZIP_SHA or sha(original_bytes) != BASE_JSON_SHA:
        raise ValueError("the source baseline checkpoint changed")
    if sha(candidate_gzip) != CANDIDATE_GZIP_SHA or sha(candidate_bytes) != CANDIDATE_JSON_SHA:
        raise ValueError("the fixed guard/QP checkpoint changed")
    original_model, candidate_model = json.loads(original_bytes), json.loads(candidate_bytes)
    base, independently_expected = check_schema(original_model), check_schema(candidate_model)
    if len(base) != 1568:
        raise ValueError("unexpected complete affine Q/Belief head extent")
    support_check = copy.deepcopy(candidate_model)
    for row in (0, 1):
        support_check["network"]["w2"][row] = original_model["network"]["w2"][row]
        support_check["network"]["b2"][row] = original_model["network"]["b2"][row]
    if support_check != original_model:
        raise ValueError("candidate changed fields outside the declared two affine rows")
    old_words, new_words = unpack_words(base), unpack_words(independently_expected)
    records = [(i, old, new) for i, (old, new) in enumerate(zip(old_words, new_words, strict=True))
               if old != new]
    if [record[0] for record in records] != list(range(98)):
        raise ValueError("candidate does not change exactly the fixed first 98 words")
    qualification_bytes = (HERE / "evidence/qualification.json").read_bytes()
    qualification = json.loads(qualification_bytes)
    if qualification["status"] != "pass":
        raise ValueError("native primitive qualification has not passed")
    for name in ("qualify.py", "word_patch.pseudo", "word_patch.hepta"):
        if sha((HERE / name).read_bytes()) != qualification["source_sha256"][name]:
            raise ValueError("qualified patch implementation changed")
    if sha((HERE / "word_patch.hepta").read_bytes()) != PATCH_SOURCE_SHA:
        raise ValueError("unexpected HIA parameter-word primitive")
    native = NativePatch(args.target.resolve())
    if native.receipt["build"]["artifact_sha256"] != qualification["native_image_sha256"]:
        raise ValueError("this integration requires the already qualified native image")
    forward_packet = patch(records)
    output = native.apply(base, forward_packet)
    if output != independently_expected:
        raise AssertionError("native output differs from the fixed QP head packet")
    if output[98 * 8:147 * 8] != base[98 * 8:147 * 8]:
        raise AssertionError("the third Q row changed")
    if output[147 * 8:196 * 8] != base[147 * 8:196 * 8]:
        raise AssertionError("the Belief row changed")
    # Reconstruct the full canonical model from the NATIVE output, changing
    # only the declared rows of the original complete JSON artifact.
    values = struct.unpack("<196d", output)
    native_model = copy.deepcopy(original_model)
    for row in (0, 1):
        offset = row * 49
        native_model["network"]["w2"][row] = list(values[offset:offset + 48])
        native_model["network"]["b2"][row] = values[offset + 48]
    reconstructed = canonical(native_model)
    if reconstructed != candidate_bytes or sha(reconstructed) != CANDIDATE_JSON_SHA:
        raise AssertionError("native output does not reconstruct the exact tested canonical checkpoint")
    inverse_packet = patch([(i, new, old) for i, old, new in records])
    restored = native.apply(output, inverse_packet)
    if restored != base:
        raise AssertionError("native inverse did not restore all 1568 original head bytes")
    if original_path.read_bytes() != original_gzip or candidate_path.read_bytes() != candidate_gzip:
        raise AssertionError("a source checkpoint changed during the integration")
    private.mkdir(parents=True, exist_ok=False)
    for name, data in (("base_head.bin", base), ("forward_patch.bin", forward_packet),
                       ("native_candidate_head.bin", output), ("inverse_patch.bin", inverse_packet),
                       ("restored_head.bin", restored), ("native_candidate.json", reconstructed)):
        with (private / name).open("xb") as stream:
            stream.write(data)
    return dict(
        schema="wsp18-native-guard-qp-checkpoint-integration-v1", status="pass",
        scope="Native word-write and inverse equivalence for the already validated fit53 guard/QP checkpoint."
              " No new policy evaluation, quality estimate, generalization evidence or deployment.",
        source_binding=dict(**source_identities, base_gzip_sha256=BASE_GZIP_SHA,
            base_decompressed_sha256=BASE_JSON_SHA, candidate_gzip_sha256=CANDIDATE_GZIP_SHA,
            candidate_canonical_sha256=CANDIDATE_JSON_SHA,
            native_qualification_report_sha256=sha(qualification_bytes),
            native_image_sha256=native.receipt["build"]["artifact_sha256"],
            hia_source_sha256=PATCH_SOURCE_SHA, integration_script_sha256=sha(Path(__file__).read_bytes())),
        parameter_scope=dict(complete_head_shape=[4, 49], complete_head_words=196,
            allowed_continuation_words=147, actual_changed_words=98, changed_words_by_row=[49, 49, 0, 0],
            unchanged_third_q_words=49, unchanged_belief_words=49,
            all_other_model_fields_unchanged=True, full_source_checkpoint_files_unchanged=True),
        packets=dict(base_bytes=len(base), forward_patch_bytes=len(forward_packet),
            inverse_patch_bytes=len(inverse_packet), restored_bytes=len(restored),
            base_sha256=sha(base), forward_patch_sha256=sha(forward_packet),
            native_output_sha256=sha(output), inverse_patch_sha256=sha(inverse_packet),
            restored_sha256=sha(restored), reconstructed_full_json_sha256=sha(reconstructed)),
        validation=dict(successful_native_calls=2, both_input_buffers_immutable=True,
            native_apply_matches_independent_candidate_head_bits=True,
            canonical_json_matches_previously_tested_checkpoint_bytes=True,
            third_q_row_binary64_words_unchanged=True, belief_binary64_words_unchanged=True,
            inverse_via_same_native_primitive=True, inverse_all_1568_bytes_exact=True),
        upstream_development_evidence=dict(candidate="minimum_frobenius_qp",
            states=sum(world["states"] for world in prior["worlds"]),
            target_action_mismatches=prior["target_action_mismatches"],
            original_complete_numpy_forward=prior["original_complete_numpy_forward"],
            interpretation="Inherited solely by exact candidate byte identity. Not rerun or broadened in this integration."),
        boundary=dict(hia="All patch record validation, base-buffer copy, word replacements and inverse restoration",
            host="Schema, identity and support checks; packet construction; complete JSON reconstruction; private persistence",
            full_model_hia_forward=False, qp_solver_hia=False, crash_atomic=False,
            production_adoption=False, production_rollback=False, new_model_ability_claim=False),
        environment=dict(python=platform.python_version(), machine=platform.machine()),
        wall_seconds=time.perf_counter() - start)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--audit-root", required=True, type=Path)
    parser.add_argument("--private-out", required=True, type=Path)
    parser.add_argument("--report", type=Path, default=HERE / "evidence/guard_checkpoint_integration.json")
    args = parser.parse_args()
    result = run(args)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("x") as stream:
        stream.write(json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + "\n")
    print(json.dumps(dict(status=result["status"], changed_words=98,
        reconstructed_full_json_sha256=result["packets"]["reconstructed_full_json_sha256"],
        exact_native_inverse=result["validation"]["inverse_all_1568_bytes_exact"]), sort_keys=True))


if __name__ == "__main__":
    main()
