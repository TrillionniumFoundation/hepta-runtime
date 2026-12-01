# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed fit53 three-source admission and independent byte checks; no forward/DP."""
import json
import math
import struct
from fractions import Fraction
from pathlib import Path

PARENT_PIN = (172562, "b412cd6743563caaa57d66399c46afdd7394bfd4fe4c964a84e221b3c23ffd24")
GRAPH_PIN = (11560, "34a32e555b406c9125bd274a969af280a4039744b86a177687c078bb909665a4")
STATE_ORDER = "40db89decaa076a79606477143aab60e179e508c77b2435d4fe5b92692d7d408"
METHOD = "renewal-gen0-fixed-b147-fused-tanh-exp235-certified-candidate-v2"


def words(model):
    if (model.get("schema") != "joint-policy-v1" or model.get("family") != "renewal"
            or model.get("fit") != 53 or model.get("head_dimensions") != [85, 48, 4]):
        raise ValueError("fixed original fit53 model")
    rows, bias = model["network"]["w2"], model["network"]["b2"]
    if len(rows) != 4 or len(bias) != 4 or any(len(row) != 48 for row in rows):
        raise ValueError("complete four by49 head")
    values = [x for row, b in zip(rows, bias) for x in [*row, b]]
    if any(type(x) not in (int, float) or not math.isfinite(x) or abs(x) > 1e6 for x in values):
        raise ValueError("finite bounded head words")
    return struct.pack("<196d", *values)


def original_inputs(source, root, work):
    # The old byte module supplies only its already reviewed generic parsing,
    # file hashing, protection and exact-radius functions. Its fit11 selector,
    # candidate/archive constants and fit11 words() are never called here.
    root = Path(root)
    protocol_raw = source.checked_file(root / "ORIGINAL_PROTOCOL.json", source.PROTOCOL_PIN, source.JSON_CAP, work)
    protocol = source.parsed(protocol_raw)
    if protocol["fit_ids"] != [11, 23, 37, 53, 71]:
        raise ValueError("original complete parent declaration")
    fit = protocol["fits"]["53"]
    if (fit["model"]["bytes"], fit["model"]["sha256"]) != PARENT_PIN or len(fit["graphs"]) != 32:
        raise ValueError("original fit53 complete model and GEN list")
    selected = fit["graphs"][0]
    if (selected["world_index"] != 48 or selected["row_start"] != 21836 or selected["row_end"] != 22142
            or selected["state_order_sha256"] != STATE_ORDER
            or (selected["graph"]["bytes"], selected["graph"]["sha256"]) != GRAPH_PIN):
        raise ValueError("fixed original GEN ordinal0/world48 only")
    parent_path = source.relative(root, fit["model"]["path"])
    graph_path = source.relative(root, selected["graph"]["path"])
    parent = source.checked_file(parent_path, PARENT_PIN, source.GZIP_CAP, work)
    graph = source.checked_file(graph_path, GRAPH_PIN, 131072, work)
    raw, model = source.decoded(parent, work)
    return dict(protocol=protocol_raw, parent=parent, graph=graph,
        parent_model=model, original_head=words(model), parent_json_sha256=source.sha(raw),
        selected_gen_identity=dict(gen_list_index=0, world_index=48, graph_sha256=GRAPH_PIN[1],
                                   state_order_sha256=STATE_ORDER),
        input_pins=[(root / "ORIGINAL_PROTOCOL.json", source.PROTOCOL_PIN, source.JSON_CAP),
                    (parent_path, PARENT_PIN, source.GZIP_CAP), (graph_path, GRAPH_PIN, 131072)])


def capsule(source, parts):
    header, body = {}, bytearray()
    for name, raw in (("original_protocol_json", parts["protocol"]),
                      ("checkpoint_gz", parts["parent"]), ("selected_graph_gz", parts["graph"])):
        start = len(body)
        body.extend(raw)
        header[name] = dict(dtype="U8", shape=[len(raw)], data_offsets=[start, len(body)])
    encoded = json.dumps(header, sort_keys=True, separators=(",", ":")).encode()
    encoded += b" " * (-len(encoded) % 8)
    raw = len(encoded).to_bytes(8, "little") + encoded + body
    if len(encoded) > 16384 or len(raw) > source.CAPSULE_CAP:
        raise ValueError("fixed three-source capsule bound")
    return raw


def dyadic(value):
    if type(value) is not dict or set(value) != {"coefficient_hex", "exponent2"}:
        raise ValueError("exact bounded dyadic pair")
    text, exponent = value["coefficient_hex"], value["exponent2"]
    if (type(text) is not str or not 1 <= len(text) <= 2050 or type(exponent) is not int
            or abs(exponent) > 32768):
        raise ValueError("bounded exact certificate integer")
    signless = text[1:] if text.startswith("-") else text
    if not signless or any(x not in "0123456789abcdef" for x in signless):
        raise ValueError("exact signed hexadecimal coefficient")
    coefficient = int(text, 16)
    if coefficient.bit_length() > 8192:
        raise ValueError("exact certificate coefficient cap")
    return Fraction(coefficient * (1 << exponent), 1) if exponent >= 0 else Fraction(coefficient, 1 << -exponent)


def verify_candidate(source, parts, candidate, certificate, authenticated, work):
    raw, model = source.decoded(candidate, work)
    head = words(model)
    old = parts["original_head"]
    generated, stored, proof = (certificate[k] for k in ("generated", "stored", "attainment"))
    relation = certificate["byte_relation"]
    parent_sha, head_sha = source.sha(old), source.sha(head)
    changed = sum(old[i:i+8] != head[i:i+8] for i in range(0, 147*8, 8))
    upper = dyadic(proof["attained_initial_value"])
    baseline = dyadic(proof["parent_initial_value"])
    gap = dyadic(proof["initial_upper_minus_parent"])
    checks = dict(
        complete_source_receipt_matches_inspection=certificate["source"] == authenticated,
        final196_words_bind_all_internal_stages=all(x["candidate_head196_f64_le_sha256"] == head_sha
            and x["parent_head196_f64_le_sha256"] == parent_sha for x in (generated, stored, proof, relation)),
        decoded_original_binds_graph_cell_candidate=all(x["checkpoint_json_sha256"] == parts["parent_json_sha256"]
            for x in (certificate["cell"], generated, stored, proof)),
        graph_envelope_cell_are_same_source=(certificate["graph"]["checkpoint_sha256"] == parts["parent_json_sha256"]
            and certificate["envelope"]["graph_content_sha256"] == certificate["graph"]["content_sha256"]
            and proof["graph_content_sha256"] == certificate["graph"]["content_sha256"]
            and proof["exact_envelope_content_sha256"] == certificate["envelope"]["exact_proof_content_sha256"]
            and all(x["cell_program_sha256"] == certificate["cell"]["program_sha256"] for x in (generated, stored, proof))),
        final_complete_gzip_relation=relation["parent_gzip_sha256"] == PARENT_PIN[1]
            and relation["candidate_gzip_sha256"] == source.sha(candidate)
            and relation["candidate_gzip_bytes"] == len(candidate),
        nonhead_representation_unchanged=source.protected(model) == source.protected(parts["parent_model"]),
        belief49_exact_bytes_unchanged=head[147*8:] == old[147*8:],
        independent_exact_q147_half_radius=source.exact_radius(old, head, work),
        nonzero_q147_edit=0 < changed <= 147 and generated["changed_q147_words"] == changed,
        actual_stored_gate_consumed=all(stored[k] is True for k in ("finite196_words_verified",
            "belief49_preserved_bitwise", "exact_represented_q147_radius_verified",
            "exact_inner_cell_verified", "observed_canonical_support_actions_verified")),
        actual_same_native_initial_attainment=(proof["attains_bound_fixed_b_initial_upper"] is True
            and proof["exact_values_for_represented_native_graph"] is True and proof["initial_node"] == 0
            and upper-baseline == gap and gap > 0),
        final_native_numeric_environment_observed=(certificate["current_rn_gradual_environment_checked"] is True
            and all(type(certificate[k]) is str and len(certificate[k]) == 8
                    and int(certificate[k], 16) & 0xe040 == 0 for k in ("mxcsr_before_hex", "mxcsr_after_hex"))),
        no_external_or_global_claim=all(certificate[k] is False for k in (
            "native_verified_plan_consumed", "original_numpy_parity_authenticated", "quality_verified",
            "global_q147_minimum_edit_proved", "global_ndu_optimum_proved", "model_write_authority_granted", "promotion")),
    )
    if certificate["method"] != METHOD:
        raise ValueError("new internally generated fixed-B method required")
    return checks, dict(candidate_gzip_sha256=source.sha(candidate), candidate_gzip_bytes=len(candidate),
        candidate_json_sha256=source.sha(raw), candidate_head196_f64_le_sha256=head_sha,
        candidate_q147_f64_le_sha256=source.sha(head[:147*8]), changed_q147_words=changed,
        protected_b49_sha256=source.sha(head[147*8:]), native_attained_value=str(upper),
        native_parent_value=str(baseline), native_certified_initial_gain=str(gap),
        independent_python_dp_replayed=False, original_numpy_parity_verified=False,
        independent_quality_or_fresh_data_measured=False)
