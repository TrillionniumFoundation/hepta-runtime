# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Original fit11 source-only capsule and independent byte/Plan checks; no forward."""
import json
import math
from pathlib import Path
import struct
from fractions import Fraction

READ_BIAS_WORD = 97

def original_inputs(base, root, work):
    root = Path(root)
    protocol_raw = base.checked_file(root / "ORIGINAL_PROTOCOL.json",
        base.PROTOCOL_PIN, base.JSON_CAP, work)
    protocol = base.parsed(protocol_raw)
    if protocol["fit_ids"] != [11, 23, 37, 53, 71]:
        raise ValueError("complete original parent list")
    fit = protocol["fits"]["11"]
    if fit["model"]["sha256"] != base.PARENT_PIN[1] or len(fit["graphs"]) != 32:
        raise ValueError("original model and GEN list")
    selected = fit["graphs"][0]
    parent_path = base.relative(root, fit["model"]["path"])
    graph_path = base.relative(root, selected["graph"]["path"])
    parent = base.checked_file(parent_path, base.PARENT_PIN, base.GZIP_CAP, work)
    graph = base.checked_file(graph_path, (None, selected["graph"]["sha256"]), 131072, work)
    raw, model = base.decoded(parent, work)
    return dict(protocol=protocol_raw, parent=parent, graph=graph, model=model,
        original_head=base.words(model), parent_json_sha256=base.sha(raw),
        selected_gen_identity=dict(gen_list_index=0, world_index=selected["world_index"],
            graph_sha256=selected["graph"]["sha256"],
            state_order_sha256=selected["state_order_sha256"]),
        input_pins=[(root / "ORIGINAL_PROTOCOL.json", base.PROTOCOL_PIN, base.JSON_CAP),
            (parent_path, base.PARENT_PIN, base.GZIP_CAP),
            (graph_path, (len(graph), base.sha(graph)), 131072)])

def capsule(base, parts):
    body = bytearray()
    header = {}
    for name, raw in [("original_protocol_json", parts["protocol"]),
                      ("checkpoint_gz", parts["parent"]),
                      ("selected_graph_gz", parts["graph"])]:
        begin = len(body)
        body.extend(raw)
        header[name] = dict(dtype="U8", shape=[len(raw)], data_offsets=[begin, len(body)])
    encoded = json.dumps(header, sort_keys=True, separators=(",", ":")).encode()
    encoded += b" " * (-len(encoded) % 8)
    complete = len(encoded).to_bytes(8, "little") + encoded + body
    if len(encoded) > 16384 or len(complete) > base.CAPSULE_CAP:
        raise ValueError("fixed three-source capsule cap")
    return complete

def dyadic(value):
    if type(value) is not dict or set(value) != {"coefficient_hex", "exponent2"}:
        raise ValueError("exact native dyadic shape")
    word, exponent = value["coefficient_hex"], value["exponent2"]
    if (type(word) is not str or not 1 <= len(word) <= 2049
            or type(exponent) is not int or abs(exponent) > 16384):
        raise ValueError("bounded native exact dyadic")
    digits = word[1:] if word.startswith("-") else word
    if not digits or any(x not in "0123456789abcdef" for x in digits):
        raise ValueError("exact coefficient encoding")
    coefficient = int(word, 16)
    if coefficient.bit_length() > 8192:
        raise ValueError("exact coefficient bit cap")
    return Fraction(coefficient << exponent) if exponent >= 0 else Fraction(coefficient, 1 << -exponent)

def checked_word(word):
    if type(word) is not str or len(word) != 16 or any(x not in "0123456789abcdef" for x in word):
        raise ValueError("exact little-endian F64 word string")
    raw = bytes.fromhex(word)
    if not math.isfinite(struct.unpack("<d", raw)[0]):
        raise ValueError("finite selected parameter")
    return raw

def verify_candidate(base, parts, candidate, portable, work):
    _, model = base.decoded(candidate, work)
    old = parts["original_head"]
    new = base.words(model)
    certificate = portable["certificate"]
    if certificate["coordinate"] != "network.b2[1]":
        raise ValueError("only original Read bias")
    original_word = checked_word(certificate["original_bias_f64_le_hex"])
    selected_word = checked_word(certificate["selected_bias_f64_le_hex"])
    offset = READ_BIAS_WORD * 8
    unchanged = old[:offset] == new[:offset] and old[offset + 8:] == new[offset + 8:]
    changed = int(original_word != selected_word)
    before = dyadic(certificate["original_objective"])
    after = dyadic(certificate["optimal_objective"])
    original_values = [dyadic(x) for x in certificate["original_values"]]
    selected_values = [dyadic(x) for x in certificate["selected_values"]]
    exact_q_norm = sum((Fraction(x) ** 2 for x in struct.unpack("<147d", old[:1176])), Fraction())
    displacement = Fraction(struct.unpack("<d", selected_word)[0]) - Fraction(struct.unpack("<d", original_word)[0])
    gates = dict(
        full196_matches_verified_plan=base.sha(old) == certificate["original_head_sha256"]
            and base.sha(new) == certificate["candidate_head_sha256"]
            and original_word == old[offset:offset + 8] and selected_word == new[offset:offset + 8],
        only_one_declared_bias_may_change=unchanged
            and certificate["candidate_head_words_changed"] == changed,
        b49_and_all_nonhead_fields_preserved=old[1176:] == new[1176:]
            and base.protected(parts["model"]) == base.protected(model),
        exact_original_q147_radius=base.exact_radius(old, new, work)
            and dyadic(certificate["original_q_norm2"]) == exact_q_norm
            and dyadic(certificate["four_displacement2"]) == 4 * displacement ** 2,
        one_world_exact_report_non_degradation=len(original_values) == len(selected_values) == 1
            and original_values[0] == before and selected_values[0] == after and after >= before,
        complete_conditional_coordinate_report=certificate["complete_coordinate_domain_covered"] is True
            and certificate["all_world_non_degradation"] is True,
        keep_preserves_original_wrapper=changed != 0 or candidate == parts["parent"]
    )
    if type(certificate["candidate_head_words_changed"]) is not int:
        raise ValueError("non-boolean exact changed-word count")
    return gates, dict(candidate196_f64_le_sha256=base.sha(new),
        candidate_gzip_sha256=base.sha(candidate), changed_q_words=changed,
        original_objective=certificate["original_objective"],
        selected_objective=certificate["optimal_objective"],
        exact_objective_improved=after > before,
        independent_python_dp_or_optimality_replay=False,
        quality_remeasured=False, graph_numeric_scope="same new conditional native profile")
