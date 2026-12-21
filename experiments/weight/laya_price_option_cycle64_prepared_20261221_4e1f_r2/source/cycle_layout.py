"""Frozen integer-only option-span transformation; no model or tokenizer import.

The existing sequential build_head tokenizes each complete option separately.
This module preserves those exact token spans, their labels, the instruction,
head terminator and all state tokens. No option is relabelled or retokenized.
"""
from pathlib import Path
import hashlib
import json
import struct

OLD_MANIFEST_SHA = "275be5f17c125871fbc7cc319722336d00d0a53db55f8f86a9a0f92796284180"
ADAPTER_SHA = "94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
BASE_ID = "24a87544b623b73d2a94e8e7110c7e640e1b1d88f15f234540ef252a4ed29af7"
ORDER = (1, 2, 3, 4, 5, 6, 0)
INVERSE = (6, 0, 1, 2, 3, 4, 5)
ORIGINAL_MARKERS = (49, 60, 76, 91, 106, 121, 137)
CYCLE_MARKERS = (49, 65, 80, 95, 110, 126, 138)
HEAD_SEPARATOR = 149
STATE_START = 150
INPUT_KEYS = ("input_ids", "attention_mask", "marker_pos", "marker_mask", "qtype")
FLOAT_SHAPES = {
    "scorer1_input": (1, 7, 768), "scorer3_input": (1, 7, 768),
    "act_input": (1, 772), "act2_input": (1, 256),
    "price_logits": (1, 7), "action_logits": (1, 2),
    "raw_price_probs": (1, 7),
}


def need(value, reason):
    if not value:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique_json(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "DUPLICATE_JSON_KEY")
            out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: need(False, "NONFINITE_JSON"))


def i64(raw):
    need(type(raw) is bytes and len(raw) % 8 == 0, "I64_BYTES")
    return tuple(x[0] for x in struct.iter_unpack("<q", raw))


def i64bytes(values):
    return b"".join(struct.pack("<q", value) for value in values)


def permute_spans(ids, markers, order):
    need(tuple(sorted(order)) == tuple(range(7)), "FIXED_BIJECTION")
    need(len(markers) == 7 and markers[0] == 49, "SEVEN_HEAD_MARKERS")
    ends = tuple(markers[1:]) + (HEAD_SEPARATOR,)
    spans = tuple(tuple(ids[start:end]) for start, end in zip(markers, ends))
    need(all(span and span[0] == 4 for span in spans), "COMPLETE_MASKED_SPANS")
    output = list(ids[:markers[0]])
    new_markers = []
    for index in order:
        new_markers.append(len(output))
        output.extend(spans[index])
    need(len(output) == HEAD_SEPARATOR, "HEAD_LENGTH_CHANGED")
    output.extend(ids[HEAD_SEPARATOR:])
    return tuple(output), tuple(new_markers)


def cycle_input_blobs(raw):
    need(tuple(raw) == INPUT_KEYS, "FIVE_ORIGINAL_INPUTS")
    ids = i64(raw["input_ids"])
    markers = i64(raw["marker_pos"])
    need(150 < len(ids) <= 1024 and markers == ORIGINAL_MARKERS, "ORIGINAL_LAYOUT")
    need(ids[0] == 2 and ids[48] == ids[HEAD_SEPARATOR] == ids[-1] == 1,
         "ORIGINAL_SPECIAL_TOKENS")
    need(tuple(i for i, value in enumerate(ids) if value == 4) == ORIGINAL_MARKERS,
         "NO_EXTRA_MASK_TOKEN")
    need(tuple(i for i, value in enumerate(ids) if value == 1)
         == (48, HEAD_SEPARATOR, len(ids) - 1), "THREE_ORIGINAL_SEPARATORS")
    need(i64(raw["attention_mask"]) == (1,) * len(ids), "UNPADDED_BATCH_ONE")
    need(raw["marker_mask"] == b"\x01" * 7 and i64(raw["qtype"]) == (0,),
         "SEVEN_CHOICE_OPTIONS")
    changed, shifted = permute_spans(ids, markers, ORDER)
    need(shifted == CYCLE_MARKERS and len(changed) == len(ids), "CYCLE_LAYOUT")
    need(changed[:49] == ids[:49] and changed[HEAD_SEPARATOR:] == ids[HEAD_SEPARATOR:],
         "INSTRUCTION_OR_STATE_CHANGED")
    restored, old_markers = permute_spans(changed, shifted, INVERSE)
    need(restored == ids and old_markers == markers, "INTEGER_INVERSE_FAILED")
    result = {key: raw[key] for key in INPUT_KEYS}
    result["input_ids"] = i64bytes(changed)
    result["marker_pos"] = i64bytes(shifted)
    proof = {
        "option_order_slot_to_canonical": list(ORDER),
        "canonical_to_slot_inverse": list(INVERSE),
        "original_markers": list(markers), "cycle_markers": list(shifted),
        "head_separator_index": HEAD_SEPARATOR, "state_start": STATE_START,
        "token_count": len(ids), "instruction_bytes_unchanged": True,
        "state_and_final_separator_bytes_unchanged": True,
        "complete_option_spans_preserved": True, "inverse_bytes_equal": True,
        "retokenization_calls": 0, "max_len": 1024, "head_max_len": 256,
        "truncated": False,
    }
    return result, proof


def load_original32(root, read_pin):
    """Read only retained PRICE indices 0..31, plus their original manifest.

    Historical receipts contain parent_correct, but it is not projected into
    any new input, metric or action target. No ACT index 32..71 is opened.
    read_pin(path, expected_sha, exact_bytes) is the owner's stable I/O reader.
    """
    root = Path(root)
    manifest_raw = read_pin(root / "MANIFEST.json", OLD_MANIFEST_SHA, None)
    manifest = unique_json(manifest_raw)
    need(manifest.get("schema") == "wsp.laya.fixed72.activation_capture.v1"
         and manifest.get("status") == "CAPTURE_COMPLETE_NOT_REPAIR"
         and manifest.get("complete_row_receipts") == 72, "ORIGINAL72_TERMINAL")
    records = {row["name"]: row for row in manifest["records"]}
    need(len(records) == len(manifest["records"]) == 937, "ORIGINAL72_RECORD_SET")

    def record(name):
        need(Path(name).name == name and name not in ("", ".", ".."), "MEMBER_NAME")
        row = records[name]
        return read_pin(root / name, row["sha256"], row["bytes"])

    started = unique_json(record("STARTED.json"))
    original_binding = started["binding"]
    need(original_binding["adapter_sha256"] == ADAPTER_SHA
         and original_binding["base_id"] == BASE_ID, "CAPTURE_CHECKPOINT")
    rows = []
    for index in range(32):
        metadata = unique_json(record(f"{index:03d}_receipt.json"))
        need(metadata["index"] == index and metadata["kind"] == "PRICE", "PRICE32_ORDER")
        for key in ("kind", "row_id", "input_id"):
            need(metadata[key] == original_binding["ordered_rows"][index][key], "ROW_IDENTITY")
        need(type(metadata["target_class"]) is int and 0 <= metadata["target_class"] < 7,
             "CANONICAL_PRICE_LABEL")
        tensors = metadata["tensors"]
        raw_inputs = {}
        for key in INPUT_KEYS:
            descriptor = tensors["input_" + key]
            need(descriptor["dtype"] == ("torch.bool" if key == "marker_mask" else "torch.int64")
                 and descriptor["byte_order"] == "little", "ORIGINAL_INPUT_DTYPE")
            raw_inputs[key] = record(descriptor["name"])
        cycle, proof = cycle_input_blobs(raw_inputs)
        n = proof["token_count"]
        expected_shapes = {"input_ids": [1, n], "attention_mask": [1, n],
                           "marker_pos": [1, 7], "marker_mask": [1, 7], "qtype": [1]}
        for key in INPUT_KEYS:
            need(tensors["input_" + key]["shape"] == expected_shapes[key], "INPUT_SHAPE")
        references = {}
        for name, shape in FLOAT_SHAPES.items():
            descriptor = tensors[name]
            need(descriptor["shape"] == list(shape) and descriptor["dtype"] == "torch.float32"
                 and descriptor["byte_order"] == "little", "REFERENCE_F32_LAYOUT")
            raw = record(descriptor["name"])
            size = 4
            for value in shape:
                size *= value
            need(len(raw) == size, "REFERENCE_LENGTH")
            references[name] = raw
        rows.append({"original_index": index, "row_id": metadata["row_id"],
                     "input_id": metadata["input_id"], "target_class": metadata["target_class"],
                     "noop_inputs": raw_inputs, "cycle_inputs": cycle,
                     "references": references, "layout_proof": proof,
                     "original_receipt_sha256": records[f"{index:03d}_receipt.json"]["sha256"]})
    need(len({row["row_id"] for row in rows}) == 32, "UNIQUE_PRICE32")
    return rows, original_binding
