"""SOURCE_ONLY Pocket4 layout/word-preserving adapter I/O, no numerical imports.

This is the observed six-tensor resident profile, not a PEFT directory.
PRICE wrappers select output rows; ACT selects input columns.
"""
import hashlib
import json
import struct

CHILD_SHA = "94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
PARENT_SHA = "52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73"
BASE_ID = "24a87544b623b73d2a94e8e7110c7e640e1b1d88f15f234540ef252a4ed29af7"
TRADER_COMMIT = "ffec655e69c610e0c4af41c00e3565e84edeb940"
LAYA_COMMON_BLOB = "45b5e2a43d437cb50e4ac41320c4c18181749cda"
SPECS = {
    "act_head.2": {"rank": 1, "factor_input": 64, "factor_output": 2,
                   "full_input": 256, "full_output": 2, "axis": "input_columns",
                   "indices": tuple(range(64)), "wrapper": "MaskedActionLinear"},
    "scorer.1": {"rank": 2, "factor_input": 768, "factor_output": 4,
                 "full_input": 768, "full_output": 768, "axis": "output_rows",
                 "indices": (0, 1, 2, 3), "wrapper": "RowLoRALinear"},
    "scorer.3": {"rank": 1, "factor_input": 768, "factor_output": 1,
                 "full_input": 768, "full_output": 1, "axis": "output_rows",
                 "indices": (0,), "wrapper": "RowLoRALinear"},
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def finite_f32_words(raw):
    require(len(raw) % 4 == 0, "F32 word extent")
    require(all(((word[0] >> 23) & 255) != 255 for word in struct.iter_unpack("<I", raw)),
            "non-finite stored F32 word")


def read_observed_adapter(raw):
    require(type(raw) is bytes and len(raw) == 9988 and sha(raw) == CHILD_SHA,
            "exact observed child adapter required")
    n = struct.unpack_from("<Q", raw)[0]
    require(n <= 65536 and 8 + n <= len(raw), "bounded header")
    header = json.loads(raw[8:8+n], object_pairs_hook=unique)
    expected = {"model." + module + "." + factor for module in SPECS for factor in ("A", "B")}
    require(set(header) == expected, "six exact resident tensor names")
    result, spans = {}, []
    for module, spec in SPECS.items():
        for factor, shape in (("A", [spec["rank"], spec["factor_input"]]),
                              ("B", [spec["factor_output"], spec["rank"]])):
            key = "model." + module + "." + factor
            entry = header[key]
            require(set(entry) == {"dtype", "shape", "data_offsets"}
                    and entry["dtype"] == "F32" and entry["shape"] == shape, "exact factor layout")
            lo, hi = entry["data_offsets"]
            require(type(lo) is int and type(hi) is int and 0 <= lo <= hi <= len(raw)-8-n
                    and hi-lo == 4*shape[0]*shape[1], "factor extent")
            start, end = 8+n+lo, 8+n+hi
            words = raw[start:end]
            finite_f32_words(words)
            result[key] = {"shape": shape, "start": start, "end": end, "raw": words}
            spans.append((lo, hi))
    spans.sort()
    require(spans[0][0] == 0 and spans[-1][1] == len(raw)-8-n
            and all(a[1] == b[0] for a, b in zip(spans, spans[1:])), "packed nonoverlapping complete payload")
    return result


def replace_selected_A(raw, replacements):
    """Return a new immutable byte string; keep B, untouched A, header and length exact."""
    original = read_observed_adapter(raw)
    require(set(replacements) <= set(SPECS) and replacements, "declared nonempty module subset")
    result = bytearray(raw)
    replaced_ranges = []
    for module, words in replacements.items():
        entry = original["model." + module + ".A"]
        require(type(words) is bytes and len(words) == len(entry["raw"]), "same-rank F32 A")
        finite_f32_words(words)
        result[entry["start"]:entry["end"]] = words
        replaced_ranges.append((entry["start"], entry["end"]))
    cursor = 0
    for start, end in sorted(replaced_ranges):
        require(result[cursor:start] == raw[cursor:start], "non-A bytes changed")
        cursor = end
    require(result[cursor:] == raw[cursor:] and len(result) == len(raw), "unmodified final bytes")
    for module in SPECS:
        entry = original["model." + module + ".B"]
        require(result[entry["start"]:entry["end"]] == entry["raw"], "B raw words changed")
    return bytes(result)
