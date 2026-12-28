"""Rebuild fixed F32 qualification inputs and compare saved receipts; no native import."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import time

CURRENT = "94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
TARGET = "9df4e4f18d21c76fc0c661e20e7970733a41e1ee86be34ef83ec48882fbdb3e2"
HISTORICAL = "52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73"
NATIVE = "e0e6afb399f107f13763927d25551f23ce00ac95b059a0788565f6293bcbf96c"
OBSERVATIONS = "7bd69b9b320f50a12ebef462126b76ef2116c8de4e4290dbee1948bb896fed9e"
QUALIFICATION = "8f46e2c0f60337d6147fa224ddb065490f46ababee95854a669456a2b6e44984"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identity(data):
    return {"bytes": len(data), "sha256": sha(data)}


def bound(path, digest=None):
    path = Path(path)
    before = path.stat()
    assert path.is_file() and not path.is_symlink() and before.st_nlink == 1
    data = path.read_bytes()
    after = path.stat()
    assert (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    assert digest is None or sha(data) == digest, path.name
    return data


def decode_file(data):
    header_end = 8 + struct.unpack("<Q", data[:8])[0]
    metadata = json.loads(data[8:header_end])
    at = 0
    for name, item in sorted(metadata.items(), key=lambda pair: pair[1]["data_offsets"]):
        assert item["dtype"] == "F32" and len(item["shape"]) == 2
        begin, end = item["data_offsets"]
        assert begin == at and end - begin == 4 * item["shape"][0] * item["shape"][1]
        at = end
    assert header_end + at == len(data)
    return header_end, metadata


def inspect_fixtures(root):
    current = bound(root / "CURRENT_CANDIDATE.safetensors", CURRENT)
    target = bound(root / "SCORER_PARENT_ACT_CURRENT.diagnostic.safetensors", TARGET)
    historical = bound(root / "RECORDED_PARENT_FOUR_SCORER.safetensors", HISTORICAL)
    offset, metadata = decode_file(current)
    old_offset, old_metadata = decode_file(historical)
    assert offset == 472 and len(current) == len(target) == 9988
    assert len(metadata) == 6 and len(old_metadata) == 4
    assert current[:736] == target[:736]
    assert set(old_metadata) == {name for name in metadata if name.startswith("model.scorer.")}
    for name, previous in old_metadata.items():
        item = metadata[name]
        assert previous["shape"] == item["shape"] and previous["dtype"] == item["dtype"]
        a, b = item["data_offsets"]
        c, d = previous["data_offsets"]
        assert target[offset+a:offset+b] == historical[old_offset+c:old_offset+d]
    word_raw = bound(root / "F32_WORDS.private.json", "a3feaa7df716698ef1cc50a52fb9856db7aa3a961f77b59bc8a4df17c6a28741")
    words = json.loads(word_raw)["words"]
    assert len(words) == 2379
    intervals = sorted(metadata.items(), key=lambda pair: pair[1]["data_offsets"])
    for index, row in enumerate(words):
        a, b = current[offset+4*index:offset+4*index+4], target[offset+4*index:offset+4*index+4]
        name, item = next((name, item) for name, item in intervals if item["data_offsets"][0] <= index*4 < item["data_offsets"][1])
        flat = index - item["data_offsets"][0] // 4
        assert row["flat_index"] == index and row["file_byte_offset"] == offset + 4 * index
        assert row["tensor"] == name and row["tensor_flat_index"] == flat
        assert row["tensor_coordinate"] == [flat // item["shape"][1], flat % item["shape"][1]]
        assert row["current_f32le_hex"] == a.hex() and row["diagnostic_f32le_hex"] == b.hex()
        assert row["changed"] == (a != b)
        assert row["replacement_origin"] == ("CURRENT_CANDIDATE_ACT_PRESERVED" if index < 66 else "RECORDED_PARENT_SCORER")
        assert all((int.from_bytes(value, "little") >> 23) & 255 != 255 for value in (a, b))
    assert sum(row["changed"] for row in words) == 2214
    assert sum(a != b for a, b in zip(current, target)) == 7882
    return current, target, historical


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    cpu, wall = time.process_time(), time.monotonic()
    root = args.root
    current, target, _ = inspect_fixtures(root / "fixtures")
    old, new = current[472:], target[472:]
    qraw = bound(root / "qualification_v1/QUALIFICATION.public.json", QUALIFICATION)
    qualified = json.loads(qraw)
    observations_raw = bound(root / "qualification_v1/OBSERVATIONS.private.json", OBSERVATIONS)
    observations = json.loads(observations_raw)
    assert observations["native_sha256"] == NATIVE
    rows = observations["rows"]
    assert len(rows) == 7379
    assert identity(observations_raw) == {k: qualified["observations"][k] for k in ("bytes", "sha256")}
    native = bound(root / "native_v1/PARAMETER_TRANSACTION.so", NATIVE)
    assert len(native) == 17832
    for name, digest in qualified["source_pins"].items():
        bound(root / name, digest)
    core = json.loads(bound(root / "PARAMETER_TRANSACTION.core.json"))
    assert len(core["functions"]) == 1
    blocks = core["functions"][0]["blocks"]
    stores = [(block["id"], operation) for block in blocks for operation in block["ops"] if operation["op"] == "buffer.store"]
    assert len(stores) == 1 and stores[0][0] == "write_byte"
    assert stores[0][1]["args"] == ["write_byte_artifact", "write_byte_index", "write_byte_new"]
    protocol = json.loads(bound(root / "PROTOCOL.public.json"))
    position = 0
    groups = Counter()

    def take(label, before, expected, replacement, status, after=None, coordinate=None):
        nonlocal position
        row = rows[position]
        position += 1
        assert row["sequence"] == position and row["label"] == label and row["coordinate"] == coordinate
        assert row["expected_status_word"] == row["actual_status_word"] == str(status)
        assert row["before_sha256"] == sha(before) and row["after_sha256"] == sha(before if after is None else after)
        assert row["artifact_bytes"] == len(before)
        assert row["expected_input_sha256"] == sha(expected) and row["replacement_input_sha256"] == sha(replacement)
        arguments = [int(word, 16) for word in row["argument_words_hex"]]
        assert len(arguments) == 6 and arguments[1::2] == [len(before), len(expected), len(replacement)]
        assert all(0 < arguments[i] < 2**64 - arguments[i+1] for i in (0, 2, 4))
        for i, j in ((0, 2), (0, 4), (2, 4)):
            assert arguments[i] + arguments[i+1] <= arguments[j] or arguments[j] + arguments[j+1] <= arguments[i]
        for key in ("passed", "artifact_matches_required_bytes", "all_six_canary_regions_unchanged", "readonly_inputs_unchanged"):
            assert row[key] is True
        groups[label.split("_")[0]] += 1

    take("actual_forward", current, old, new, 0, target)
    take("actual_inverse_same_live_allocation", target, new, old, 0, current)
    assert rows[0]["argument_words_hex"][0] == rows[1]["argument_words_hex"][0]
    for index in range(2379):
        changed = bytearray(old); changed[4*index] ^= 1
        take("expected_old_mismatch", current, bytes(changed), new, 2, coordinate=index)
    nan = (0x7fc00001).to_bytes(4, "little")
    for index in range(2379):
        changed = bytearray(new); changed[4*index:4*index+4] = nan
        take("replacement_nan", current, old, bytes(changed), 3, coordinate=index)
    for index in range(2379):
        changed = bytearray(old); changed[4*index:4*index+4] = nan
        take("existing_and_expected_nan", current[:472]+bytes(changed), bytes(changed), new, 3, coordinate=index)
    for index in range(66):
        changed = bytearray(new); changed[4*index] ^= 1
        take("protected_ACT_finite_change", current, old, bytes(changed), 4, coordinate=index)
    for index in protocol["finite_coordinates"]:
        for word_hex in protocol["finite_word_bits"]:
            word = int(word_hex, 16).to_bytes(4, "little")
            replacement = bytearray(new); replacement[4*index:4*index+4] = word
            before = bytearray(current)
            if index < 66: before[472+4*index:476+4*index] = word
            before, replacement = bytes(before), bytes(replacement)
            after = before[:472] + replacement
            take("finite_forward_"+word_hex, before, before[472:], replacement, 0, after, index)
            take("finite_inverse_"+word_hex, after, replacement, before[472:], 0, before, index)
    for index in protocol["nonfinite_coordinates"]:
        for word_hex in protocol["nonfinite_word_bits"]:
            changed = bytearray(new); changed[4*index:4*index+4] = int(word_hex, 16).to_bytes(4, "little")
            take("nonfinite_"+word_hex, current, old, bytes(changed), 3, coordinate=index)
    for size in (0, 472, 9572, 9987, 9989):
        take("artifact_length_"+str(size), current[:size].ljust(size, b"\0"), old, new, (1 << 32) if size > 9988 else 1)
    for which in ("expected", "replacement"):
        base = old if which == "expected" else new
        for size in (0, 9252, 9515, 9517):
            changed = base[:size].ljust(size, b"\0")
            take(which+"_length_"+str(size), current, changed if which == "expected" else old, changed if which == "replacement" else new, 1)
    raw_cases = []
    for index in (0, 2, 4):
        raw_cases.extend([("null_pointer_"+str(index), 2 << 32, "null", index), ("address_wrap_"+str(index), 3 << 32, "wrap", index)])
    raw_cases.extend([("mutable_expected_alias", 4 << 32, "alias", 2), ("mutable_replacement_alias", 4 << 32, "alias", 4), ("readonly_alias_allowed", 0, "readonly", 4)])
    for label, status, kind, index in raw_cases:
        row = rows[position];position += 1
        assert row["sequence"] == position and row["label"] == label
        assert row["expected_status_word"] == row["actual_status_word"] == str(status)
        assert row["before_sha256"] == row["after_sha256"] == CURRENT
        for key in ("passed", "artifact_matches_required_bytes", "all_six_canary_regions_unchanged", "readonly_inputs_unchanged"):
            assert row[key] is True
        arguments = [int(word, 16) for word in row["argument_words_hex"]]
        assert arguments[1::2] == [9988, 9516, 9516]
        if kind == "null": assert arguments[index] == 0
        elif kind == "wrap": assert arguments[index] == 2**64 - 1024
        elif kind == "alias": assert arguments[index] == arguments[0] + 472
        else: assert arguments[4] == arguments[2]
    assert position == 7379
    statuses = Counter(int(row["actual_status_word"]) for row in rows)
    assert statuses[0] == 135 and sum(value for key, value in statuses.items() if key) == 7244
    assert qualified["native_calls"] == 7379 and qualified["successes"] == 135
    cost = json.loads(bound(root / "QUALIFICATION_PROCESS_COST.public.json"))
    assert cost["exit_code"] == 0 and cost["CPU_total_seconds"] >= qualified["CPU_seconds"]
    result = {
        "schema": "hepta.wsp.laya-f32-recovery-independent-memory-review.v1", "passed": True,
        "review_source": identity(Path(__file__).read_bytes()), "native_sha256": NATIVE,
        "observations": identity(observations_raw), "qualification": identity(qraw),
        "rebuilt_saved_calls": 7379, "successful_saved_calls": 135, "rejected_saved_calls": 7244,
        "all_recorded_input_output_hashes_and_statuses_matched": True,
        "fixture_tensor_words_independently_mapped": 2379, "ACT_words_preserved": 66,
        "changed_fixture_words": 2214, "changed_fixture_bytes": 7882,
        "Core_blocks": len(blocks), "Core_operations": sum(len(block["ops"]) for block in blocks),
        "unique_store_block": "write_byte", "write_payload_range": [264, 9516],
        "source_static_review": "all expected bytes, expected/replacement finite F32 exponents, and protected ACT bytes precede the only write loop; actual-current finiteness follows from exact expected matching",
        "canary_evidence_scope": "All 7379 source-bound observations report six unchanged canary regions and unchanged read-only buffers. Raw canary bytes were not separately retained; this audit does not independently read historical memory.",
        "original_qualification_internal_CPU_seconds": qualified["CPU_seconds"],
        "original_qualification_complete_process_CPU_seconds": cost["CPU_total_seconds"],
        "new_native_calls": 0, "new_model_calls": 0, "new_worlds": 0, "new_training_steps": 0,
        "complete_historical_parent_claimed": False, "old_lost_observations_recovered": False,
        "limits": ["New recovery-batch identities and observations; not a reconstruction of the lost earlier batch.", "Fixed six-tensor byte layout, valid live buffers and no concurrent mutation; no safetensors parser or all-input machine-refinement proof.", "No model quality or production adoption inference. Memory editing and durable host recovery are reviewed separately."],
        "CPU_seconds": time.process_time()-cpu, "wall_seconds": time.monotonic()-wall,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x") as stream: json.dump(result, stream, sort_keys=True, indent=2);stream.write("\n")
    print(json.dumps({"passed": True, "saved_calls": 7379, "CPU_seconds": result["CPU_seconds"], "result": identity(args.out.read_bytes())}))


if __name__ == "__main__":
    main()
