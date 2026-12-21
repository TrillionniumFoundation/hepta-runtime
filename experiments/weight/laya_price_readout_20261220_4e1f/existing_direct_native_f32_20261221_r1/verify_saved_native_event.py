#!/usr/bin/env python3
"""Pure byte/hash review of a completed event. No FFI or model execution."""
import argparse, hashlib, json, struct
from pathlib import Path

def sha(b):
    return hashlib.sha256(b).hexdigest()
def load(p):
    return json.loads(p.read_bytes())
def verify(prepared, event):
    protocol = (prepared / "PROTOCOL.json").read_bytes()
    assert sha(protocol) == "0216bc87677477c1b6eabfb1515726bdf207953ae7b9fb17026296a250a483d6"
    manifest = load(event / "OUTPUT_MANIFEST.json")
    names = set()
    total = 0
    for item in manifest["files"]:
        rel = Path(item["path"])
        assert not rel.is_absolute() and ".." not in rel.parts
        assert str(rel) not in names
        names.add(str(rel))
        b = (event / rel).read_bytes()
        assert len(b) == item["bytes"] and sha(b) == item["sha256"]
        total += len(b)
    actual_names = {str(p.relative_to(event)) for p in event.rglob("*") if p.is_file()}
    assert actual_names == names | {"OUTPUT_MANIFEST.json"}
    source = (prepared / "inputs/source.safetensors").read_bytes()
    candidate = (prepared / "inputs/direct_unprotected.safetensors").read_bytes()
    assert len(source) == len(candidate) == 9988
    assert sha(source) == "94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0"
    assert sha(candidate) == "c62fbeb499eac5cee1b5a85c39ae7ef11ebc330a3777777672d9498f61857fda"
    h = 8 + struct.unpack_from("<Q", source)[0]
    assert h == 472 and source[:h] == candidate[:h]
    a, b = source[h:], candidate[h:]
    assert len(a) == len(b) == 9516
    records = []
    for i in range(len(a) // 4):
        before = struct.unpack_from("<I", a, 4*i)[0]
        after = struct.unpack_from("<I", b, 4*i)[0]
        if before != after:
            assert ((before >> 23) & 255) != 255
            assert ((after >> 23) & 255) != 255
            records.append((i, before, after))
    assert len(records) == 769
    forward_records = b"".join(struct.pack("<QII", *r) for r in records)
    inverse_records = b"".join(struct.pack("<QII", i, y, x) for i, x, y in records)
    packet = (prepared / "inputs/forward.packet.bin").read_bytes()
    head = struct.unpack_from("<8Q", packet)
    assert head == (int.from_bytes(b"HF32SC01", "little"), 1, 2379, 769, 0, 2379, 0, 0)
    assert packet[64:96] == bytes.fromhex(sha(source))
    assert packet[96:128] == bytes.fromhex(sha(candidate))
    assert packet[128:] == forward_records + a
    assert (prepared / "inputs/record_table.bin").read_bytes() == forward_records
    assert (prepared / "inputs/forward.expected.bin").read_bytes() == b + inverse_records
    apply = (event / "worker/apply.actual.bin").read_bytes()
    inverse_packet = (event / "worker/inverse.packet.bin").read_bytes()
    undo = (event / "worker/undo.actual.bin").read_bytes()
    assert apply == b + inverse_records
    inverse_header = list(head)
    inverse_header[6] = 1
    assert inverse_packet == struct.pack("<8Q", *inverse_header) + packet[64:128] + apply[len(b):] + apply[:len(b)]
    assert undo == a + forward_records
    applied = (event / "worker/applied.safetensors").read_bytes()
    restored = (event / "worker/restored.safetensors").read_bytes()
    assert applied == candidate == source[:h] + apply[:len(b)]
    assert restored == source == source[:h] + undo[:len(a)]
    owner, worker = load(event / "OWNER_TERMINAL.json"), load(event / "worker/RESULT.json")
    assert owner["passed"] and owner["exit_code"] == 0
    assert owner["identity_recheck_error"] is None
    assert worker["status"] == "COMPLETE_EXISTING_PRICE_BYTES_ONLY"
    assert worker["input_identity_recheck_error"] is None
    for operation in ("forward", "inverse"):
        x = worker["functional"][operation]
        assert x["passed"] and x["packed_u64_status"] == 0
        for key in ("actual_equals_reference_and_frozen_expected", "input_unchanged",
                    "input_canaries_intact", "output_canaries_intact", "complete_fenv_unchanged"):
            assert x[key] is True
        assert x["fenv_before_hex"] == x["fenv_after_hex"] and len(bytes.fromhex(x["fenv_before_hex"])) == 32
    expected_counts = {"native_calls_returned": 2, "reference_evaluate_calls": 2,
                       "native_ELF_loads_returned": 1, "fenv_reads": 4,
                       "compile_calls": 0, "fixture27_calls": 0, "model_forwards": 0,
                       "fit_calls": 0, "gradient_updates": 0, "quality_evaluations": 0,
                       "production_or_live_checkpoint_writes": 0}
    for key, value in expected_counts.items():
        assert owner["counts"][key] == worker["counts"][key] == value
    assert not owner["quality_admission"] and not owner["production_eligible"]
    return {"schema": "hepta.price.existing-native-F32.saved-output-review.v1",
            "status": "PASS_SAVED_BYTES_ONLY", "native_calls_in_this_review": 0,
            "model_calls_in_this_review": 0, "verified_content_files": len(names),
            "verified_content_bytes": total, "changed_words": len(records),
            "complete_container_bytes": len(source), "source_sha256": sha(source),
            "candidate_sha256": sha(candidate), "applied_sha256": sha(applied),
            "restored_sha256": sha(restored),
            "inverse_built_from_actual_native_output": True,
            "all_input_output_record_and_container_bytes_equal": True,
            "quality_admission": False, "production_eligible": False,
            "owner_terminal_sha256": sha((event/"OWNER_TERMINAL.json").read_bytes()),
            "worker_result_sha256": sha((event/"worker/RESULT.json").read_bytes())}
def main():
    p = argparse.ArgumentParser()
    p.add_argument("--prepared", required=True, type=Path)
    p.add_argument("--event", required=True, type=Path)
    p.add_argument("--output", type=Path)
    a = p.parse_args()
    result = json.dumps(verify(a.prepared, a.event), sort_keys=True, indent=2) + "\n"
    if a.output:
        with a.output.open("x") as f:
            f.write(result)
    print(result, end="")
if __name__ == "__main__":
    main()

