"""HIA transport of complete, source-bound HCSNQ001 exports.

Inputs come from two distinct training runs. No quality improvement is
attributed to this transport. Metadata extraction and file I/O remain host work.
"""
from pathlib import Path
import argparse
import hashlib
import json
import math
import struct
import sys
import time

HERE = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture-dir", type=Path, required=True)
    parser.add_argument("--private-out", type=Path, required=True)
    parser.add_argument("--report", type=Path, default=HERE / "RESULTS.json")
    args = parser.parse_args()
    start = time.perf_counter()
    protocol_bytes = (HERE / "PROTOCOL_FROZEN.json").read_bytes()
    protocol = json.loads(protocol_bytes)
    private = args.private_out.resolve()
    if private.exists() or private.is_relative_to(HERE.parents[1]) or args.report.exists():
        raise ValueError("create-only outputs; full artifacts must remain outside this repository")
    base_path = args.fixture_dir / protocol["base_file"]
    target_path = args.fixture_dir / protocol["target_file"]
    base_file, target_file = base_path.read_bytes(), target_path.read_bytes()
    if sha(base_file) != protocol["base_sha256"] or sha(target_file) != protocol["target_sha256"]:
        raise ValueError("source model identity mismatch")
    offset = protocol["header_bytes"]
    if len(base_file) != protocol["total_bytes"] or len(target_file) != len(base_file):
        raise ValueError("complete model extent mismatch")
    header = base_file[:offset]
    if header != target_file[:offset] or sha(header) != protocol["header_sha256"]:
        raise ValueError("metadata is not identical")
    if not base_file.startswith(b"HCSNQ001"):
        raise ValueError("wrong native model magic")
    base, target = base_file[offset:], target_file[offset:]
    count = protocol["payload_words"]
    if len(base) != 8 * count:
        raise ValueError("wrong payload extent")
    if not all(math.isfinite(x) for blob in (base, target) for (x,) in struct.iter_unpack("<d", blob)):
        raise ValueError("nonfinite source payload")
    native_dir = HERE.with_name("wsp18_native_word_patch")
    qualification = json.loads((native_dir / "evidence/qualification.json").read_bytes())
    if qualification["status"] != "pass" or qualification["native_image_sha256"] != protocol["native_image_sha256"]:
        raise ValueError("native qualification identity mismatch")
    for name, digest in qualification["source_sha256"].items():
        if sha((native_dir / name).read_bytes()) != digest:
            raise ValueError("qualified source changed")
    sys.path.insert(0, str(native_dir))
    from qualify import NativePatch, patch, unpack_words
    engine = NativePatch(native_dir / "target/r1")
    if engine.receipt["build"]["artifact_sha256"] != protocol["native_image_sha256"]:
        raise ValueError("loaded image is not the frozen qualified artifact")
    # The file payload starts at unaligned byte 198; use a separately allocated
    # buffer instead of aliasing that byte offset through a native word pointer.
    old, new = unpack_words(base), unpack_words(target)
    records = [(i, x, y) for i, (x, y) in enumerate(zip(old, new)) if x != y]
    if len(records) != protocol["changed_words_expected"]:
        raise ValueError("changed-word support differs")
    forward = patch(records)
    candidate_payload = engine.apply(base, forward)
    candidate_file = header + candidate_payload
    if candidate_payload != target or candidate_file != target_file:
        raise ArithmeticError("complete native candidate does not match target bytes")
    inverse = patch([(i, y, x) for i, x, y in records])
    returned_payload = engine.apply(candidate_payload, inverse)
    returned_file = header + returned_payload
    if returned_payload != base or returned_file != base_file:
        raise ArithmeticError("complete inverse did not restore the source model")
    blocks = []
    for block in protocol["blocks"]:
        first = (block["offset"] - offset) // 8
        last = first + block["count"]
        blocks.append(dict(**block, changed_words=sum(old[i] != new[i] for i in range(first, last))))
    if base_path.read_bytes() != base_file or target_path.read_bytes() != target_file:
        raise ArithmeticError("source model file changed")
    private.mkdir(parents=True, exist_ok=False)
    for name, data in (("native_candidate.hcsnq", candidate_file),
                       ("native_restored.hcsnq", returned_file),
                       ("forward.bin", forward), ("inverse.bin", inverse)):
        with (private / name).open("xb") as f:
            f.write(data)
    result = dict(schema="wsp23-complete-qvi-native-transport-result-v1", status="pass",
        protocol_sha256=sha(protocol_bytes), script_sha256=sha(Path(__file__).read_bytes()),
        native_image_sha256=protocol["native_image_sha256"], successful_native_calls=2,
        total_file_bytes=len(base_file), unchanged_header_bytes=offset, payload_bytes=len(base),
        payload_words=count, changed_words=len(records), blocks=blocks,
        base_complete_sha256=sha(base_file), expected_target_complete_sha256=sha(target_file),
        native_candidate_complete_sha256=sha(candidate_file), restored_complete_sha256=sha(returned_file),
        header_sha256=sha(header), forward_patch_sha256=sha(forward), inverse_patch_sha256=sha(inverse),
        whole_target_file_equal=True, whole_source_file_restored=True, source_files_unchanged=True,
        host_responsibilities="Source/schema/identity binding, payload extraction, header preservation and persistence",
        hia_responsibilities="All record validation, payload copy, exact word writes and inverse",
        two_distinct_preexisting_training_runs=True, quality_delta_attributed_to_transport=False,
        native_full_network_forward=False, production_adoption=False, wall_seconds=time.perf_counter()-start)
    with args.report.open("x") as f:
        json.dump(result, f, indent=2, sort_keys=True); f.write("\n")
    print(json.dumps(dict(status=result["status"], changed_words=len(records),
        complete_native_sha256=sha(candidate_file), all_source_bytes_restored=returned_file == base_file)))


if __name__ == "__main__":
    main()
