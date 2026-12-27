"""Demonstrate isolated checkpoint rejection and exact rollback with the HIA decision."""
import argparse
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import time

EXPECTED_PARENT = "da7e77018f55126fe75cb83b1013ac117b444314228438a1e1abde866b620e3d"
EXPECTED_CANDIDATE = "1b557abbd3826a8e280da9d60c33cc42a731413f8c9fb244335344a61b33f3c7"
EXPECTED_RECEIPT = "b9b273550a13dd06816749f1eee9c8a9dbf8ab5a965fd12d105c1747cdd8951c"
EXPECTED_ELF = "0ec33c255385152f08616d2304df9da89e7ce7ba9aae1aecccd69554ddcfee8c"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"

def atomic_publish(path, raw):
    temporary = path.with_suffix(path.suffix + ".pending")
    with temporary.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--quality-receipt", type=Path, required=True)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--transaction-dir", type=Path, required=True,
                        help="new isolated directory; existing directories are refused")
    args = parser.parse_args()
    PARENT, CANDIDATE, RECEIPT, ELF, TX = (args.parent, args.candidate, args.quality_receipt,
                                        args.native, args.transaction_dir)
    started, cpu = time.monotonic(), time.process_time()
    parent = PARENT.read_bytes()
    candidate = CANDIDATE.read_bytes()
    evidence_raw = RECEIPT.read_bytes()
    image = ELF.read_bytes()
    assert sha(parent) == EXPECTED_PARENT and sha(candidate) == EXPECTED_CANDIDATE
    assert sha(evidence_raw) == EXPECTED_RECEIPT and sha(image) == EXPECTED_ELF
    assert parent[:2] == candidate[:2] == b"\x1f\x8b"
    evidence = json.loads(evidence_raw)
    matches = [row for row in evidence["observations"] if
               (row["law"], row["candidate"], row["parent"], row["cohort"]) ==
               ("learned", "direct", "e6", "pooled")]
    assert len(matches) == 1
    observation = matches[0]
    assert observation["candidate_sha256"] == EXPECTED_CANDIDATE
    assert observation["parent_sha256"] == EXPECTED_PARENT
    arguments = [int(word, 16) for word in observation["arguments_hex"]]
    assert len(arguments) == 6 and arguments[-1] == 2
    assert all(0 <= word < (1 << 64) for word in arguments)
    TX.mkdir(exist_ok=False)
    active = TX / "ACTIVE.private.json.gz"
    journal = TX / "JOURNAL.private.jsonl"
    def record(stage, **fields):
        entry = {"stage": stage, "observed_unix_ns": time.time_ns(), **fields}
        with journal.open("ab") as stream:
            stream.write(canonical(entry))
            stream.flush()
            os.fsync(stream.fileno())
    atomic_publish(TX / "PARENT_SNAPSHOT.private.json.gz", parent)
    atomic_publish(TX / "CANDIDATE_SNAPSHOT.private.json.gz", candidate)
    atomic_publish(active, parent)
    assert active.read_bytes() == parent
    record("prepared", active_sha256=sha(active.read_bytes()),
           expected_parent_sha256=EXPECTED_PARENT, candidate_sha256=EXPECTED_CANDIDATE)
    fd = os.memfd_create("hia-rollback-quality-decision", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    offset = 0
    while offset < len(image):
        offset += os.write(fd, image[offset:])
    seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
    assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) == seals
    library = ctypes.CDLL(f"/proc/self/fd/{fd}")
    gate = library.wsp_quality_gate
    gate.argtypes = [ctypes.c_uint64] * 6
    gate.restype = ctypes.c_uint64
    rolled_back = False
    try:
        assert sha(active.read_bytes()) == EXPECTED_PARENT
        atomic_publish(active, candidate)
        assert active.read_bytes() == candidate
        record("candidate_applied_in_isolated_slot", active_sha256=sha(active.read_bytes()))
        before = time.perf_counter_ns()
        decision = int(gate(*arguments))
        call_ns = time.perf_counter_ns() - before
        record("native_quality_decision", native_reject_mask=decision,
               arguments_hex=observation["arguments_hex"], native_elf_sha256=EXPECTED_ELF,
               input_receipt_sha256=EXPECTED_RECEIPT)
        assert decision == observation["native_reject_mask"] == 30
        if decision != 0:
            atomic_publish(active, parent)
            assert active.read_bytes() == parent
            rolled_back = True
            record("rejected_and_rolled_back", active_sha256=sha(active.read_bytes()))
        else:
            raise AssertionError("this actual failed-quality fixture must reject")
    finally:
        if active.read_bytes() != parent:
            atomic_publish(active, parent)
            record("exception_restore", active_sha256=sha(active.read_bytes()))
        os.close(fd)
    assert rolled_back and active.read_bytes() == parent
    assert sha(PARENT.read_bytes()) == EXPECTED_PARENT
    assert sha(CANDIDATE.read_bytes()) == EXPECTED_CANDIDATE
    assert sha(RECEIPT.read_bytes()) == EXPECTED_RECEIPT
    assert sha(ELF.read_bytes()) == EXPECTED_ELF
    public = {
        "schema": "hepta.wsp.actual-checkpoint-rollback-audit.v1",
        "passed": True, "transaction_status": "rejected_and_rolled_back",
        "parent_sha256": EXPECTED_PARENT, "candidate_sha256": EXPECTED_CANDIDATE,
        "applied_sha256": EXPECTED_CANDIDATE, "restored_sha256": sha(active.read_bytes()),
        "restored_bytes_equal_parent": True, "parent_bytes": len(parent),
        "candidate_bytes": len(candidate), "source_checkpoints_unchanged": True,
        "native_decision_executed": True, "native_reject_mask": decision,
        "native_elf_sha256": EXPECTED_ELF, "quality_receipt_sha256": EXPECTED_RECEIPT,
        "quality_row": {"law": "learned", "candidate": "direct", "parent": "e6", "cohort": "pooled"},
        "native_arguments_hex": observation["arguments_hex"],
        "automatic_rollback_trigger": "observed nonzero native reject mask",
        "transaction_implementation": "host atomic file publication, fsync and exact-byte restore in a new isolated research slot",
        "decision_implementation": "pinned HIA direct x86-64 shared object via scalar ABI",
        "native_weight_patch_or_inverse_claim": False,
        "native_weight_patch_not_used_reason": "existing native weight artifact patch/restore contract accepts safetensors; these exact research checkpoints are gzip JSON",
        "process_crash_recovery_proved": False, "exception_rollback_path_exercised": False,
        "external_statistical_validity_verified": False,
        "production_checkpoint_writes": 0, "production_adoption": False,
        "research_slot_writes": 3, "model_inference_or_training_calls": 0,
        "invocation_source_sha256": sha(Path(__file__).read_bytes()),
        "journal_sha256": sha(journal.read_bytes()), "call_wall_ns_including_ctypes": call_ns,
        "cpu_seconds": time.process_time() - cpu, "wall_seconds": time.monotonic() - started
    }
    private = {**public, "isolated_active_path": str(active), "journal_path": str(journal),
               "source_parent_path": str(PARENT), "source_candidate_path": str(CANDIDATE)}
    public_path = TX / "ROLLBACK_AUDIT.json"
    private_path = TX / "ROLLBACK_AUDIT.private.json"
    public_path.write_bytes(canonical(public))
    private_path.write_bytes(canonical(private))
    print(json.dumps({"public_path": str(public_path), "public_sha256": sha(public_path.read_bytes()),
                      "private_path": str(private_path), "private_sha256": sha(private_path.read_bytes()),
                      "restored_sha256": public["restored_sha256"], "native_reject_mask": decision,
                      "passed": True, "invocation_source_sha256": public["invocation_source_sha256"]}, sort_keys=True))

if __name__ == "__main__":
    main()
