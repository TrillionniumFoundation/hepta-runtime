"""Portable finite real-native regression; explicit paths, no external caller audit."""
import argparse
from contextlib import contextmanager
import copy
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import platform
import stat
import struct
import sys
import time
import traceback
from unittest.mock import patch


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def dump(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n")


def expect(kind, function):
    try:
        function()
    except kind as error:
        return error
    raise AssertionError("expected " + kind.__name__)


def fixture(path, count=2, data=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = data if data is not None else b"\0" * (count * 4)
    header = {"w": {"dtype": "F32", "shape": [count], "data_offsets": [0, len(data)]},
              "keep": {"dtype": "F32", "shape": [1], "data_offsets": [len(data), len(data) + 4]},
              "__metadata__": {"scope": "synthetic inactive publication regression"}}
    encoded = json.dumps(header, separators=(",", ":")).encode()
    raw = struct.pack("<Q", len(encoded)) + encoded + data + struct.pack("<f", 7.0)
    path.write_bytes(raw)
    return raw


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--publisher", type=Path, required=True)
    parser.add_argument("--history", type=Path, required=True)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--run", type=Path, required=True)
    args = parser.parse_args()
    for key in ("publisher", "history", "native", "compiler", "run"):
        setattr(args, key, getattr(args, key).expanduser().resolve())
    sys.path.insert(0, str(args.native))
    publisher_spec = importlib.util.spec_from_file_location("qualified_weight_artifact", args.publisher)
    a = importlib.util.module_from_spec(publisher_spec)
    sys.modules[publisher_spec.name] = a
    publisher_spec.loader.exec_module(a)
    from native_f32_chunks import NativeF32Chunks, NativeRefusal
    from native_chunks import NativeF64Chunks
    if digest(args.history) != "18cd3bbbb1ebb971cc26fa1968b0ecf465097c6f0493dd074aa0d8d0b7717ce7":
        raise ValueError("historical v1 publisher source differs from the reproduced identity")
    spec = importlib.util.spec_from_file_location("artifact_v1_history", args.history)
    old = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    args.run.mkdir(parents=True, exist_ok=False)
    pinned = [Path(__file__), Path(a.__file__), Path(old.__file__)] + [
        args.native / name for name in ("native_f32_chunks.py", "native_chunks.py", "runtime_identity.py",
                                      "RUNTIME_DEPENDENCIES.v2.json",
                                      "build_f32_v2/wsp_f32_replace_chunk_v1.so",
                                      "build_v1/wsp_f64_replace_chunk_v1.so")]
    protocol = {"schema": "hepta.wsp.artifact-publication-regression.portable-r2", "argv": sys.argv,
                "source_sha256": {str(p): digest(p) for p in pinned},
                "python": sys.version, "platform": platform.platform(), "compiler_root": str(args.compiler),
                "expected_native_calls": {"F32": 11, "F64": 1, "total": 12},
                "scope": "synthetic inactive artifacts and deterministic fault injection; no model fit or GPU",
                "environment_closure": False, "production_cas": False}
    dump(args.run / "PROTOCOL.json", protocol)
    checks, ledger = [], []
    started = time.monotonic()

    @contextmanager
    def observed(native, label, dtype="F32"):
        offset = len(native.receipts)
        try:
            yield
        finally:
            ledger.extend({"case": label, "dtype": dtype, "receipt": copy.deepcopy(row)}
                          for row in native.receipts[offset:])

    def test(name, action):
        detail = action()
        checks.append({"case": name, "status": "PASS", "detail": detail})
        print(name + ": PASS", flush=True)

    def paths(label, count=2, data=None):
        source = args.run / label / "source.safetensors"
        before = fixture(source, count, data)
        return source, before, source.parent / "published"

    def call(native, source, before, output, replacement):
        return a.publish_inactive_f32(source, a.sha(before), "w", replacement, native, output)

    def uncertain_details(error, output, stage):
        recovery = error.recovery
        assert error.stage == stage and recovery["safe_to_assume_unpublished"] is False
        destination = Path(error.path)
        assert destination.is_file() and digest(destination) == error.candidate_sha256
        assert Path(recovery["intent_path"]).is_file() and Path(recovery["pending_path"]).is_file()
        assert Path(recovery["recovery_path"]).is_file()
        assert json.loads(Path(recovery["recovery_path"]).read_text())["stage"] == stage
        assert not list(output.glob("*.receipt.json"))
        return recovery

    result = {"status": "RUNNING", "protocol_sha256": digest(args.run / "PROTOCOL.json")}
    try:
        with NativeF32Chunks(args.compiler) as f32, NativeF64Chunks(args.compiler) as f64:
            def wrong64():
                source, before, output = paths("wrong_f64")
                replacement = struct.pack("<II", 0x7f800000, 0)
                historical = source.parent / "v1_published_nonfinite"
                with observed(f64, "v1_wrong_f64_accepted", "F64"):
                    prior = old.publish_inactive_f32(source, a.sha(before), "w", replacement, f64, historical)
                lo = old.f32_layout(before)["w"]["begin"]
                assert math.isinf(struct.unpack("<f", Path(prior["path"]).read_bytes()[lo:lo + 4])[0])
                count = len(f64.receipts)
                error = expect(TypeError, lambda: call(f64, source, before, output, replacement))
                assert len(f64.receipts) == count and not output.exists()
                return {"v1_published_f32_positive_infinity": True, "v1_receipt": prior,
                        "v2_exception": str(error), "v2_native_calls": 0, "v2_output_absent": True}
            test("wrong_f64_rejected_before_write", wrong64)

            def nonfinite():
                source, before, output = paths("nonfinite")
                replacement = struct.pack("<II", 0x7f800000, 0)
                count = len(f32.receipts)
                error = expect(ValueError, lambda: call(f32, source, before, output, replacement))
                assert len(f32.receipts) == count and not output.exists()
                with observed(f32, "native_f32_nonfinite"):
                    refusal = expect(NativeRefusal, lambda: f32.replace_tensor(b"\0" * 8, b"\0" * 8, replacement))
                assert refusal.receipt["abi_status"] == 0 and refusal.receipt["core_status"] == 6
                return {"publisher_exception": str(error), "publisher_native_calls": 0, "native_refusal": refusal.receipt}
            test("f32_nonfinite_rejected_host_and_native", nonfinite)

            def late_old():
                source, before, output = paths("late_old_word", 16386)
                original = f32.replace_tensor
                def mismatched(source_words, expected, replacement):
                    wrong = expected[:-4] + struct.pack("<f", 1.0)
                    return original(source_words, wrong, replacement)
                with patch.object(f32, "replace_tensor", mismatched), observed(f32, "late_old_word"):
                    refusal = expect(NativeRefusal, lambda: call(f32, source, before, output, b"\0" * (16386 * 4)))
                assert refusal.receipt["core_status"] == 4 and refusal.receipt["start_word"] == 16384
                assert not output.exists()
                return {"first_chunk_succeeded": f32.receipts[-2]["core_status"] == 1,
                        "late_refusal": refusal.receipt, "output_absent": True}
            test("native_late_old_word_refusal_no_publish", late_old)

            def success():
                source, before, output = paths("success", 16386)
                replacement = struct.pack("<f", 0.125) * 16386
                with observed(f32, "success"):
                    receipt = call(f32, source, before, output, replacement)
                raw = Path(receipt["path"]).read_bytes()
                spec = a.f32_layout(before)["w"]
                assert raw == before[:spec["begin"]] + replacement + before[spec["end"]:]
                assert len(receipt["native_receipts"]) == 2 and receipt["native_receipts_cover_tensor"]
                for field in ("path", "intent_path", "pending_path", "receipt_path"):
                    assert Path(receipt[field]).is_file()
                assert receipt["source_identity_scope"] == "equal_at_recorded_checkpoints_only"
                assert not receipt["production_cas"] and source.read_bytes() == before
                return receipt
            test("real_f32_multiblock_success", success)

            def empty():
                source, before, output = paths("empty", 0)
                with observed(f32, "empty"):
                    receipt = call(f32, source, before, output, b"")
                assert len(receipt["native_receipts"]) == 1
                assert receipt["native_receipts"][0]["word_count"] == 0
                return receipt
            test("empty_tensor_has_native_receipt", empty)

            def missing():
                source, before, output = paths("missing_receipt", 16386)
                original, captured = f32.replace_tensor, []
                def discard(*values):
                    start = len(f32.receipts)
                    result = original(*values)
                    captured.extend(copy.deepcopy(f32.receipts[start:]))
                    del f32.receipts[start:]
                    return result
                with patch.object(f32, "replace_tensor", discard):
                    error = expect(ValueError, lambda: call(f32, source, before, output, b"\0" * (16386 * 4)))
                ledger.extend({"case": "missing_receipt", "dtype": "F32", "receipt": row} for row in captured)
                assert len(captured) == 2 and not output.exists()
                return {"exception": str(error), "actual_successful_native_calls": len(captured), "output_absent": True}
            test("missing_native_receipts_prevent_publish", missing)

            def fsync_failure():
                source, before, output = paths("fsync_failure")
                original, fired = a._sync_directory, []
                def fail_after_link(path):
                    if not fired and list(Path(path).glob("*.safetensors")):
                        fired.append(True)
                        raise OSError("injected candidate directory fsync failure")
                    return original(path)
                with patch.object(a, "_sync_directory", fail_after_link), observed(f32, "fsync_failure"):
                    error = expect(a.PublicationUncertainError,
                                   lambda: call(f32, source, before, output, struct.pack("<ff", 1.0, 2.0)))
                assert fired
                return uncertain_details(error, output, "candidate_directory_fsync")
            test("post_link_directory_fsync_is_uncertain", fsync_failure)

            def changed_after_link():
                source, before, output = paths("source_changed")
                original, counter = a._source_check, []
                def change_before_third(path, expected, stamp=None):
                    counter.append(True)
                    if len(counter) == 3:
                        spec = a.f32_layout(before)["w"]
                        source.write_bytes(before[:spec["begin"]] + struct.pack("<ff", 9.0, 8.0) + before[spec["end"]:])
                    return original(path, expected, stamp)
                with patch.object(a, "_source_check", change_before_third), observed(f32, "source_changed"):
                    error = expect(a.PublicationUncertainError,
                                   lambda: call(f32, source, before, output, struct.pack("<ff", 1.0, 2.0)))
                assert len(counter) == 3 and a.sha(source.read_bytes()) != a.sha(before)
                return uncertain_details(error, output, "postpublication_source_check")
            test("post_link_source_change_is_uncertain", changed_after_link)

            def old_fsync():
                source, before, output = paths("v1_fsync_failure")
                original = os.fsync
                def fail_directory(fd):
                    if stat.S_ISDIR(os.fstat(fd).st_mode):
                        raise OSError("injected v1 directory fsync failure")
                    return original(fd)
                with patch.object(os, "fsync", fail_directory), observed(f32, "v1_fsync_failure"):
                    error = expect(OSError, lambda: old.publish_inactive_f32(
                        source, a.sha(before), "w", struct.pack("<ff", 1.0, 2.0), f32, output))
                destinations = list(output.glob("*.safetensors"))
                assert len(destinations) == 1 and not list(output.glob("*.pending")) and not list(output.glob("*.intent.json"))
                return {"exception": str(error), "candidate_remains": str(destinations[0]),
                        "candidate_sha256": digest(destinations[0]), "pending_absent": True, "intent_absent": True}
            test("historical_v1_post_link_failure_reproduced", old_fsync)

            def stale():
                source, before, output = paths("stale")
                count = len(f32.receipts)
                error = expect(a.FileChangedError, lambda: a.publish_inactive_f32(
                    source, "0" * 64, "w", b"\0" * 8, f32, output))
                assert not output.exists() and len(f32.receipts) == count
                return {"exception": str(error), "native_calls": 0, "output_absent": True}
            test("stale_source_digest_rejected_before_write", stale)

            def sparse():
                source, before, output = paths("sparse")
                with source.open("r+b") as handle:
                    handle.truncate(a.MAX_ARTIFACT_BYTES + 1)
                inode, count, original = source.stat().st_ino, [], os.read
                def counting(fd, size):
                    if os.fstat(fd).st_ino == inode:
                        count.append(size)
                    return original(fd, size)
                with patch.object(os, "read", counting):
                    error = expect(ValueError, lambda: call(f32, source, before, output, b"\0" * 8))
                assert not count and not output.exists()
                return {"exception": str(error), "file_size": source.stat().st_size,
                        "source_body_read_calls": 0, "source_body_bytes": 0}
            test("oversized_sparse_rejected_before_body_read", sparse)

        def during_read():
            source, before, output = paths("read_change")
            original, count = os.read, []
            def changing(fd, size):
                raw = original(fd, size)
                count.append(len(raw))
                if len(count) == 1:
                    source.write_bytes(before[:-1] + bytes([before[-1] ^ 1]))
                return raw
            with patch.object(os, "read", changing):
                error = expect(a.FileChangedError, lambda: a._bounded_read(source))
            assert sum(count) <= a.MAX_ARTIFACT_BYTES + 1
            return {"exception": str(error), "read_bytes": sum(count)}
        test("mutation_during_bounded_read_detected", during_read)

        def growing_read():
            source, before, output = paths("read_growth")
            original, count = os.read, []
            def growing(fd, size):
                raw = original(fd, size)
                count.append(len(raw))
                if len(count) == 1:
                    with source.open("r+b") as handle:
                        handle.truncate(a.MAX_ARTIFACT_BYTES + 4096)
                return raw
            with patch.object(os, "read", growing):
                error = expect(a.FileChangedError, lambda: a._bounded_read(source))
            assert sum(count) == a.MAX_ARTIFACT_BYTES + 1
            return {"exception": str(error), "read_bytes": sum(count), "limit_plus_one": a.MAX_ARTIFACT_BYTES + 1}
        test("growth_read_hard_cap_max_plus_one", growing_read)

        def nonregular():
            directory = args.run / "directory_source"
            directory.mkdir()
            error = expect(ValueError, lambda: a._bounded_read(directory))
            symlink = args.run / "symlink_source"
            symlink.symlink_to(args.run / "success/source.safetensors")
            link_error = expect(OSError, lambda: a._bounded_read(symlink))
            return {"directory_exception": str(error), "symlink_exception": str(link_error)}
        test("nonregular_and_symlink_source_rejected", nonregular)

        counts = {dtype: sum(row["dtype"] == dtype for row in ledger) for dtype in ("F32", "F64")}
        counts["total"] = len(ledger)
        assert counts == protocol["expected_native_calls"], counts
        result.update(status="PASS", native_calls=counts,
                      caller_source_audit={"performed": False,
                          "scope": "standalone publisher qualification; external callers not loaded"})
    except BaseException as error:
        result.update(status="FAIL", error_type=type(error).__name__, error=str(error),
                      traceback=traceback.format_exc())
        raise
    finally:
        result.update(checks=checks, native_call_ledger=ledger, elapsed_seconds=time.monotonic() - started)
        dump(args.run / "RESULT.json", result)
        print(json.dumps({"status": result["status"], "checks": len(checks),
                          "native_calls": len(ledger), "result": str(args.run / "RESULT.json")}), flush=True)


if __name__ == "__main__":
    main()
