# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Mandatory full readback of the pure input component's complete HIFRCP01 frames."""
from pathlib import Path
import hashlib, json, os, stat, struct, sys, time, traceback

CAPTURE_SHA = "df7690907406dd68c79416adbe4da708c9fadb968963ef1a935b1295e683040b"
SHA = lambda b: hashlib.sha256(b).hexdigest()
def identity(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns]
def main():
    assert len(sys.argv) == 4
    P, N, O = (Path(x).resolve() for x in sys.argv[1:])
    O.mkdir(mode=0o700, exist_ok=False)
    started = time.monotonic()
    helper = (P / "hia_full_frame_capture.py").read_bytes()
    assert SHA(helper) == CAPTURE_SHA
    namespace = {"__name__": "_pure_input_frame_readback", "__file__": str(P / "hia_full_frame_capture.py")}
    exec(compile(helper, namespace["__file__"], "exec"), namespace)
    source_before = (P / "hia_full_frame_capture.py").stat()
    terminal_bytes = (N / "terminal.json").read_bytes()
    terminal = json.loads(terminal_bytes)
    plan = json.loads((P / "plan.json").read_bytes())
    assert terminal["state"] in ("PASS_OBSERVATIONS_PENDING_COMPLETE_READBACK", "FAIL")
    assert terminal["cases"] == 902
    if terminal["state"] != "FAIL":
        assert terminal["observations"] == 902 + len(plan["extra_lanes"])
        assert terminal["controls"] == 87 and terminal["all_frozen_inputs_unchanged"] is True
    capture = N / "full-frame-preimages.bin"
    before = os.lstat(capture)
    assert stat.S_ISREG(before.st_mode)
    receipt = terminal["frame_capture"]
    assert receipt["closed"] is True and receipt["original_frame_readback_required"] is True
    assert receipt["writes"] == terminal["calls"] * 6 and receipt["max_span"] > 0
    encoded = hashlib.sha256()
    old_stream = hashlib.sha256()
    span_digests = [hashlib.sha256() for unused in range(5)]
    span_lengths = [0] * 5
    frames = logical = 0
    fd = os.open(capture, os.O_RDONLY | os.O_NOFOLLOW)
    result = {}
    try:
        assert identity(os.fstat(fd)) == identity(before)
        with os.fdopen(fd, "rb", closefd=False) as stream:
            for piece in iter(lambda: stream.read(1 << 20), b""):
                encoded.update(piece)
            assert before.st_size == receipt["encoded_bytes"] + 56
            stream.seek(-56, os.SEEK_END)
            footer = stream.read(56)
            assert struct.unpack("<B7xQQ", footer[:24]) == (255, receipt["logical_bytes"], receipt["writes"])
            assert footer[24:].hex() == receipt["encoded_sha256"]
            stream.seek(0)
            with (O / "original-frame-records.jsonl").open("xb") as records:
                for parts in namespace["original_frames"](stream, receipt["max_span"]):
                    assert len(parts) == 5
                    head, meta_bytes, wire, output, after = parts
                    meta = json.loads(meta_bytes)
                    assert meta["number"] == frames
                    assert set(meta) == {"number", "tag", "result", "work_before_sha256"}
                    assert len(meta["work_before_sha256"]) == 64
                    assert struct.unpack("<5Q", head) == (len(meta_bytes), len(wire), len(output), len(after), 0)
                    record = {"number": frames, "tag": meta["tag"], "result": meta["result"],
                              "work_before_sha256": meta["work_before_sha256"],
                              "wire_bytes": len(wire), "wire_sha256": SHA(wire),
                              "output_bytes": len(output), "output_sha256": SHA(output),
                              "work_after_bytes": len(after), "work_after_sha256": SHA(after)}
                    records.write((json.dumps(record, sort_keys=True) + "\n").encode())
                    for role, part in enumerate(parts):
                        old_stream.update(part)
                        span_digests[role].update(part)
                        span_lengths[role] += len(part)
                        logical += len(part)
                    frames += 1
        assert identity(os.fstat(fd)) == identity(before)
        assert identity(os.lstat(capture)) == identity(before)
        assert frames == terminal["calls"], (frames, terminal["calls"])
        assert (N / "terminal.json").read_bytes() == terminal_bytes
        assert (P / "hia_full_frame_capture.py").read_bytes() == helper
        assert identity((P / "hia_full_frame_capture.py").stat()) == identity(source_before)
        result = {"state": "PASS_COMPLETE_READBACK", "frames": frames,
                  "complete_original_log_bytes": logical,
                  "complete_original_log_sha256": old_stream.hexdigest(),
                  "full_capture_bytes": before.st_size, "full_capture_sha256": encoded.hexdigest(),
                  "full_capture_identity": identity(before),
                  "roles": [{"role": role, "bytes": span_lengths[role], "sha256": span_digests[role].hexdigest()}
                            for role in range(5)],
                  "all_before_preimages_hashed_after_execution": True,
                  "all_after_bytes_reconstructed": True, "all_original_frames_reconstructed": True,
                  "lossless_complete_originals_retained": str(capture),
                  "helper_bytes_sha256": CAPTURE_SHA, "elapsed": time.monotonic() - started,
                  "native_hia_qualified": False, "public_worker_qualified": False,
                  "whole_runtime_qualified": False}
    except BaseException:
        result = {"state": "FAIL", "frames": frames, "elapsed": time.monotonic() - started,
                  "traceback": traceback.format_exc(), "native_hia_qualified": False,
                  "public_worker_qualified": False, "whole_runtime_qualified": False}
        raise
    finally:
        os.close(fd)
        (O / "terminal.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
        print(json.dumps(result), flush=True)

if __name__ == "__main__":
    main()
