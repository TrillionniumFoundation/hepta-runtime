#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the new native stage with frozen bytes, then probe entry boundaries."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build import IMAGE_HASH, MAX_FRAME, ROOT, candidate_files, components, pinned, require, sha

EVIDENCE = ROOT / "three_stage/evidence"
ARCHIVE_HASH = "bca491faef15c1588636190a3622392541ceb049119d33d71f40f91b4da8b7bf"
BOUNDARY_HASH = "493daf666e3903604f17fa7ce4dd134708d31b802b6f6fb9cb4bde0040fa8b44"
OLD = 16 << 20


def identity(data):
    return {"bytes": len(data), "sha256": sha(data)}


def references():
    """Read only the four captured artifacts needed per case, without extracting paths."""
    archive = json.loads(pinned(EVIDENCE / "ARCHIVES.json", ARCHIVE_HASH))["archives"]["cases"]
    packed = b"".join(pinned(EVIDENCE.parent / name, pin["sha256"])
                      for name, pin in sorted(archive["parts"].items()))
    require(identity(packed) == archive["identity"], "case archive drift")
    names = {"input.bin", "output.bin", "workspace.bin", "stdout.log"}
    cases = {}
    with tarfile.open(fileobj=io.BytesIO(packed), mode="r|gz") as stream:
        for item in stream:
            parts = item.name.split("/")
            if len(parts) != 3 or parts[1] != "stage1" or parts[2] not in names:
                continue
            group = cases.setdefault(parts[0], {})
            require(item.isfile() and parts[2] not in group, "unexpected case member")
            raw = stream.extractfile(item).read()
            require(identity(raw) == archive["members"][item.name], item.name)
            group[parts[2]] = raw
    require(len(cases) == 70 and all(set(c) == names for c in cases.values()), "incomplete cases")
    return cases


def observer(root, component, image_hash, probe_hash):
    probe = root / component["probe_file"]
    image = root / component["image_file"]
    pinned(probe, probe_hash)
    pinned(image, image_hash)

    def run(data, capacity, workspace, *, refusal=False):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            src, out, work, req = (directory / f for f in ("input", "output", "work", "request"))
            src.write_bytes(data)
            request = dict(format=component["format"], source=str(src), source_sha256=sha(data),
                           image=str(image), image_sha256=image_hash, capacity=capacity,
                           workspace_size=workspace, output=str(out), workspace=str(work))
            req.write_text(json.dumps(request))
            proc = subprocess.run([sys.executable, "-I", "-B", probe, req],
                                  capture_output=True, timeout=120)
            if refusal:
                require(proc.returncode != 0 and not proc.stdout and not out.exists()
                        and not work.exists() and b"assert len(source) <= (64 << 20) + 128" in proc.stderr
                        and b"AssertionError" in proc.stderr, "missing pre-entry refusal")
                return
            require(proc.returncode == 0 and not proc.stderr, proc.stderr[-500:])
            receipt = json.loads(proc.stdout)
            result, scratch = out.read_bytes(), work.read_bytes()
            require(len(result) == capacity and len(scratch) == workspace, "buffer extent")
            expected = dict(abi_status=0, readonly_source=True, source_unchanged=True,
                            inaccessible_buffer_boundary_pages=True, input_sha256=sha(data),
                            output_sha256=sha(result), workspace_sha256=sha(scratch),
                            runner_sha256=probe_hash, artifact_sha256=image_hash,
                            production_loader_admitted=False, compiler_qualification_granted=False)
            require(all(receipt.get(k) == v for k, v in expected.items()), "observation mismatch")
            return receipt["core_u32"], result, scratch
    return run


def check_corpus(stage):
    for label, ref in references().items():
        expected_code = json.loads(ref["stdout.log"])["core_u32"]
        expected_out, expected_work = ref["output.bin"], ref["workspace.bin"]
        observed = stage(ref["input.bin"], len(expected_out), len(expected_work))
        require(observed == (expected_code, expected_out, expected_work), label)


def check_frames(framer, stage):
    rows = json.loads(pinned(EVIDENCE / "boundary.json", BOUNDARY_HASH))["rows"]
    text = '{"version":3,"mappings":""}'
    cases = [(text, OLD - 128 - len(text), 256), (text, OLD - 127 - len(text), 256),
             (None, 0, 256), (text, OLD - 127 - len(text), 0)]
    require(len(rows) == len(cases), "missing original boundary observations")
    for row, (body, count, limit) in zip(rows, cases):
        body = body if body is not None else "x" * (OLD + 1)
        request = dict(text=body, expected_analysis_sha256="a" * count or None,
                       collection="summary", offset=0, limit=limit, generated_position=None)
        raw = json.dumps(request, separators=(",", ":")).encode()
        require(identity(raw) == row["raw_worker_request"], row["label"])
        total = 128 + len(body) + count
        code, framed, _ = framer(raw, total + 16, len(raw) + 528)
        require(code == 0 and framed[total:] == b"\xa5" * 16, "framer result")
        frame = framed[:total]
        require(identity(frame) == row["actual_hsrq"], "frame identity")
        code, output, work = stage(frame, 4096, 256)
        detail = row["original_request_code"]
        require(code == (1 << 16) | detail and output == b"\xa5" * 4096 and
                work[:24] == struct.pack("<8sQQ", b"HSPERR01", 1, detail), row["label"])


def check_lengths(stage):
    for bound in (OLD, MAX_FRAME):
        for n in (bound - 1, bound, bound + 1):
            header = bytearray(128)
            header[:8] = b"HSRQ0001"
            struct.pack_into("<QQ", header, 16, 1, n - 128)
            data = bytes(header) + b"x" * (n - 128)
            if n > MAX_FRAME:
                stage(data, 4096, 256, refusal=True)
                continue
            code, out, work = stage(data, 4096, 256)
            require(code >> 16 == 1 and out == b"\xa5" * 4096 and
                    work[:24] == struct.pack("<8sQQ", b"HSPERR01", 1, code & 65535),
                    f"unexpected refusal at {n}")


def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode, "run with -I -B")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    root = parser.parse_args().candidate.resolve(strict=True)
    source = candidate_files()
    for name, raw in source.items():
        pinned(root / name, sha(raw))
    f, s = components()[:2]
    framer = observer(ROOT / "worker-json", f, f["image"]["sha256"], f["probe_sha256"])
    stage = observer(root, s, IMAGE_HASH, sha(source[s["probe_file"]]))
    check_corpus(stage)
    check_frames(framer, stage)
    check_lengths(stage)
    print(json.dumps(dict(schema="hepta.runtime.indexed-entry.verification.v1", status="PASS",
                          native_stage_calls=79, native_framer_calls=4, pre_entry_refusals=1,
                          exact_corpus_cases=70, original_boundary_cases=4, synthetic_lengths=6,
                          frame_limit=MAX_FRAME, image_sha256=IMAGE_HASH, fresh_rust_calls=0,
                          production_loader_admitted=False)))


if __name__ == "__main__":
    main()
