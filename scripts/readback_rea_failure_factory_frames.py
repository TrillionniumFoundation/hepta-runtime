# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Mandatory full readback of the Failure factory component's complete HIFRCP01 frames."""
from pathlib import Path
import hashlib, json, os, stat, struct, sys, time, traceback
from concurrent.futures import ThreadPoolExecutor

CAPTURE_SHA = "df7690907406dd68c79416adbe4da708c9fadb968963ef1a935b1295e683040b"
SHA = lambda b: hashlib.sha256(b).hexdigest()
def identity(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns]


class OrderedFrameHashes:
    """Two independent ordered SHA streams over the same immutable whole frames."""
    def __init__(self, whole, roles):
        from collections import deque
        self.whole = whole
        self.roles = roles
        self.whole_queue = deque()
        self.role_queue = deque()
        self.whole_worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="frame-whole")
        self.role_worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="frame-roles")
        self.closed = False

    def _whole(self, parts):
        for part in parts:
            self.whole.update(part)

    def _roles(self, parts):
        for digest, part in zip(self.roles, parts):
            digest.update(part)

    def write(self, parts):
        assert not self.closed and len(parts) == 5 and all(type(p) is bytes for p in parts)
        self.whole_queue.append(self.whole_worker.submit(self._whole, parts))
        self.role_queue.append(self.role_worker.submit(self._roles, parts))
        if len(self.whole_queue) >= 4:
            self.whole_queue.popleft().result()
        if len(self.role_queue) >= 4:
            self.role_queue.popleft().result()

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            for future in self.whole_queue:
                future.result()
            for future in self.role_queue:
                future.result()
        finally:
            try:
                self.whole_worker.shutdown(wait=True)
            finally:
                self.role_worker.shutdown(wait=True)

def make_cached_frames(helper_text, namespace, preimage_pool):
    """Reuse only fully reconstructed immutable bytes and their complete SHA256."""
    import ast
    syntax = ast.parse(helper_text)
    originals = {n.name: ast.get_source_segment(helper_text, n) for n in syntax.body
                 if isinstance(n, ast.FunctionDef) and n.name in ("captured_writes", "original_frames")}
    assert set(originals) == {"captured_writes", "original_frames"}
    rewrites = {
        "captured_writes": [
            ("def captured_writes(", "def cached_captured_writes("),
            ("previous={};writes=0;logical=0", "previous={};hashes={};writes=0;logical=0"),
            ("key=(role,size);old=previous.get(key);value=bytearray(size if old is None else old);offsets=set()",
             "key=(role,size);old=previous.get(key);value=None if patches==0 and old is not None else bytearray(size if old is None else old);offsets=set()"),
            ("data=bytes(value);previous[key]=data;logical+=size;writes+=1;yield data",
             "data=old if value is None else bytes(value)\n"
             "        if old is not None and (data is old or data==old):\n"
             "            data=old;preimage_sha=hashes[key]\n"
             "        else:\n"
             "            preimage_sha=__preimage_pool.submit(__preimage_digest,data);hashes[key]=preimage_sha\n"
             "        previous[key]=data;logical+=size;writes+=1;yield data,preimage_sha"),
        ],
        "original_frames": [
            ("def original_frames(", "def cached_original_frames("),
            ("batch=[];number=0", "batch=[];number=0;hashes=[]"),
            ("for data in captured_writes(stream,max_span):",
             "for data,preimage_sha in cached_captured_writes(stream,max_span):"),
            ("batch.append(data)", "batch.append(data);hashes.append(preimage_sha)"),
            ('record["work_before_sha256"]=hashlib.sha256(before).hexdigest()',
             'record["work_before_sha256"]=hashes[4].result()'),
            ('yield (struct.pack("<5Q",len(original_meta),len(wire),len(out),len(after),0),original_meta,wire,out,after)',
             'parts=(struct.pack("<5Q",len(original_meta),len(wire),len(out),len(after),0),original_meta,wire,out,after)\n'
             '        yield parts,(hashlib.sha256(parts[0]).hexdigest(),hashlib.sha256(parts[1]).hexdigest(),hashes[2].result(),hashes[3].result(),hashes[5].result())'),
            ("number+=1;batch=[]", "number+=1;batch=[];hashes=[]"),
        ],
    }
    changed = {}
    relations = {}
    for name, original in originals.items():
        current = original
        for before, after in rewrites[name]:
            assert current.count(before) == 1, (name, before)
            current = current.replace(before, after, 1)
        restored = current
        for before, after in reversed(rewrites[name]):
            assert restored.count(after) == 1, (name, after)
            restored = restored.replace(after, before, 1)
        assert restored == original
        changed[name] = current
        relations[name] = {"original_function_sha256": SHA(original.encode()),
                           "cached_function_sha256": SHA(current.encode()),
                           "complete_text_inverse_exact": True}
    source = "\n\n".join(changed[name] for name in ("captured_writes", "original_frames")) + "\n"
    namespace["__preimage_pool"] = preimage_pool
    namespace["__preimage_digest"] = SHA
    exec(compile(source, "<private_lossless_cached_frame_reader>", "exec"), namespace)
    return namespace["cached_original_frames"], relations

def main():
    assert len(sys.argv) == 4
    P, N, O = (Path(x).resolve() for x in sys.argv[1:])
    O.mkdir(mode=0o700, exist_ok=False)
    started = time.monotonic()
    helper = (P / "hia_full_frame_capture.py").read_bytes()
    assert SHA(helper) == CAPTURE_SHA
    namespace = {"__name__": "_failure_wire_frame_readback", "__file__": str(P / "hia_full_frame_capture.py")}
    exec(compile(helper, namespace["__file__"], "exec"), namespace)
    source_before = (P / "hia_full_frame_capture.py").stat()
    terminal_bytes = (N / "terminal.json").read_bytes()
    terminal = json.loads(terminal_bytes)
    plan = json.loads((P / "plan.json").read_bytes())
    assert terminal["state"] in ("PASS_OBSERVATIONS_PENDING_COMPLETE_READBACK", "FAIL")
    assert terminal["cases"] == 443
    if terminal["state"] != "FAIL":
        assert terminal["observations"] == 443 + len(plan["extra_lanes"])
        assert terminal["controls"] == len(plan["control_labels"]) and terminal["all_frozen_inputs_unchanged"] is True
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
    preimage_pool = stream_hashes = None
    try:
        assert identity(os.fstat(fd)) == identity(before)
        preimage_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="frame-preimages")
        cached_frames, reader_relation = make_cached_frames(helper.decode(), namespace, preimage_pool)
        stream_hashes = OrderedFrameHashes(old_stream, span_digests)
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
                for parts, part_hashes in cached_frames(stream, receipt["max_span"]):
                    assert len(parts) == 5
                    head, meta_bytes, wire, output, after = parts
                    meta = json.loads(meta_bytes)
                    assert meta["number"] == frames
                    assert set(meta) == {"number", "tag", "result", "work_before_sha256"}
                    assert len(meta["work_before_sha256"]) == 64
                    assert struct.unpack("<5Q", head) == (len(meta_bytes), len(wire), len(output), len(after), 0)
                    record = {"number": frames, "tag": meta["tag"], "result": meta["result"],
                              "work_before_sha256": meta["work_before_sha256"],
                              "wire_bytes": len(wire), "wire_sha256": part_hashes[2],
                              "output_bytes": len(output), "output_sha256": part_hashes[3],
                              "work_after_bytes": len(after), "work_after_sha256": part_hashes[4]}
                    records.write((json.dumps(record, sort_keys=True) + "\n").encode())
                    stream_hashes.write(parts)
                    for role, part in enumerate(parts):
                        span_lengths[role] += len(part)
                        logical += len(part)
                    frames += 1
        stream_hashes.close()
        preimage_pool.shutdown(wait=True)
        preimage_pool = None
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
                  "cached_reader_relation": reader_relation,
                  "all_original_and_role_stream_hashes_retained": True,
                  "hash_workers": 4, "maximum_pending_frames_per_stream": 4,
                  "native_hia_qualified": False, "public_worker_qualified": False,
                  "whole_runtime_qualified": False}
    except BaseException:
        result = {"state": "FAIL", "frames": frames, "elapsed": time.monotonic() - started,
                  "traceback": traceback.format_exc(), "native_hia_qualified": False,
                  "public_worker_qualified": False, "whole_runtime_qualified": False}
        raise
    finally:
        if stream_hashes is not None:
            stream_hashes.close()
        if preimage_pool is not None:
            preimage_pool.shutdown(wait=True)
        os.close(fd)
        (O / "terminal.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
        print(json.dumps(result), flush=True)

if __name__ == "__main__":
    main()
