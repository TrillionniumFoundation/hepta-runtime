"""Read-only streaming diagnostic of completed or interrupted native cold evidence.

This is an audit parser, not a qualification gate or execution authority.
It hashes every physical byte, validates archive member hashes, indexes chunks
without expanding the full journal, and decodes only node headers and receipts.
"""
from __future__ import annotations

import argparse
from array import array
from bisect import bisect_left, bisect_right
from collections import Counter, OrderedDict
from hashlib import sha256
import json
from pathlib import Path
import struct
import time

U64_MAX = (1 << 64) - 1
Q = struct.Struct("<Q")
H = struct.Struct("<8s3Q")


def stable_stat(path):
    st = path.stat()
    return [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns]


def digest_file(path):
    digest = sha256()
    with path.open("rb") as stream:
        while data := stream.read(1 << 20):
            digest.update(data)
    return digest.hexdigest()


def decode_frame(raw):
    """Independent bounded format decoder; no execution-result reuse."""
    if not 33 <= len(raw) <= 65536:
        raise ValueError("encoded extent")
    magic, size, payload, mode = H.unpack_from(raw)
    if magic not in (b"HIAQAZ01", b"HIAQAZ02") or not 1 <= size <= 65504:
        raise ValueError("chunk header")
    if payload != len(raw) - 32 or mode > (1 if magic == b"HIAQAZ01" else 2):
        raise ValueError("chunk mode/extent")
    if mode == 0:
        if size != payload:
            raise ValueError("raw extent")
        return raw[32:]
    at = 32
    out = bytearray()
    while at < len(raw):
        if mode == 1:
            if len(raw) - at < 8:
                raise ValueError("RLE token")
            token = Q.unpack_from(raw, at)[0]
            at += 8
            amount = token >> 1
            if not amount:
                raise ValueError("empty RLE")
            if token & 1:
                if len(raw) - at < 8 or amount > (size - len(out)) >> 3:
                    raise ValueError("RLE repeat")
                out.extend(raw[at:at + 8] * amount)
                at += 8
            else:
                if amount > len(raw) - at or amount > size - len(out):
                    raise ValueError("RLE literal")
                out.extend(raw[at:at + amount])
                at += amount
        else:
            if len(raw) - at < 3:
                raise ValueError("LZ token")
            token, amount = struct.unpack_from("<BH", raw, at)
            at += 3
            if not amount:
                raise ValueError("empty LZ")
            if token == 0:
                if amount > len(raw) - at or amount > size - len(out):
                    raise ValueError("LZ literal")
                out.extend(raw[at:at + amount])
                at += amount
            else:
                if token != 1 or amount < 8 or len(raw) - at < 2:
                    raise ValueError("LZ match")
                distance = struct.unpack_from("<H", raw, at)[0]
                at += 2
                if not 1 <= distance <= len(out) or amount > size - len(out):
                    raise ValueError("LZ distance/extent")
                # The repeated source period is exact even for overlapping matches.
                period = bytes(out[-distance:])
                out.extend((period * ((amount + distance - 1) // distance))[:amount])
    if at != len(raw) or len(out) != size:
        raise ValueError("decoded extent")
    return bytes(out)


class Journal:
    """Index physical frames with a bounded decoded-chunk LRU."""
    def __init__(self, path):
        self.path = path
        self.before = stable_stat(path)
        self.stream = path.open("rb")
        self.physical = array("Q")
        self.logical = array("Q")
        self.raw_sizes = array("Q")
        self.frame_sizes = array("Q")
        self.references = array("Q")
        self.logical_size = 0
        self.cache = OrderedDict()
        self.decoded_bytes = 0
        self.decoded_frames = 0
        self.partial_physical = None
        self.modes = Counter()
        digest = sha256()
        at = 0
        size = self.before[2]
        while at < size:
            header = self.stream.read(32)
            digest.update(header)
            if len(header) != 32:
                self.partial_physical = {"offset": at, "reason": "partial_chunk_header"}
                break
            magic, raw_size, payload, mode = H.unpack(header)
            if magic not in (b"HIAQAZ01", b"HIAQAZ02", b"HIAQAZ03"):
                raise ValueError(f"unknown frame magic at {at}: {magic!r}")
            if not 1 <= raw_size <= 65504 or payload > 65504:
                raise ValueError(f"invalid frame extent at {at}")
            if magic == b"HIAQAZ03":
                if payload != 8 or mode != 3:
                    raise ValueError("backreference shape")
            elif mode > (1 if magic == b"HIAQAZ01" else 2) or not payload:
                raise ValueError("mode/payload")
            body = self.stream.read(payload)
            digest.update(body)
            if len(body) != payload:
                self.partial_physical = {"offset": at, "reason": "partial_chunk_payload"}
                break
            ref = U64_MAX
            if magic == b"HIAQAZ03":
                offset = Q.unpack(body)[0]
                ref = bisect_left(self.physical, offset)
                if (ref >= len(self.physical) or self.physical[ref] != offset
                        or self.references[ref] != U64_MAX or self.raw_sizes[ref] != raw_size):
                    raise ValueError("backreference target")
            self.physical.append(at)
            self.logical.append(self.logical_size)
            self.raw_sizes.append(raw_size)
            self.frame_sizes.append(32 + payload)
            self.references.append(ref)
            self.logical_size += raw_size
            self.modes[magic.decode() + ":" + str(mode)] += 1
            at += 32 + payload
        if self.stream.tell() != size:
            raise ValueError("unread physical trailing bytes")
        self.sha256 = digest.hexdigest()

    def decoded(self, index):
        if self.references[index] != U64_MAX:
            index = self.references[index]
        if index in self.cache:
            answer = self.cache.pop(index)
            self.cache[index] = answer
            return answer
        self.stream.seek(self.physical[index])
        raw = self.stream.read(self.frame_sizes[index])
        answer = decode_frame(raw)
        if len(answer) != self.raw_sizes[index]:
            raise ValueError("decoded index extent")
        self.decoded_frames += 1
        self.decoded_bytes += len(answer)
        self.cache[index] = answer
        while len(self.cache) > 64:
            self.cache.popitem(last=False)
        return answer

    def read(self, at, size):
        if at < 0 or size < 0 or at > self.logical_size or size > self.logical_size - at:
            raise ValueError("logical read extent")
        if not size:
            return b""
        index = bisect_right(self.logical, at) - 1
        result = bytearray()
        while size:
            start = at - self.logical[index]
            amount = min(size, self.raw_sizes[index] - start)
            if amount <= 0:
                raise ValueError("index progress")
            result.extend(self.decoded(index)[start:start + amount])
            at += amount
            size -= amount
            index += 1
        return bytes(result)

    def close(self):
        self.stream.close()
        if stable_stat(self.path) != self.before:
            raise ValueError("journal changed during diagnosis")


def signed_u64(value):
    return value if value < (1 << 63) else value - (1 << 64)


def owner_receipt(raw):
    if len(raw) < 256 or raw[:8] != b"HIACOR01":
        raise ValueError("owner receipt")
    values = struct.unpack_from("<32Q", raw)
    expected = 256 + values[18] * 48 + values[16] * 40
    if expected != len(raw):
        raise ValueError("owner receipt extent")
    processes = [struct.unpack_from("<6Q", raw, 256 + i * 48) for i in range(values[18])]
    start = 256 + values[18] * 48
    events = [struct.unpack_from("<5Q", raw, start + i * 40) for i in range(values[16])]
    return {"kind": "HIACOR01", "status": values[1], "started_ns": values[4],
            "deadline_ns": values[5], "budget_seconds": values[6],
            "exit_code": signed_u64(values[9]), "timed_out": bool(values[10]),
            "elapsed_ns": values[19] - values[4],
            "cleanup_complete": values[22] == 1,
            "cleanup_elapsed_ns": values[23] - values[19],
            "processes": processes, "events": events}


def child_receipt(raw):
    if raw[:8] == b"HIACOR01":
        return owner_receipt(raw)
    if raw[:8] != b"HIASBR01" or len(raw) != 128:
        raise ValueError("child receipt shape")
    words = struct.unpack("<16Q", raw)
    return {"kind": "HIASBR01", "exit_code": signed_u64(words[1]),
            "elapsed_ns": words[14], "complete": words[12] == 1,
            "output_closed": words[13] == 1, "raw_words": words}


def journal_summary(path, executions_path):
    journal = Journal(path)
    ops = Counter()
    bytes_by_op = Counter()
    nodes = failures = 0
    at = 0
    children = []
    partial = None
    parse_error = None
    try:
        with executions_path.open("x", encoding="utf-8") as output:
            while at < journal.logical_size:
                if journal.logical_size - at < 64:
                    partial = {"offset": at, "reason": "partial_node_header"}
                    break
                words = struct.unpack("<8Q", journal.read(at, 64))
                if words[0] != int.from_bytes(b"HIAQJL01", "little") or words[1] != nodes:
                    raise ValueError(f"node identity at {at}: {words}")
                _, index, op, identity, argc, payload_bytes, result_bytes, failure = words
                if not 1 <= op <= 17 or argc > 128 or payload_bytes > 1048576:
                    raise ValueError("node bounds")
                result_start = at + 64 + argc * 8 + payload_bytes
                end = result_start + result_bytes
                if end > journal.logical_size:
                    partial = {"offset": at, "index": index, "op": op, "id": identity,
                               "reason": "partial_node_payload_or_result",
                               "declared_end": end, "available_end": journal.logical_size}
                    break
                ops[op] += 1
                bytes_by_op[op] += end - at
                failures += bool(failure)
                if op == 5:
                    if result_bytes < 64:
                        raise ValueError("short execution result")
                    result = struct.unpack("<8Q", journal.read(result_start, 64))
                    if result[0] != int.from_bytes(b"HIAQRR01", "little") or result[7] != 0 or result[5] > 1:
                        raise ValueError("execution result header")
                    _, out_size, err_size, receipt_size, shared_size, owned, request_size, _ = result
                    if 64 + out_size + err_size + receipt_size + shared_size + request_size != result_bytes:
                        raise ValueError("execution result extent")
                    if receipt_size > 4194304:
                        raise ValueError("receipt exceeds fixed profile")
                    receipt = child_receipt(journal.read(result_start + 64, receipt_size))
                    row = {"index": index, "id": identity, "failure": failure,
                           "arguments": list(struct.unpack("<" + "Q" * argc, journal.read(at + 64, argc * 8))),
                           "stdout_bytes": out_size, "stderr_bytes": err_size,
                           "shared_bytes": shared_size, "request_bytes": request_size,
                           "owned": bool(owned), "receipt": receipt}
                    if out_size >= 32:
                        prefix = journal.read(result_start + 64 + receipt_size, min(64, out_size))
                        row["stdout_prefix_hex"] = prefix.hex()
                        if prefix[:8] == b"HIAOBR02" and len(prefix) >= 24:
                            row["observer_reported_elapsed_ns"] = Q.unpack_from(prefix, 16)[0]
                    output.write(json.dumps(row, separators=(",", ":")) + "\n")
                    children.append({"index": index, "id": identity,
                                     "elapsed_ns": receipt["elapsed_ns"],
                                     "kind": receipt["kind"], "exit_code": receipt["exit_code"]})
                nodes += 1
                at = end
    except Exception as error:
        parse_error = type(error).__name__ + ": " + str(error)
    finally:
        journal.close()
    return {"path": str(path), "sha256": journal.sha256, "stat": journal.before,
            "physical_bytes": journal.before[2], "logical_bytes_indexed": journal.logical_size,
            "physical_frames": len(journal.physical), "frame_modes": dict(journal.modes),
            "partial_physical_tail": journal.partial_physical,
            "decoded_frames_for_diagnosis": journal.decoded_frames,
            "decoded_bytes_for_diagnosis": journal.decoded_bytes,
            "all_logical_bytes_decoded": False, "complete_nodes": nodes,
            "failure_nodes": failures, "nodes_by_operation": dict(ops),
            "logical_bytes_by_operation": dict(bytes_by_op),
            "complete_node_logical_bytes": at, "partial_node": partial,
            "parse_error": parse_error, "child_processes": len(children),
            "child_elapsed_sum_ns": sum(row["elapsed_ns"] for row in children),
            "slowest_children": sorted(children, key=lambda row: row["elapsed_ns"], reverse=True)[:20],
            "execution_receipts": str(executions_path)}


def archive_summary(path):
    before = stable_stat(path)
    members = []
    whole = sha256()
    with path.open("rb") as stream:
        header = stream.read(64)
        if len(header) != 64:
            raise ValueError("archive header extent")
        whole.update(header)
        magic, count, nodes, plan_bytes = struct.unpack_from("<8s3Q", header)
        if magic != b"HIAQAR01" or count > 4096:
            raise ValueError("archive header")
        for _ in range(count):
            raw = stream.read(176)
            whole.update(raw)
            if len(raw) != 176:
                raise ValueError("archive member header")
            name_size, file_size = struct.unpack_from("<2Q", raw)
            if not 1 <= name_size <= 127 or file_size > before[2] - stream.tell():
                raise ValueError("archive member extent")
            name_bytes = raw[48:48 + name_size]
            if b"\0" in name_bytes or b"/" in name_bytes or any(raw[48 + name_size:]):
                raise ValueError("archive member name padding")
            name = name_bytes.decode("utf-8")
            digest = sha256()
            offset = stream.tell()
            remaining = file_size
            while remaining:
                payload = stream.read(min(1 << 20, remaining))
                if not payload:
                    raise ValueError("truncated archive member")
                whole.update(payload)
                digest.update(payload)
                remaining -= len(payload)
            if digest.digest() != raw[16:48]:
                raise ValueError("archive member SHA-256")
            members.append({"name": name, "bytes": file_size, "offset": offset,
                            "sha256": digest.hexdigest()})
        if stream.read(1):
            raise ValueError("archive trailing bytes")
    if stable_stat(path) != before:
        raise ValueError("archive changed during diagnosis")
    return {"path": str(path), "sha256": whole.hexdigest(), "bytes": before[2],
            "member_count": count, "node_count": nodes, "plan_bytes": plan_bytes,
            "plan_sha256": header[32:64].hex(), "members": members,
            "all_member_hashes_valid": True, "complete_extent_valid": True,
            "qualification_claim": False}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cold", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    report = {"schema": "hepta.audit.cold-stream-diagnosis.v1",
              "qualification_claim": False, "source": str(args.cold.resolve()),
              "archives": [], "journals": [], "errors": []}
    start = time.monotonic_ns()
    owner = args.cold / "process-owner.receipt"
    if owner.is_file():
        before = stable_stat(owner)
        raw = owner.read_bytes()
        report["process_owner"] = dict(owner_receipt(raw), path=str(owner), sha256=sha256(raw).hexdigest())
        if stable_stat(owner) != before:
            raise ValueError("owner receipt changed")
    qualification = args.cold / "qualification"
    for path in sorted(qualification.rglob("*.hiaqar")):
        try:
            row = archive_summary(path)
            report["archives"].append(row)
            print(json.dumps({"archive": str(path), "nodes": row["node_count"], "hashes_valid": True}), flush=True)
        except Exception as error:
            report["errors"].append({"path": str(path), "error": repr(error)})
    for sequence, path in enumerate(sorted(qualification.rglob("*.hiaqj"))):
        try:
            destination = args.output / f"journal-{sequence:03d}-executions.jsonl"
            row = journal_summary(path, destination)
            report["journals"].append(row)
            print(json.dumps({"journal": str(path), "nodes": row["complete_nodes"],
                              "child_seconds": row["child_elapsed_sum_ns"] / 1e9,
                              "parse_error": row["parse_error"], "partial": row["partial_node"]}), flush=True)
        except Exception as error:
            report["errors"].append({"path": str(path), "error": repr(error)})
    report["elapsed_ns"] = time.monotonic_ns() - start
    report["script_sha256"] = digest_file(Path(__file__))
    report["archive_count"] = len(report["archives"])
    report["journal_count"] = len(report["journals"])
    destination = args.output / "diagnosis.json"
    destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"report": str(destination), "archives": report["archive_count"],
                      "journals": report["journal_count"], "errors": report["errors"]}), flush=True)


if __name__ == "__main__":
    main()
