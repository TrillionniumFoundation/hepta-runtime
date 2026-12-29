# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay a complete private v2 SDK qualification through an independent HIA reader.

Run python3 -IB tests/check_hia_protocol.py ROOT DIRECT CONTROLLER_FLAT G3.
Only aggregate results leave the temporary directory. No Worker or server.
"""
from collections import Counter
import base64
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic_ns


SDK = "58ea1873785a0ec47bab14762c4be87303bf4ee3412a177545c5d49a10bd39f7"
G3 = "c0741c1214d58e4af2bcb2dbb51027585c329ae61f0689162f8a89982cca20f0"
SOURCE = "4b4cb40e5e0e2f1bfaa9cd03075f42fb0cdfd40ea333d1d745f2528145d2bae3"
IMAGE = "ae13156a584b7fb7191cb6d0067fe98fef70d8aff7b564a01d50aded893eeb32"
TAG = b"HIATR001"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def pinned(path, expected):
    need(path.is_file() and not path.is_symlink(), "missing " + path.name)
    raw = path.read_bytes()
    need(digest(raw) == expected, "changed " + path.name)
    return raw


def encode(value, *, sort=False):
    return json.dumps(value, sort_keys=sort, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def journal(request):
    params = request["params"]
    binding = dict(tool=params["name"], arguments=params["arguments"])
    return digest(encode(binding, sort=True)).encode("ascii")


def record(route, binding, request, admitted, domain, wire):
    need(len(route) == len(binding) == 64, "framing extents")
    sizes = struct.pack("<4Q", len(request), len(admitted), len(domain), len(wire))
    return sizes + route + binding + request + admitted + domain + wire


def capture(sdk, names, images):
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import Session, ToolClient, scripted_loop

    frames = []
    seen = []
    names_seen = Counter()

    class Observed(sdk["Local"]):
        def run(self, name, raw, *args, **kwargs):
            count, result = super().run(name, raw, *args, **kwargs)
            if name == "mcp_sdk_request":
                self.raw = raw
            elif name == "mcp_service_session":
                if count == 0xffffffeb:
                    self.route = self.output[:64]
                else:
                    frames.append((bytes(64), bytes(64), self.raw, b"", b"", result))
                    seen.append(None)
            elif name == "mcp_service_admission":
                self.admitted = result
            elif name in ("agent_response_schema", "agent_verify_response_schema"):
                self.domain = raw
            elif name == "mcp_service_reply":
                request = json.loads(self.raw)
                binding = journal(request)
                need(json.loads(self.domain)["request_id"] == "r-" + binding.decode(),
                     "response and recomputed journal digest disagree")
                frames.append((self.route, binding, self.raw, self.admitted, self.domain, result))
                seen.append(request["params"]["name"])
                names_seen[seen[-1]] += 1
            return count, result

    with TemporaryDirectory(prefix="hia-protocol-") as directory:
        service = HIAAgentService(Path(directory) / "private")
        try:
            adapter = Observed(names, images, service.call)
            client = ToolClient(adapter.invoke)
            session = Session(client, prefix="protocol")
            fixture = scripted_loop(session, target_slot="protocol", source_format="hia-asm.v2")
            need(len(frames) == len(client.records) + 2 and set(names_seen) == set(names),
                 "incomplete trace")
            for row, frame in zip(client.records, frames[2:], strict=True):
                need(json.loads(frame[3]) == row["arguments"] and
                     json.loads(frame[4]) == row["response"], "SDK audit mismatch")
            need(fixture["stale_adoption"]["error"]["code"] == "E_HIA_GENERATION_STALE"
                 and fixture["slot_status"]["current"] == {"generation": "0", "epoch": "2"},
                 "missing conflict or restored generation")
            return frames, seen, names_seen, adapter.native
        finally:
            service.close()


def replay(reader, raw, count=None, *, capacity=24, size=512):
    source = ctypes.create_string_buffer(raw)
    output = ctypes.create_string_buffer(b"\xa5" * 56, 56)
    scratch = ctypes.create_string_buffer(b"\xa5" * 544, 544)
    started = monotonic_ns()
    n = reader._checked_default_entry(source, len(raw), output, capacity, scratch, size)
    elapsed = monotonic_ns() - started
    need(source.raw == raw + b"\0" and output[capacity:] == b"\xa5" * (56 - capacity)
         and scratch[size:] == b"\xa5" * (544 - size), "reader buffer ownership")
    if count is not None:
        where = struct.unpack_from("<2Q", scratch, 496)
        need(n == 24 and output[:24] == struct.pack("<3Q", count, 31, len(raw)),
             "reader rejected the SDK trace at exchange %d phase %d" % where)
    else:
        need(n == 0 and output.raw == b"\xa5" * 56, "unexpected positive or partial receipt")
    return elapsed


def updated(frame, path, value, *, args=False):
    """Build a negative control with internally consistent JSON, both reply views and digest."""
    route, _, raw, admitted, domain, wire = frame
    request, response = json.loads(raw), json.loads(domain)
    target = request["params"]["arguments"] if args else response
    for step in path[:-1]:
        target = target[step]
    need(target[path[-1]] != value, "unchanged control")
    target[path[-1]] = value
    binding = journal(request)
    if args:
        raw = encode(request)
        admitted = encode(request["params"]["arguments"])
        pos = raw.index(b'"arguments":') + len(b'"arguments":')
        start = raw.rindex(b':') + 1
        fields = list(struct.unpack("<8Q", route))
        fields[2], fields[5], fields[6] = start, pos, len(admitted)
        route = struct.pack("<8Q", *fields)
        response["request_id"] = "r-" + binding.decode()
    domain = encode(response)
    message = json.loads(wire)
    message["result"]["content"][0]["text"] = domain.decode()
    message["result"]["structuredContent"] = response
    return route, binding, raw, admitted, domain, encode(message) + b"\n"


def controls(frames, seen, reader):
    records = [record(*f) for f in frames]
    positive = TAG + b"".join(records)
    refused = []

    def reject(name, raw, **options):
        need(name not in refused and (raw != positive or options), "ambiguous control")
        try:
            replay(reader, raw, **options)
        except ValueError as exc:
            raise ValueError("failed refusal " + name) from exc
        refused.append(name)

    def replace(name, index, frame):
        reject(name, TAG + b"".join(records[:index] + [record(*frame)] + records[index+1:]))

    def flip(name, index, field, offset):
        changed = list(frames[index])
        raw = bytearray(changed[field])
        raw[offset] ^= 1
        changed[field] = bytes(raw)
        replace(name, index, changed)

    reject("empty", b"")
    reject("short_header", positive[:167])
    reject("oversized_length", TAG + b"\xff" * 8 + positive[16:])
    reject("short_output", positive, capacity=23)
    reject("short_work", positive, size=511)
    reject("missing_initialize", TAG + b"".join(records[1:]))
    reject("repeated_initialize", TAG + records[0] + positive[len(TAG):])
    reject("reordered", TAG + b"".join(records[:2] + [records[3], records[2]] + records[4:]))
    reject("missing_slot", TAG + b"".join(records[:-1]))
    reject("truncated_reply", positive[:-1])
    reject("post_seal", positive + records[-1])

    flip("protocol_version", 0, 2, frames[0][2].index(b"2025"))
    flip("notification", 1, 2, 29)
    flip("route_role", 2, 0, 32)
    flip("route_id_position", 2, 0, 16)
    flip("route_argument_position", 2, 0, 40)
    flip("route_modern", 2, 0, 56)
    flip("journal_digest", 2, 1, 0)
    flip("tool_name", 2, 2, frames[2][2].index(b"hia_describe") + 4)
    flip("admitted", 2, 3, frames[2][3].index(b"manifest"))
    flip("reply_id", 2, 5, frames[2][5].index(b'"id":') + 5)
    flip("reply_text", 2, 5, frames[2][5].index(b"contract_version"))
    flip("reply_structured", 2, 5, frames[2][5].rindex(b"contract_version"))
    flip("reply_error_flag", 2, 5, frames[2][5].index(b'"isError":') + 10)
    flip("final_role", len(frames)-1, 0, 32)

    # These frames are internally reserialized. Broken business links must
    # still fail even when the envelope and both payload copies agree.
    def revise(name, tool, path, value, which=0, *, args=False):
        index = [i for i, v in enumerate(seen) if v == tool][which]
        replace(name, index, updated(frames[index], path, value, args=args))

    stale = seen.index("hia_adopt") + 1
    need(seen[stale] == "hia_adopt", "stale retry order")
    source_key = json.loads(frames[stale-1][3])["request_key"]
    wrong = "0" * 64
    revise("context_binding", "hia_candidate", ["context", "sha256"], wrong, 1, args=True)
    revise("read_identity", "hia_read", ["result", "artifact", "sha256"], wrong)
    revise("candidate_identity", "hia_verify", ["result", "candidate", "sha256"], wrong, 1)
    revise("proof_status", "hia_verify", ["result", "checks", 1, "status"], "refuted", 1)
    revise("build_proof", "hia_emit", ["verification_receipts", 0, "sha256"], wrong, 1, args=True)
    revise("encoding_build", "hia_verify", ["subject", "build_receipt", "sha256"], wrong, 2, args=True)
    revise("evaluation_build", "hia_evaluate", ["build_receipt", "sha256"], wrong, args=True)
    revise("evaluation_outcome", "hia_evaluate", ["result", "outcome"], "unchanged")
    revise("evaluation_workload", "hia_evaluate", ["result", "planned_workload_complete"], False)
    revise("adoption_evidence", "hia_adopt", ["evaluation_receipt", "sha256"], wrong, args=True)
    revise("adopted_digest", "hia_adopt", ["result", "active_artifact", "sha256"], wrong)
    revise("stale_request_key", "hia_adopt", ["request_key"], source_key, 1, args=True)
    revise("stale_reason", "hia_adopt", ["error", "code"], "E_HIA_ABI", 1)
    revise("rollback_epoch", "hia_rollback", ["result", "current", "epoch"], "1")
    revise("past_effects", "hia_rollback", ["result", "past_effects_reversed"], True)
    revise("slot_image", "hia_slot_status", ["result", "active_artifact", "sha256"], wrong)
    revise("slot_authority", "hia_slot_status", ["result", "snapshot_is_adoption_authority"], True)
    cursors = [i for i, f in enumerate(frames) if seen[i] == "hia_read" and "cursor" in json.loads(f[3])]
    if cursors:
        i = cursors[0]
        replace("cursor", i, updated(frames[i], ["cursor"], "other-page", args=True))
    return refused


# Baseline and candidate each upload a policy, u8 workload, objective and source.
SUBJECTS = (
    (187, "8432bf9f24bc4ff5281ae068a76234ddd6a41425c013a3d4151471398275d4ca"),
    (23164, "664010c81d7c60c50ee5d3cdc014df0259ad562de6f8da2d9569c8136e560bd8"),
    (172, "76a851b1106ba738de668143f52a71c204550a0cfc56fbaf8f92b05c7aa86c35"),
    (7296, "8db10329bc6222b9ac9fd9efe136a5422e8ed8ea8dcd868b9ae1e8ba06e52858"),
    (187, "8432bf9f24bc4ff5281ae068a76234ddd6a41425c013a3d4151471398275d4ca"),
    (23164, "664010c81d7c60c50ee5d3cdc014df0259ad562de6f8da2d9569c8136e560bd8"),
    (195, "77ef9ddfc97971fb6be8e64e8b152e2cf86ee6f735cc91214e6d55f0168cbebe"),
    (270, "68fc6ae9b25097f377131a04781c5e1a57513bbcab9a8bffcf45a95e3c86ef3a"),
)

def evidence_packet(bodies):
    return b"HIADOC01" + struct.pack("<6Q", *map(len, bodies)) + b"".join(bodies)


def verify_evidence(reader, bodies, *, accepted=True):
    raw = evidence_packet(bodies)
    source = ctypes.create_string_buffer(raw)
    output = ctypes.create_string_buffer(b"\xa5" * 56, 56)
    scratch = ctypes.create_string_buffer(b"\xa5" * 544, 544)
    n = reader._checked_default_entry(source, len(raw), output, 24, scratch, 512)
    need(source.raw == raw + b"\0" and output[24:] == b"\xa5" * 32
         and scratch[512:] == b"\xa5" * 32, "document ownership")
    if accepted:
        report = json.loads(bodies[0])
        expected = (256, int(report["baseline_value"]), int(report["candidate_value"]))
        need(n == 24 and struct.unpack_from("<3Q", output) == expected, "u8 measurement evidence")
        return expected
    need(n == 0 and output.raw == b"\xa5" * 56, "unexpected measurement acceptance")


def evidence_controls(reader, bodies):
    failures = []

    def change(name, index, edit):
        document = json.loads(bodies[index])
        edit(document)
        replacement = encode(document, sort=True)
        need(json.loads(replacement) != json.loads(bodies[index]), "empty document edit")
        sample = list(bodies)
        sample[index] = replacement
        try:
            verify_evidence(reader, sample, accepted=False)
        except ValueError as exc:
            raise ValueError("failed document rejection " + name) from exc
        failures.append(name)

    def incorrect(m):
        # Both copies of the same native observation are changed together.
        m["observations"][255]["candidate_native"]["values"] = [7]
        m["native_runs"]["candidate"]["normal"]["report"]["observations"][255]["values"] = [7]

    change("changed_native_result_both_copies", 0, incorrect)
    change("changed_vm_copy", 0, lambda m: m["observations"][1]["baseline_vm"].update(values=[1]))
    change("missing_case", 0, lambda m: m["observations"].pop())
    change("swapped_argument", 2, lambda w: w["cases"][15].update(arguments=[18]))
    change("false_improvement", 0, lambda m: m.update(candidate_value=m["baseline_value"]))
    change("unearned_global_proof", 0,
           lambda m: m.update(universal_equivalence_or_native_refinement_proved=True))
    change("unearned_net_benefit", 1, lambda ledger: ledger.update(net_optimization_benefit_proved=True))
    change("broken_context_identity", 4, lambda ctx: ctx["workload"].update(sha256="0" * 64))
    return failures


OWNERS = {
    "mcp_canonical": ("66e0200be62c544ed28a504e023fa76b399e409aa95f77a76381d3b9c4a4a96b",
                      "90e4d07ce90058523bdf742c86e2fc23c0a59653d48fa4141db090aa6f552525"),
    "sha256_stream": ("8ec4824c04a47fb1594bd202674c1b39714486d58b531beb830f9a84836472b6",
                      "8d5827ea98ef546f19df2cd4c2a24ebcdd9a106a41e4ff24d40aafcb1f685ad0"),
}


class BindingFailure(ValueError):
    pass


class Integrity:
    """Two pinned HIA owners recompute the bytes and the digests named in the trace."""

    def __init__(self, root, direct):
        from hepta.hia_json_preflight_native import NativeHiaJsonImage
        self.images = {}
        for role, (source, image) in OWNERS.items():
            pinned(root / "examples/hia_bootstrap" / (role + ".hepta"), source)
            code = pinned(direct / (role + ".raw"), image)
            self.images[role] = NativeHiaJsonImage(code, image)
        self.out = ctypes.create_string_buffer(8388608)
        self.work = ctypes.create_string_buffer(23085120)

    @staticmethod
    def execute(image, raw, output, scratch):
        source = ctypes.create_string_buffer(raw)
        n = image._checked_default_entry(source, len(raw), output, len(output), scratch, len(scratch))
        need(source.raw == raw + b"\0" and n <= len(output), "native integrity owner failed")
        return output[:n]

    def canonical(self, raw):
        ctypes.memset(self.out, 0, len(self.out))
        ctypes.memset(self.work, 0, len(self.work))
        return self.execute(self.images["mcp_canonical"], raw, self.out, self.work)

    def checksum(self, parts):
        output = ctypes.create_string_buffer(32)
        state = ctypes.create_string_buffer(1184)
        reference = sha256()

        def consume(raw):
            return self.execute(self.images["sha256_stream"], raw, output, state)

        need(not consume(b"\0"), "HIA digest init")
        for data in parts:
            reference.update(data)
            for offset in range(0, len(data), 65536):
                need(not consume(b"\1" + data[offset:offset+65536]), "HIA digest update")
        raw = consume(b"\2")
        need(raw == reference.digest(), "HIA digest mismatch")
        return raw.hex()

    def verify(self, frames, reader, observed=None):
        documents, uploads, inputs = [], [], {}
        active = evaluate = b""
        requests = pages = total = 0
        groups = []
        chunks = []
        current = None
        for _, binding, raw, admitted, domain, _ in frames[2:]:
            request = json.loads(raw)
            tool = request["params"]["name"]
            pair = b'{"tool":' + encode(tool) + b',"arguments":' + admitted + b'}'
            canonical = self.canonical(pair)
            value = self.checksum([canonical])
            if value.encode() != binding:
                raise BindingFailure("journal")
            need(journal(request) == binding, "canonical request disagreement")
            requests += 1

            if tool == "hia_artifact":
                source = request["params"]["arguments"]["source"]
                need(source["kind"] == "utf8", "unexpected source encoding")
                payload = source["text"].encode()
                issued = json.loads(domain)["result"]
                key = self.checksum([payload])
                if key != issued["artifact"]["sha256"] or str(len(payload)) != issued["byte_length"]:
                    raise BindingFailure("upload")
                uploads.append((len(payload), key))
                inputs[key] = payload
            elif tool == "hia_context":
                active = admitted
            elif tool == "hia_evaluate":
                evaluate = admitted
            if tool != "hia_read":
                need(current is None, "interrupted page set")
                continue
            result = json.loads(domain)["result"]
            if current is None:
                current = result["artifact"]
            need(result["artifact"] == current and result["encoding"] in ("utf8", "base64"),
                 "changed artifact while collecting pages")
            if result["encoding"] == "utf8":
                chunk = result["content"].encode()
            else:
                chunk = base64.b64decode(result["content"], validate=True)
            pages += 1
            total += len(chunk)
            need(len(chunk) <= 65536 and total <= 8 * 1024 * 1024, "artifact byte limit")
            chunks.append(chunk)
            if result["next_cursor"] is None:
                if self.checksum(chunks) != current["sha256"]:
                    raise BindingFailure("pages")
                groups.append(total)
                documents.append(b"".join(chunks))
                chunks, total, current = [], 0, None
        need(current is None and len(groups) == 4, "unfinished read stream")

        need(tuple(uploads) == SUBJECTS, "unexpected objective, budget, workload or assembly input")
        ctx = json.loads(active)
        bodies = (documents[2], documents[3], inputs[ctx["workload"]["sha256"]],
                  evaluate, active, inputs[ctx["objective"]["sha256"]])
        approved = verify_evidence(reader, bodies)
        if observed is not None:
            observed.extend(bodies)
        trace = self.checksum([TAG] + [record(*f) for f in frames])
        return dict(uploaded_bytes=[n for n, _ in uploads], scalar_cases=approved[0],
                    artifact_size_pair=list(approved[1:]), journaled_requests=requests, read_pages=pages, artifact_bytes=groups,
                    transcript_sha256=trace, owner_sha256={k: v[1] for k, v in OWNERS.items()})

    def controls(self, frames, seen, reader):
        # Hold all transport and state links intact. Only the separate content
        # binding pass can distinguish these from the accepted transcript.
        refused = []

        def probe(index, frame, expected):
            modified = frames[:index] + [frame] + frames[index+1:]
            replay(reader, TAG + b"".join(record(*f) for f in modified), len(frames))
            try:
                self.verify(modified, reader)
            except BindingFailure as exc:
                need(str(exc) == expected, "wrong integrity layer")
                refused.append(expected)
                return
            raise ValueError("accepted mismatched " + expected)

        bad = b"0" * 64
        edited = list(updated(frames[2], ["request_id"], "r-" + bad.decode()))
        edited[1] = bad
        probe(2, tuple(edited), "journal")

        index = seen.index("hia_artifact")
        text = json.loads(frames[index][3])["source"]["text"]
        probe(index, updated(frames[index], ["source", "text"], text + " ", args=True), "upload")

        i = seen.index("hia_read")
        first = json.loads(frames[i][4])["result"]
        need(first["encoding"] == "utf8" and first["content"].startswith("{"), "manifest page")
        probe(i, updated(frames[i], ["result", "content"], "[" + first["content"][1:]), "pages")
        return refused


def main(root, direct, control, g3):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    started = monotonic_ns()
    here = Path(__file__).resolve().parent
    loop = here / "check_hia_native_sdk_loop.py"
    pinned(loop, SDK)
    sdk = runpy.run_path(str(loop))
    names, images = sdk["inputs"](root, direct, control)
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    source = pinned(here / "protocol_transcript.hepta", SOURCE)
    pinned(g3 / "flat", G3)
    assembled = subprocess.run([g3 / "flat", "assemble"], input=source,
                               capture_output=True, check=True, timeout=90, env={})
    need(not assembled.stderr and digest(assembled.stdout) == IMAGE, "different assembler output")
    reader = NativeHiaJsonImage(assembled.stdout, IMAGE)
    integrity = Integrity(root, direct)
    ready = monotonic_ns()
    frames, seen, calls, native = capture(sdk, names, images)
    captured = monotonic_ns()
    raw = TAG + b"".join(record(*frame) for frame in frames)
    first = replay(reader, raw, len(frames))
    before_binding = monotonic_ns()
    documents = []
    verified = integrity.verify(frames, reader, documents)
    need(verified["transcript_sha256"] == digest(raw), "trace discrepancy")
    before_controls = monotonic_ns()
    refused = controls(frames, seen, reader)
    binding_refusals = integrity.controls(frames, seen, reader)
    semantic_refusals = evidence_controls(reader, documents)
    after_controls = monotonic_ns()
    second = replay(reader, raw, len(frames))
    need(verified == integrity.verify(frames, reader), "inconsistent second pass")
    return dict(schema="hepta.audit.protocol_transcript.v3",
                semantic_refusals=semantic_refusals,
                integrity=verified, binding_refusals=binding_refusals,
                hepta="632c7a928a762b2de842fed56f4d658ad07ff675",
                sdk_sha256=SDK, g3_sha256=G3, source_sha256=SOURCE, image_sha256=IMAGE,
                source_bytes=len(source), image_bytes=len(assembled.stdout),
                exchanges=len(frames), tool_counts=calls, native_stages=native,
                request_bytes=sum(len(f[2]) for f in frames),
                admitted_bytes=sum(len(f[3]) for f in frames),
                domain_bytes=sum(len(f[4]) for f in frames),
                reply_bytes=sum(len(f[5]) for f in frames),
                frame_bytes=len(raw), transcript_sha256=digest(raw),
                confirmed_phase=31, confirmed_epoch="2", generation="0",
                stale_error="E_HIA_GENERATION_STALE", refusals=refused,
                timings_ns=dict(setup=ready-started, sdk=captured-ready,
                                native_replays=[first, second],
                                binding=before_controls-before_binding,
                                controls=after_controls-before_controls,
                                wall=monotonic_ns()-started),
                scope="Private canonical SDK v2 fixture with pre-admitted JSON, native canonicalization and native digest checks",
                server_started=False, worker_started=False, production_changed=False)


if __name__ == "__main__":
    need(len(sys.argv) == 5, "supply ROOT DIRECT CONTROLLER_FLAT G3")
    print(json.dumps(main(*(Path(s).resolve(strict=True) for s in sys.argv[1:])), sort_keys=True))
