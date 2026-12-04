#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare the three actual native configuration owners with original Rust.

Original observations have an explicit first-host startup-prefix boundary.
Only errors reached before that boundary are semantic expectations. Successful
prefix observations are used for typed bytes and identity, never for claiming
whole-startup acceptance. The native_jobs method is compared in otherwise valid
single-host configurations, with its original anyhow context retained.
"""
from __future__ import annotations

import argparse
import collections
import ctypes
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import time
import traceback

INVALID, CAPACITY, GROW = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFD0
U64 = (1 << 64) - 1
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PACK = lambda *words: struct.pack("<" + "Q" * len(words), *words)
WORD = lambda raw, at: struct.unpack_from("<Q", raw, at)[0]
ENCODE = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def require(condition, detail):
    if not condition:
        raise AssertionError(detail)


def json_wire(raw, kind=100, operation=1):
    return b"HRCFGJ01" + PACK(operation, kind, 6, len(raw)) + b"/state" + raw


def arena_wire(raw, owner="identity", operation=1):
    return (b"HRCFGI01" if owner == "identity" else b"HRCFGV01") + PACK(operation, len(raw)) + raw


def runtime_bytes(host):
    # The original accepted host bytes supply all defaults and serde field order.
    return b'{"state_dir":"/state","controller_workspace_roots":[],"hosts":{"a":' + host + b"}}"


class Buffer:
    def __init__(self, size, fill):
        self.size, self.fill = size, fill
        self.buffer = ctypes.create_string_buffer(size + 16)
        ctypes.memset(self.buffer, fill, size)
        ctypes.memset(ctypes.addressof(self.buffer) + size, fill ^ 0xFF, 16)

    def bytes(self):
        return self.buffer.raw[:self.size]

    def guard(self):
        return self.buffer.raw[self.size:] == bytes([self.fill ^ 0xFF]) * 16

    def resize(self, size):
        require(size > self.size and size <= 64 << 20, ("invalid growth extent", size))
        fresh = Buffer(size, self.fill)
        ctypes.memmove(fresh.buffer, self.buffer, self.size)
        return fresh


class Session:
    def __init__(self, recorder, owner, wire, output=1 << 20, workspace=262144):
        self.recorder, self.owner, self.wire = recorder, owner, wire
        self.source = ctypes.create_string_buffer(wire)
        self.output, self.workspace = Buffer(output, 0xA5), Buffer(workspace, 0)

    def call(self, label):
        before_out, before_work = self.output.bytes(), self.workspace.bytes()
        code = self.recorder.modules[self.owner].entry(self.source, len(self.wire),
            self.output.buffer, self.output.size, self.workspace.buffer, self.workspace.size)
        after_out, after_work = self.output.bytes(), self.workspace.bytes()
        require(self.source.raw == self.wire + b"\0", (label, "borrowed input changed"))
        require(self.output.guard() and self.workspace.guard(), (label, "guard changed"))
        require(code <= self.output.size or code in (INVALID, CAPACITY, GROW),
                (label, "unexpected native result", hex(code)))
        payload = after_out[:code] if code <= self.output.size else after_out
        self.recorder.record(dict(owner=self.owner, label=label, code=code,
            wire_sha256=SHA(self.wire), wire_bytes=len(self.wire), output_capacity=self.output.size,
            workspace_capacity=self.workspace.size,
            returned_output_hex=(payload if code <= self.output.size else payload[:32] if code == GROW else b"").hex(),
            output_before_sha256=SHA(before_out), output_after_sha256=SHA(after_out),
            workspace_before_sha256=SHA(before_work), workspace_after_sha256=SHA(after_work),
            input_unchanged=True, guards_unchanged=True))
        return code, payload

    def complete(self, label):
        for attempt in range(12):
            code, value = self.call(label + "/" + str(attempt))
            if code != GROW:
                return code, value
            require(value[:8] == b"HGRWS002" and WORD(value, 24) == 0,
                    (label, "invalid native growth record", value[:32]))
            kind, needed = WORD(value, 8), WORD(value, 16)
            if kind == 1:
                self.workspace = self.workspace.resize(needed)
            elif kind == 2:
                self.output = self.output.resize(needed)
            else:
                raise AssertionError((label, "unrepresentable resource demand", kind, needed))
        raise AssertionError((label, "growth did not finish"))


class Recorder:
    def __init__(self, output, modules):
        self.modules, self.calls, self.counts = modules, 0, collections.Counter()
        self.raw = (output / "native-calls.jsonl.gz").open("xb")
        self.stream = gzip.GzipFile(fileobj=self.raw, mode="wb", mtime=0)
        self.digest = hashlib.sha256()
        self.raw_bytes = 0

    def record(self, value):
        self.calls += 1
        raw = (json.dumps(dict(value, sequence=self.calls), sort_keys=True, separators=(",", ":")) + "\n").encode()
        self.digest.update(raw)
        self.raw_bytes += len(raw)
        self.stream.write(raw)

    def invoke(self, owner, wire, label, **kwargs):
        return Session(self, owner, wire, **kwargs).complete(label)

    def exact(self, owner, wire, expected, label, **kwargs):
        code, value = self.invoke(owner, wire, label, **kwargs)
        require((code, value) == (len(expected), expected),
                (label, owner, hex(code), value[:400], expected[:400]))
        return value

    def arena(self, raw, label, kind=100):
        code, value = self.invoke("json", json_wire(raw, kind, 2), label)
        require(code == len(value) and value[:8] == b"HRCFGA01"
                and WORD(value, 8) == code and WORD(value, 24) == kind,
                (label, "typed arena", hex(code), value[:64]))
        return value

    def identity(self, raw, compact, label):
        self.exact("identity", arena_wire(raw, operation=2), compact, label + "/compact")
        self.exact("identity", arena_wire(raw), hashlib.sha256(compact).digest(), label + "/digest")
        self.counts["actual_native_identity_pairs"] += 1

    def validation(self, raw, expected_error, label):
        code, value = self.invoke("validation", arena_wire(raw, "validation"), label)
        require(code == len(value) and value[:8] == b"HRCFGR01" and WORD(value, 24) == code - 32,
                (label, "validation result frame", hex(code), value[:64]))
        if expected_error is None:
            require(value == b"HRCFGR01" + bytes(24), (label, "validation success", value))
        else:
            require(WORD(value, 8) == 1 and value[32:] == expected_error,
                    (label, "exact original full-chain error", value, expected_error))
        self.counts["actual_native_semantic_comparisons"] += 1
        return value

    def close(self):
        self.stream.close()
        self.raw.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build", "source", "corpus", "observations", "original-receipt", "helper-test", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    started = time.monotonic()
    captures = {}
    def capture(path):
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        previous = captures.setdefault(path, raw)
        require(previous == raw, ("input changed before execution", str(path)))
        return raw

    source_inventory = json.loads(capture(args.source / "SOURCE.json"))
    build_raw = capture(args.build / "build.json")
    build = json.loads(build_raw)
    corpus_raw = capture(args.corpus)
    observation_compressed = capture(args.observations)
    observation_raw = gzip.decompress(observation_compressed)
    original_raw = capture(args.original_receipt)
    original = json.loads(original_raw)
    require(original["status"] == "PASS" and original["captured_inputs_rechecked"], "original execution incomplete")
    require(original["input"] == dict(bytes=len(corpus_raw), sha256=SHA(corpus_raw)), "actual original corpus differs")
    require(original["output"] == dict(bytes=len(observation_raw), sha256=SHA(observation_raw)), "actual original observations differ")
    corpus = [json.loads(line) for line in corpus_raw.splitlines()]
    observations = [json.loads(line) for line in observation_raw.splitlines()]
    require(len(corpus) == len(observations) == original["cases"] == 1406, "incomplete original comparison domain")
    for request, observed in zip(corpus, observations, strict=True):
        require((request["id"], request["mode"], request["tags"], len(request["source"].encode()))
                == (observed["id"], observed["mode"], observed["tags"], observed["source_bytes"]), "original row binding differs")
        require(observed["schema"] == "hepta.runtime.config-native-jobs.original-observation.v1", "original observation schema")
    baseline = next(row["observation"]["host_compact"].encode() for row in observations if row["id"] == "host-minimal")
    require(baseline.startswith(b'{"checkpoint_binary":null,"checkpoint_binary_sha256":null,"execution_mode":'),
            "unexpected original minimal host serde order")
    helper_raw = capture(args.helper_test)
    capture(Path(__file__))
    spec = importlib.util.spec_from_file_location("config_native_jobs_flat_native", args.helper_test)
    helper = importlib.util.module_from_spec(spec)
    exec(compile(helper_raw, str(args.helper_test), "exec"), helper.__dict__)
    modules = {}
    for owner in ("json", "identity", "validation"):
        member = build["members"][owner]
        manifest_path = Path(member["manifest"])
        manifest_raw = capture(manifest_path)
        require(SHA(manifest_raw) == member["manifest_sha256"], (owner, "manifest custody"))
        manifest = json.loads(manifest_raw)
        image_path = manifest_path.parent / manifest["image"]
        image = capture(image_path)
        source = capture(manifest_path.parent / manifest["source"])
        require(SHA(image) == manifest["image_sha256"] == member["image_sha256"], (owner, "image custody"))
        require(SHA(source) == manifest["source_sha256"] == member["source_sha256"]
                == source_inventory["members"][owner]["source"]["sha256"], (owner, "source custody"))
        suffix = "json_span" if owner == "json" else "validation_span" if owner == "validation" else "identity"
        proof_raw = capture(args.source / ("config_" + suffix + "_native_jobs_composition.json"))
        proof = json.loads(proof_raw)
        require(SHA(proof_raw) == member["composition_sha256"] and proof["whole_original_program_inverse_exact"],
                (owner, "complete source inverse custody"))
        require(proof["input_pins"]["original"] == original["source_files"]["src/mcp/runtime/config.rs"],
                (owner, "original Rust source custody"))
        modules[owner] = helper.Native(image_path, member["image_sha256"])
    args.output.mkdir(parents=True, exist_ok=False)
    recorder = Recorder(args.output, modules)
    rows, controls, samples = [], [], {}
    try:
        for index, (request, original_row) in enumerate(zip(corpus, observations, strict=True)):
            label, mode, raw = request["id"], request["mode"], request["source"].encode()
            expected = original_row["observation"]
            kind = dict(host=101, native_jobs=109, pin=110, prefix=100)[mode]
            row = dict(index=index, id=label, mode=mode, parsed=expected["parsed"])
            if not expected["parsed"]:
                for operation in (1, 2):
                    code, value = recorder.invoke("json", json_wire(raw, kind, operation), label + "/refusal" + str(operation))
                    require(code == INVALID, (label, "original typed refusal", operation, hex(code), value[:200]))
                recorder.counts["typed_original_refusals"] += 1
                row["native_typed_refusal_equal"] = True
            else:
                key = dict(host="host_compact", native_jobs="native_jobs_compact", pin="pin_compact", prefix="runtime_fixture_compact")[mode]
                compact = expected[key].encode()
                recorder.exact("json", json_wire(raw, kind), compact, label + "/serde")
                typed = recorder.arena(raw, label + "/typed", kind)
                recorder.counts["typed_original_compact_equal"] += 1
                row.update(native_compact_equal=True, compact_sha256=SHA(compact), typed_arena_sha256=SHA(typed))
                if mode == "host":
                    canonical = runtime_bytes(compact)
                    wrapped = recorder.arena(canonical, label + "/wrapped")
                    recorder.identity(wrapped, canonical, label)
                elif mode == "native_jobs":
                    canonical_host = b'{"native_jobs":' + compact + b"," + baseline[1:]
                    canonical = runtime_bytes(canonical_host)
                    recorder.exact("json", json_wire(canonical), canonical, label + "/wrapped-serde")
                    wrapped = recorder.arena(canonical, label + "/wrapped")
                    recorder.identity(wrapped, canonical, label)
                    error = None if expected["native_jobs_valid"] else b"native job profile for host `a`: " + expected["error"]["full_chain"].encode()
                    validation = recorder.validation(wrapped, error, label + "/semantic")
                    row.update(original_native_jobs_valid=expected["native_jobs_valid"], native_semantic_equal=True)
                    if label == "native-complete":
                        samples["valid"] = (canonical, wrapped, validation)
                    if not expected["native_jobs_valid"] and "invalid" not in samples:
                        samples["invalid"] = (canonical, wrapped, validation)
                elif mode == "prefix":
                    recorder.identity(typed, compact, label)
                    if not expected["reached_before_checkpoint"]:
                        validation = recorder.validation(typed, expected["error"]["full_chain"].encode(), label + "/prefix-error")
                        row["original_prefix_error_equal"] = True
                    else:
                        row["original_prefix_success_is_not_full_validation_expectation"] = True
                        recorder.counts["explicit_prefix_success_boundaries"] += 1
            rows.append(row)
            if index % 100 == 0:
                print(json.dumps(dict(completed_original_cases=index + 1, native_calls=recorder.calls)), flush=True)

        # Exact/minus-one capacity and actual cached completion of both growing
        # owners. Identity retains its original atomic CAPACITY result.
        for sample_name, (raw, typed, validation) in samples.items():
            fixtures = [("json", json_wire(raw), raw), ("json", json_wire(raw, operation=2), typed),
                ("identity", arena_wire(typed), hashlib.sha256(raw).digest()),
                ("identity", arena_wire(typed, operation=2), raw),
                ("validation", arena_wire(typed, "validation"), validation)]
            for owner, wire, expected in fixtures:
                for capacity in sorted({0, 31, 32, len(expected) - 1, len(expected), len(expected) + 1}):
                    label = sample_name + "/" + owner + "/capacity" + str(capacity) + "/" + str(WORD(wire, 8))
                    session = Session(recorder, owner, wire, output=capacity)
                    code, value = session.call(label)
                    if capacity >= len(expected):
                        require((code, value) == (len(expected), expected), (label, "exact capacity"))
                    elif owner == "identity" or capacity < 32:
                        require(code == CAPACITY and value == b"\xA5" * capacity, (label, "atomic capacity refusal", hex(code)))
                    else:
                        require(code == GROW and value[:32] == b"HGRWS002" + PACK(2, len(expected), 0),
                                (label, "exact output growth", hex(code), value[:32]))
                        saved = session.workspace.bytes()
                        code2, value2 = session.call(label + "/repeat")
                        require((code2, value2) == (code, value) and session.workspace.bytes() == saved,
                                (label, "cached repeat changed completion"))
                        session.output = session.output.resize(len(expected))
                        require(session.complete(label + "/resume") == (len(expected), expected),
                                (label, "cached completion lost"))
                    controls.append(dict(kind="output-capacity", label=label, code=code))
                for capacity in (0, 32767):
                    label = sample_name + "/" + owner + "/workspace" + str(capacity) + "/" + str(WORD(wire, 8))
                    session = Session(recorder, owner, wire, workspace=capacity)
                    code, value = session.call(label)
                    if owner == "identity":
                        require(code == CAPACITY and value == b"\xA5" * session.output.size, (label, "identity workspace refusal"))
                    else:
                        require(code == GROW and value[:8] == b"HGRWS002" and WORD(value, 8) == 1
                                and WORD(value, 16) > capacity and WORD(value, 24) == 0, (label, "workspace growth"))
                        session.workspace = session.workspace.resize(WORD(value, 16))
                        require(session.complete(label + "/resume") == (len(expected), expected), (label, "work growth completion"))
                    controls.append(dict(kind="workspace-capacity", label=label, code=code))

        raw, typed, _ = samples["valid"]
        # Malformed frames and corruption specifically in the new twentieth
        # field and both new nested struct types must be refused before use.
        for owner, valid in [("json", json_wire(raw)), ("identity", arena_wire(typed)),
                             ("validation", arena_wire(typed, "validation"))]:
            bad = [("empty", b""), ("truncated", valid[:-1]), ("trailing", valid + b"x")]
            for offset in range(0, 40 if owner == "json" else 24, 8):
                changed = bytearray(valid); struct.pack_into("<Q", changed, offset, U64)
                bad.append(("header" + str(offset), bytes(changed)))
            for label, wire in bad:
                code, _ = recorder.invoke(owner, wire, owner + "/malformed/" + label)
                require(code == INVALID, (owner, label, "malformed frame admitted", hex(code)))
                controls.append(dict(kind="malformed-frame", owner=owner, label=label, input_sha256=SHA(wire)))
        root = WORD(typed, 16)
        hosts = WORD(typed, root + 16) + 128
        host = WORD(typed, hosts + 16)
        host_fields = WORD(typed, host + 16)
        native_jobs = host_fields + 19 * 64
        native_fields = WORD(typed, native_jobs + 16)
        pin = native_fields
        pin_fields = WORD(typed, pin + 16)
        mutations = [("host-field-count", host + 24, 19), ("native-type", native_jobs, 999),
            ("native-fields-pointer", native_jobs + 16, len(typed) + 8),
            ("native-field-count", native_jobs + 24, 4), ("pin-type", pin, 999),
            ("pin-fields-pointer", pin + 16, len(typed) + 8), ("pin-field-count", pin + 24, 1),
            ("path-type", pin_fields, 999), ("path-reserved-word", pin_fields + 16, len(typed) + 8),
            ("path-data-pointer", pin_fields + 32, len(typed) + 8), ("path-byte-length", pin_fields + 40, U64),
            ("digest-type", pin_fields + 64, 999), ("digest-reserved-word", pin_fields + 80, len(typed) + 8),
            ("digest-data-pointer", pin_fields + 96, len(typed) + 8), ("digest-byte-length", pin_fields + 104, U64)]
        for label, offset, replacement in mutations:
            changed = bytearray(typed); struct.pack_into("<Q", changed, offset, replacement)
            for owner in ("identity", "validation"):
                code, _ = recorder.invoke(owner, arena_wire(changed, owner), owner + "/new-arena-refusal/" + label)
                require(code == INVALID, (owner, label, "new typed arena corruption admitted", hex(code)))
                controls.append(dict(kind="new-arena-refusal", owner=owner, label=label, arena_sha256=SHA(changed)))
        require(len(rows) == 1406 and sum(row["parsed"] for row in rows) == 1032, "original case coverage differs")
        require(all(path.read_bytes() == raw for path, raw in captures.items()), "actual captured input changed")
        recorder.close()
        report = dict(schema="hepta.runtime.native-jobs-config.qualification.v1", status="PASS_NATIVE_COMPONENTS",
            original_cases=rows, controls=controls, counts=dict(recorder.counts), actual_native_calls=recorder.calls,
            native_calls_raw_sha256=recorder.digest.hexdigest(), native_calls_raw_bytes=recorder.raw_bytes,
            native_calls_gzip_sha256=SHA((args.output / "native-calls.jsonl.gz").read_bytes()),
            source_captures={str(path): dict(bytes=len(raw), sha256=SHA(raw)) for path, raw in captures.items()},
            actual_original_binary_sha256=original["binary"]["sha256"],
            actual_original_observations_sha256=SHA(observation_raw), build_sha256=SHA(build_raw),
            sources_rechecked=True, helper_executed_from_captured_source=True,
            full_startup_regex_domain_qualified=False, installed_owner_lifecycle_qualified=False,
            public_activated=False, elapsed_seconds=time.monotonic() - started)
        (args.output / "RESULT.json").write_bytes(ENCODE(report))
        print(json.dumps({key: value for key, value in report.items() if key not in ("source_captures", "controls", "original_cases")}, sort_keys=True), flush=True)
    except BaseException:
        recorder.close()
        (args.output / "FAILURE.json").write_bytes(ENCODE(dict(traceback=traceback.format_exc(),
            original_cases_completed=len(rows), actual_native_calls=recorder.calls, counts=dict(recorder.counts),
            elapsed_seconds=time.monotonic() - started)))
        raise
    finally:
        for module in modules.values():
            module.close()


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
