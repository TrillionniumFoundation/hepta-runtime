#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay typed Manifest diagnostics against the exact locked Rust derive."""

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tomllib
import mmap
import random
import sys
from types import ModuleType


RUST = r'''
use serde::Deserialize;
use std::{collections::BTreeMap, io::{self, Read, Write}};
MANIFEST

fn main() -> io::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--debug-ranges") {
        let mut start = None;
        let mut previous = 0;
        for number in 128..=0x10ffff {
            if let Some(character) = char::from_u32(number) {
                if format!("{:?}", character.to_string()) != format!("\"{character}\"") {
                    if start.is_none() { start = Some(number); }
                    previous = number;
                } else if let Some(first) = start.take() { println!("{first} {previous}"); }
            }
        }
        if let Some(first) = start { println!("{first} {previous}"); }
        return Ok(());
    }
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    loop {
        let mut extent = [0; 4];
        match input.read_exact(&mut extent) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
        let mut raw = vec![0; u32::from_le_bytes(extent) as usize];
        input.read_exact(&mut raw)?;
        let result = match serde_json::from_slice::<Manifest>(&raw) {
            Ok(value) => { let _ = (&value.schema, &value.files); serde_json::json!({"valid": true}) },
            Err(error) => serde_json::json!({
                "valid": false, "text": error.to_string(), "line": error.line(), "column": error.column(),
                "category": match error.classify() {
                    serde_json::error::Category::Syntax => 1,
                    serde_json::error::Category::Eof => 2,
                    serde_json::error::Category::Data => 3,
                    serde_json::error::Category::Io => 4,
                },
            }),
        };
        writeln!(output, "{result}")?;
    }
    Ok(())
}
'''


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def build_oracle(runtime, output):
    original = (runtime / "src/mcp/hia_controller_release.rs").read_bytes()
    assert sha(original) == "4cdd185f8903e6a3cd7262c41fdf77d079b2fcdd88ece9fdb65bdb590bb15df0"
    text = original.decode()
    start = text.index("#[derive(Deserialize)]\n#[serde(deny_unknown_fields)]\nstruct Manifest {")
    end = text.index("\n}", start) + 2
    source = RUST.replace("MANIFEST", text[start:end]).encode()
    project = output / "oracle"
    (project / "src").mkdir(parents=True)
    (project / "src/main.rs").write_bytes(source)
    declared = tomllib.loads((runtime / "Cargo.toml").read_text())["dependencies"]
    lock = (runtime / "Cargo.lock").read_text()
    pins = {(p["name"], p["version"], p.get("checksum")) for p in tomllib.loads(lock)["package"]}
    dependencies = []
    for name in ("serde", "serde_json"):
        declared_dependency = declared[name]
        requested = declared_dependency if isinstance(declared_dependency, str) else declared_dependency["version"]
        versions = [version for item, version, _ in pins if item == name and version.startswith(requested)]
        assert len(versions) == 1
        attrs = f'version = "={versions[0]}"'
        if isinstance(declared_dependency, dict):
            features = declared_dependency.get("features", [])
            attrs += ", features = " + json.dumps(features)
            if not declared_dependency.get("default-features", True):
                attrs += ", default-features = false"
        dependencies.append(f"{name} = {{ {attrs} }}")
    (project / "Cargo.toml").write_text(
        '[package]\nname = "original-controller-manifest-error"\nversion = "0.0.0"\n'
        'edition = "2024"\n[dependencies]\n' + "\n".join(dependencies) + "\n"
    )
    (project / "Cargo.lock").write_text(lock)
    with (output / "oracle-build.log").open("wb") as log:
        subprocess.run(["cargo", "+1.95.0", "metadata", "--offline", "--format-version", "1"],
                       cwd=project, stdout=subprocess.DEVNULL, stderr=log, check=True)
        subset = tomllib.loads((project / "Cargo.lock").read_text())["package"]
        assert all((p["name"], p["version"], p.get("checksum")) in pins for p in subset if "source" in p)
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked"], cwd=project,
                       stdout=log, stderr=subprocess.STDOUT, check=True)
    return project / "target/debug/original-controller-manifest-error", sha(source)


def oracle_rows(binary, corpus):
    wire = b"".join(struct.pack("<I", len(raw)) + raw for raw in corpus)
    result = subprocess.run([binary], input=wire, capture_output=True, timeout=60, check=True)
    assert not result.stderr
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(rows) == len(corpus)
    return rows


class Guarded:
    def __init__(self, size):
        self.size = size
        page = mmap.PAGESIZE
        usable = (size + page - 1) // page * page
        self.memory = mmap.mmap(-1, usable + 2 * page, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
        base = ctypes.addressof(ctypes.c_char.from_buffer(self.memory))
        libc = ctypes.CDLL(None)
        libc.mprotect.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
        assert libc.mprotect(base, page, 0) == libc.mprotect(base + page + usable, page, 0) == 0
        self.address = base + page + usable - size

    def read(self, size):
        assert 0 <= size <= self.size
        return ctypes.string_at(self.address, size)

    def close(self):
        self.memory.close()


def build_native(runtime, hepta, cold, output):
    sys.path.insert(0, str(runtime / "scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler
    output.mkdir()
    compiler = CurrentServiceCompiler(runtime, hepta, cold, output)
    components = {}
    for name in ("controller_manifest_error", "controller_manifest"):
        source = runtime / "authoring/public_process_v1/staged" / ("public_process_" + name + "_v1.hepta")
        original = source.read_bytes()
        manifest = compiler.compile(name, source)
        metadata = json.loads(manifest.read_bytes())
        binary = manifest.parent / metadata["image"]
        assert source.read_bytes() == original and sha(original) == metadata["source_sha256"]
        assert sha(binary.read_bytes()) == metadata["image_sha256"]
        components[name] = dict(source_sha256=sha(original), manifest=str(manifest.relative_to(output)),
                                manifest_sha256=sha(manifest.read_bytes()), image_sha256=sha(binary.read_bytes()))
    compiler._recheck()
    receipt = dict(status="PASS", components=components, public_route_qualified=False,
                   compiler_admission_sha256=sha((output / "COMPILER_ADMISSION.json").read_bytes()))
    (output / "CONSTRUCTION.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    return output


def load_images(runtime, build):
    receipt = json.loads((build / "CONSTRUCTION.json").read_bytes())
    assert receipt["status"] == "PASS" and not receipt["public_route_qualified"]
    raw = (build / "COMPILER_ADMISSION.json").read_bytes()
    assert sha(raw) == receipt["compiler_admission_sha256"]
    proof = json.loads(raw)
    profile_raw = (runtime / "native/public_hia_service_compiler.json").read_bytes()
    profile = json.loads(profile_raw)
    assert sha(profile_raw) == proof["profile"]["sha256"]
    assert proof["original_complete_admission_executed"] is True
    assert proof["source_identity"]["commit"] == profile["source_commit"]
    assert proof["source_identity"]["tree"] == profile["source_tree"]
    assert proof["compiler"] == profile["compiler"]
    assert len(proof["original_physical_phase_readback"]) == profile["native_cold"]["phase_count"]
    path = runtime / "scripts/hia_native_loader.py"
    source = path.read_bytes()
    assert sha(source) == "367d600d808eaf95fe4e76d8d999b29ba46f1a3969e79fe20b70e23f79a48e96"
    loader = ModuleType("manifest_error_qualification_loader")
    exec(compile(source, str(path), "exec"), loader.__dict__)
    # A qualification-only instance admits the current compiler above.
    # The production loader remains unchanged.
    loader.COMPILER_COMMIT = profile["source_commit"]
    images = {}
    for name, row in receipt["components"].items():
        manifest = build / row["manifest"]
        assert sha(manifest.read_bytes()) == row["manifest_sha256"]
        metadata = json.loads(manifest.read_bytes())
        assert metadata["compiler_commit"] == profile["source_commit"]
        assert metadata["compiler_sha256"] == profile["compiler"]["sha256"]
        assert metadata["source_sha256"] == row["source_sha256"]
        current = runtime / "authoring/public_process_v1/staged" / ("public_process_" + name + "_v1.hepta")
        assert sha(current.read_bytes()) == row["source_sha256"]
        image = loader.NativeModule(manifest, manifest_sha256=row["manifest_sha256"])
        assert image.metadata["image_sha256"] == row["image_sha256"]
        images[name] = image
    return images


def native_call(image, wire, result, work):
    request = ctypes.create_string_buffer(wire, max(1, len(wire)))
    assert len(wire) <= image.metadata["input_capacity"]
    assert result.size <= image.metadata["output_capacity"]
    assert work.size <= image.metadata["workspace_capacity"]
    count = image._entry(ctypes.addressof(request), len(wire), result.address, result.size,
                         work.address, work.size)
    assert request.raw[:len(wire)] == wire
    return count


def request(raw):
    return b"HCMDEQ01" + struct.pack("<QQ", 1, len(raw)) + raw


def diagnostic(image, raw, output, workspace):
    used = native_call(image, request(raw), output, workspace)
    assert 64 <= used <= output.size, (hex(used), raw[:96])
    result = output.read(used)
    magic, status, category, line, column, count, reserved_a, reserved_b = struct.unpack("<8s7Q", result[:64])
    assert magic == b"HCMDEP01" and not reserved_a and not reserved_b and count == used - 64
    if not status:
        assert not any((category, line, column, count))
        return {"valid": True}, result
    assert status == 1 and category in (1, 2, 3)
    return dict(valid=False, text=result[64:].decode(), category=category, line=line, column=column), result


def corpus(runtime):
    rows = [b"", b"null", b"true", b"false", b"0", b"-0", b'"abc"', b"[]", b'["x"]',
            b'["x",{}]', b'["x",{},0]', b'["x",{},]', b'["x",{},', b'["x",{} x]',
            b'["x",{}', b'["x",]', b'["x",', b'{"x"}', b'{"x":', b'{"x",}', b'{"x" ]',
            b'{"x"   }', b'{"x"\r\n:}', b'{"schema":"x","schema"}', b'{"schema":"x","schema":',
            b"{}", b'{"files":{}}', b'{"schema":"x"}', b'{"schema":[]}', b'{"files":[]}',
            b'{"schema":"x","files":{"k":{}}}', b'[0,{}]', b'["x"]x', b'{"schema":"x","files":{}}x',
            b'{"schema":"x","files":{"same":"old","same":"new"}}',
            b'{"schema":"x","files":{"$serde_json::private::RawValue":"arbitrary"}}']
    for depth in (127, 128, 129):
        nested = b"[" * depth + b"0" + b"]" * depth
        rows += [nested, b'{"schema":"x","files":{"k":' + nested + b"}}",
                 b'{"unknown":' + nested + b"}",
                 b'{"schema":"x","schema":' + nested + b",\"files\":{}}"]
    for raw in (b'"abc"', b'{"schema":"x","files":{"key":"pin"}}', b'["x",{"k":"v"}]'):
        rows += [raw[:index] for index in range(len(raw))]
        for index in range(len(raw)):
            rows += [raw[:index] + bytes([byte]) + raw[index+1:] for byte in b'\x00\x1f\xff{}[],:"\\tfn -019ex\r\n']
    values = [b"null", b"true", b"false", b"[]", b"{}", b"1", b"-0", b"-9223372036854775809",
              b"18446744073709551616", b"1e400", b"0e999999999999999999999", b"-1e-99999999999999",
              b"1.234567890123456789123456789", b"1.7976931348623157e308", b"5e-324", b"0.1",
              b"00", b"-", b"1.", b"1e", b"1e+", b"1e-", b"NaN", b"Infinity", b"nul", b"nulx"]
    for value in values:
        rows += [value, b'{"schema":' + value + b',"files":{}}',
                 b'{"schema":"x","files":' + value + b'}', b'{"schema":"x","files":{"key":' + value + b'}}']
    for key in (b'"schema"', b'"files"', b'"sch\\u0065ma"', b'"fil\\u0065s"', b'"other"',
                b'"\\u0000"', b'"quote\\n"', b'"$serde_json::private::RawValue"'):
        for suffix in (b"", b"}", b"   }", b":", b",}", b"\n:", b":null}", b':"v"}'):
            rows += [b"{" + key + suffix, b'{"schema":"x","files":{},' + key + suffix]
    escapes = [b"\\ud800", b"\\udc00", b"\\ud800\\u0000", b"\\ud800x", b"\\ud800\\x1234",
               b"\\ud83d\\ude00", b"\\u123", b"\\uZZZZ", b"\\x", b"\\", b"\xff", b"\xc0\xaf",
               b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\x00", b"\x1f"]
    for value in escapes:
        rows += [b'"' + value + b'"', b'{"schema":"' + value + b'","files":{}}',
                 b'{"' + value + b'":0}', b'{"schema":"x","files":{"' + value + b'":"v"}}']
    points = set(range(128))
    for line in (runtime / "authoring/public_process_v1/controller_manifest_debug_ranges.txt").read_text().splitlines():
        start, end = map(int, line.split())
        points.update((start - 1, start, end, end + 1))
    randomizer = random.Random(0x48434D44)
    points.update(randomizer.randrange(0x110000) for _ in range(1024))
    points = sorted(point for point in points if 0 <= point <= 0x10FFFF and not 0xD800 <= point <= 0xDFFF)
    for point in points:
        text = chr(point)
        rows.append(json.dumps(text, ensure_ascii=False).encode())
        if point < 128 or randomizer.randrange(32) == 0:
            rows += [json.dumps(text, ensure_ascii=True).encode(), json.dumps({text: None}, ensure_ascii=False).encode()]
    for _ in range(512):
        sequence = ''.join(chr(randomizer.choice(points)) for _ in range(8))
        rows.append(json.dumps(sequence, ensure_ascii=False).encode())
    rows += [bytes([value]) for value in range(256)]
    valid = b'{"schema":"x","files":{}}'
    rows += [b'"' + b'a' * 16382 + b'"', b'"' + b'\\u0001' * 2730 + b'"', valid + b' ' * (16384 - len(valid))]
    assert all(len(row) <= 16384 for row in rows)
    return list(dict.fromkeys(rows))


def qualify(runtime, build, output, binary, rows):
    images = load_images(runtime, build)
    image = images["controller_manifest_error"]
    result, work = Guarded(200000), Guarded((1 << 20) + 2 * 16384 + 8)
    typed_result, typed_work = Guarded(131072), Guarded(262144)
    expected = oracle_rows(binary, rows)
    corpus_raw = b"".join((json.dumps(dict(raw_hex=raw.hex(), expected=wanted), sort_keys=True) + "\n").encode()
                          for raw, wanted in zip(rows, expected, strict=True))
    (output / "CORPUS.jsonl").write_bytes(corpus_raw)
    digest = hashlib.sha256()
    mismatches = []
    try:
        for index, (raw, wanted) in enumerate(zip(rows, expected, strict=True)):
            observed, wire = diagnostic(image, raw, result, work)
            digest.update(struct.pack("<I", len(wire)) + wire)
            if observed != wanted:
                mismatches.append(dict(index=index, raw_hex=raw.hex(), expected=wanted, observed=observed))
                if len(mismatches) >= 30:
                    break
            typed = b"HRCFGJ01" + struct.pack("<4Q", 2, 111, 0, len(raw)) + raw
            accepted = native_call(images["controller_manifest"], typed, typed_result, typed_work) != 0xffffffff
            assert accepted == wanted["valid"], ("retained typed parser acceptance", index, raw[:96], wanted)
        (output / "MISMATCHES.json").write_text(json.dumps(mismatches, indent=2, ensure_ascii=False) + "\n")
        assert not mismatches, (len(mismatches), "see MISMATCHES.json")
        controls = 0
        for raw in (b"", b"null", b"{}", b'"\\u0000"', b'{"x"   }', b'["x",{},0]', rows[-1]):
            _, wire = diagnostic(image, raw, result, work)
            for capacity in (0, 63, len(wire) - 1):
                small = Guarded(capacity)
                ctypes.memset(small.address, 0xA5, capacity)
                assert native_call(image, request(raw), small, work) == 0xfffffffe
                assert small.read(capacity) == b"\xa5" * capacity
                small.close()
                controls += 1
            exact = Guarded(len(wire))
            assert native_call(image, request(raw), exact, work) == len(wire)
            assert exact.read(len(wire)) == wire
            exact.close()
            controls += 1
            for size, code in (((1 << 20) + 2 * len(raw) + 7, 0xfffffffe),
                               ((1 << 20) + 2 * len(raw) + 8, len(wire))):
                scratch = Guarded(size)
                ctypes.memset(result.address, 0xA5, result.size)
                assert native_call(image, request(raw), result, scratch) == code
                assert result.read(result.size) == b"\xa5" * result.size if code == 0xfffffffe else result.read(code) == wire
                scratch.close()
                controls += 1
        for raw in (b"", b"HCMDEQ01", b"invalid!" + struct.pack("<QQ", 1, 0),
                    b"HCMDEQ01" + struct.pack("<QQ", 2, 0), b"HCMDEQ01" + struct.pack("<QQ", 1, 1),
                    request(b" " * 16385)):
            ctypes.memset(result.address, 0xA5, result.size)
            assert native_call(image, raw, result, work) == 0xffffffff
            assert result.read(result.size) == b"\xa5" * result.size
            controls += 1
        return dict(cases=len(rows), semantic_comparisons=len(rows), typed_acceptance_crosschecks=len(rows),
                    native_diagnostic_calls=len(rows) + 55, resource_and_frame_controls=controls,
                    corpus_sha256=sha(corpus_raw),
                    diagnostic_stream_sha256=digest.hexdigest())
    finally:
        for buffer in (result, work, typed_result, typed_work):
            buffer.close()
        for loaded in images.values():
            loaded.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--hepta", type=Path)
    parser.add_argument("--cold", type=Path)
    parser.add_argument("--native", type=Path)
    args = parser.parse_args()
    args.output.mkdir()
    oracle, source_pin = build_oracle(args.runtime, args.output)
    ranges = subprocess.run([oracle, "--debug-ranges"], capture_output=True, check=True, timeout=30)
    assert not ranges.stderr
    assert ranges.stdout == (args.runtime / "authoring/public_process_v1/controller_manifest_debug_ranges.txt").read_bytes()
    (args.output / "rust-debug-ranges.txt").write_bytes(ranges.stdout)
    native = args.native or build_native(args.runtime, args.hepta, args.cold, args.output / "native")
    rows = corpus(args.runtime)
    result = qualify(args.runtime, native, args.output, oracle, rows)
    result.update(status="PASS", original_source_sha256=source_pin, original_binary_sha256=sha(oracle.read_bytes()),
                  construction_sha256=sha((native / "CONSTRUCTION.json").read_bytes()),
                  rust_debug_ranges_sha256=sha(ranges.stdout), public_route_qualified=False,
                  typed_manifest_diagnostic_text_qualified=True,
                  configured_serde_json_features=tomllib.loads((args.runtime / "Cargo.toml").read_text())["dependencies"]["serde_json"]["features"],
                  original_cargo_lock_sha256=sha((args.runtime / "Cargo.lock").read_bytes()),
                  oracle_cargo_lock_sha256=sha((args.output / "oracle/Cargo.lock").read_bytes()))
    (args.output / "QUALIFICATION.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
