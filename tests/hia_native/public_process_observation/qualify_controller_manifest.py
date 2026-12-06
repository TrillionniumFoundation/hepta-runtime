#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the typed HIA manifest and role plan with the pinned Rust startup."""

import argparse
import ctypes
import json
from pathlib import Path

from qualify_binding import encode, pack, sha, word
from qualify_preflight import load_images
import qualify_controller_role_file as role


INVALID = 0xFFFFFFFF
SHORT = 0xFFFFFFFE


def typed(image, carrier, payload):
    request = b"HRCFGJ01" + pack(2, 111, 0, len(payload)) + payload
    out, work = carrier.Guarded(131072), carrier.Guarded(262144)
    used = image.call(request, out, work)
    if used == INVALID:
        return None
    assert 136 <= used <= out.size, hex(used)
    arena = ctypes.string_at(out.address, used)
    assert arena[:8] == b"HRCFGA01" and word(arena, 8) == used and word(arena, 24) == 111
    return arena


def plan(image, carrier, arena):
    out, work = carrier.Guarded(1024), carrier.Guarded(1024)
    request = b"HCMAQ001" + arena
    used = image.call(request, out, work)
    assert 48 <= used <= out.size, (hex(used), sha(arena))
    reply = ctypes.string_at(out.address, used)
    assert reply[:8] == b"HCMAR001"
    status, version, protocol, bits, count = (word(reply, i) for i in (8, 16, 24, 32, 40))
    assert used == 48 + 24 * count
    rows = []
    for at in range(48, used, 24):
        ordinal, start, size = (word(reply, at + i) for i in (0, 8, 16))
        assert start + size <= len(arena), (ordinal, start, size)
        rows.append((ordinal, arena[start:start+size].decode() if start else None))
    return dict(status=status, version=version, protocol=protocol, flags=bits, roles=rows)


def encode_schema(version):
    return f"hepta.hia.mcp.controller.v{version}"


def selected(version):
    names = list(range(1, 12))
    for lower, role_id in ((2, 12), (4, 13), (25, 14)):
        if version >= lower:
            names.append(role_id)
    if version == 26:
        names.extend(range(15, 20))
    return names


def test_manifest(image, carrier, original, path, payload):
    path.write_bytes(payload)
    original_result = role.original(original, path, sha(payload))
    arena = typed(image, carrier, payload)
    return original_result, plan(image, carrier, arena) if arena is not None else None


def original_flags(stock):
    return (int(stock["witness"]) | (int(stock["lifecycle_owner"]) << 1)
            | (int(stock["terminal_artifacts"]) << 2) | (int(stock["protocol"] == 26) << 3))


def comparisons(carrier, image, oracle, path, names, pinned):
    result = []
    for version in range(1, 27):
        picks = selected(version)
        payload = encode(dict(schema=encode_schema(version), files={names[n]: pinned[n] for n in picks}))
        original, observed = test_manifest(image, carrier, oracle, path, payload)
        assert observed == dict(status=0, version=version, protocol=original["protocol"],
                                flags=original_flags(original), roles=[(n, pinned[n]) for n in picks]), (
            version, original, observed)
        assert set(original["images"]) == {names[n] for n in picks[1:]}
        result.append(dict(name=f"schema-v{version}", original=original["protocol"], plan=observed))

    complete = {names[n]: pinned[n] for n in selected(26)}
    valid_files = encode(complete)
    valid = encode(dict(schema=encode_schema(26), files=complete))
    object_tail = b'"files":' + valid_files + b'}'
    unknown = [
        ("future-v27", b'{"schema":"hepta.hia.mcp.controller.v27",' + object_tail, "schema"),
        ("leading-zero", b'{"schema":"hepta.hia.mcp.controller.v026",' + object_tail, "schema"),
        ("schema-suffix", b'{"schema":"hepta.hia.mcp.controller.v26x",' + object_tail, "schema"),
        ("schema-leading-plus", b'{"schema":"hepta.hia.mcp.controller.v+26",' + object_tail, "schema"),
        ("unrelated-schema", b'{"schema":"other",' + object_tail, "schema"),
        ("invalid-role-count", encode(dict(schema=encode_schema(26), files={"other": "pin"})), "inventory"),
        ("duplicate-schema", b'{"schema":"x","schema":"hepta.hia.mcp.controller.v26",' + object_tail, "typed"),
        ("duplicate-files", b'{"schema":"hepta.hia.mcp.controller.v26","files":{},' + object_tail, "typed"),
        ("unknown-top-level", b'{"extra":null,"schema":"hepta.hia.mcp.controller.v26",' + object_tail, "typed"),
        ("schema-null", b'{"schema":null,' + object_tail, "typed"),
        ("missing-schema", b'{' + object_tail, "typed"),
        ("missing-files", b'{"schema":"hepta.hia.mcp.controller.v26"}', "typed"),
        ("file-value-null", b'{"schema":"hepta.hia.mcp.controller.v26","files":{"bogus":null}}', "typed"),
        ("file-value-raw-map", b'{"schema":"hepta.hia.mcp.controller.v26","files":{"x":{"$serde_json::private::RawValue":"\\"pin\\""}}}', "typed"),
        ("typed-map-array", b'{"schema":"hepta.hia.mcp.controller.v26","files":[["k","v"]]}', "typed"),
        ("spurious-array-field", b'["hepta.hia.mcp.controller.v26",' + valid_files + b',0]', "typed"),
        ("trailing-bytes", valid + b'x', "typed"),
        ("mismatched-close", valid[:-1] + b']', "typed"),
        ("invalid-utf8", b'{"schema":"\xff",' + object_tail, "typed"),
        ("invalid-surrogate", b'{"schema":"\\ud800",' + object_tail, "typed"),
        ("file-duplicate-invalid-value", b'{"schema":"hepta.hia.mcp.controller.v26","files":{"k":false,"k":"valid"}}', "typed"),
        ("literal-field-in-map", encode(dict(schema=encode_schema(26), files=complete | {"files": "pin"})), "inventory"),
        ("manifest-extent-plus-one", valid + b' ' * (16385 - len(valid)), "extent"),
    ]
    for name, payload, expected in unknown:
        stock, observed = test_manifest(image, carrier, oracle, path, payload)
        assert "error" in stock, (name, stock)
        if expected == "schema":
            assert observed["status"] == 1 and stock["error"] == "invalid installed HIA controller schema"
        elif expected == "inventory":
            assert observed["status"] == 2 and stock["error"] == "invalid installed HIA controller role inventory"
        else:
            assert observed is None, (name, stock, observed)
        result.append(dict(name=name, original=stock["error"], plan=observed))

    ordered = [(n, pinned[n]) for n in range(1, 20)]
    escaped = valid.replace(b'"schema"', b'"sch\\u0065ma"').replace(b'controller.v26', b'controller.\\u007626')
    pin_encoded = json.dumps(pinned[17]).encode()
    duplicate = (b'{"schema":"hepta.hia.mcp.controller.v26","files":{"hia-job-observation":"incorrect",'
                 + valid_files[1:] + b'}')
    assert pin_encoded in duplicate
    last_empty = (b'{"schema":"hepta.hia.mcp.controller.v26","files":' + valid_files[:-1]
                  + b',"hia-job-observation":""}}')
    for name, payload in (
        ("escaped-schema-field-and-value", escaped),
        ("exact-manifest-extent", valid + b' ' * (16384 - len(valid))),
        ("typed-struct-sequence", b'["hepta.hia.mcp.controller.v26",' + valid_files + b']'),
        ("map-duplicate-last-wins", duplicate),
        ("map-duplicate-empty-last-value-is-present", last_empty),
    ):
        stock, observed = test_manifest(image, carrier, oracle, path, payload)
        if name.endswith("is-present"):
            assert stock["error"] == "invalid HIA controller role hia-job-observation"
            assert observed["roles"][16] == (17, "")
        else:
            assert observed["roles"] == ordered and stock["protocol"] == 26
        result.append(dict(name=name, original=stock.get("error", "admitted"), plan=observed))

    for name, change in (
        ("late-role-missing", {}),
        ("earlier-bad-pin-precedes-late-missing-role", {names[2]: "bad pin"}),
        ("bad-catalog-pin-precedes-late-missing-role", {names[1]: "bad pin"}),
    ):
        altered = complete | {"wrong-role-at-same-count": "unused"} | change
        altered.pop(names[19])
        stock, observed = test_manifest(image, carrier, oracle, path, encode({"schema": encode_schema(26), "files": altered}))
        expected = [*change][0] if change else None
        assert stock["error"] == (f"invalid HIA controller role {expected}" if expected else
                                  "missing installed HIA controller role")
        assert observed["status"] == 0 and observed["roles"][-1] == (19, None)
        assert observed["roles"][0] == (1, altered[names[1]])
        assert observed["roles"][1] == (2, altered[names[2]])
        result.append(dict(name=name, original=stock["error"], plan=observed))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "native", "carrier", "receipt", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir()
    receipt = json.loads(args.receipt.read_bytes())
    reference = receipt["runtime_references"]
    role_receipt = args.runtime / ("authoring/public_process_v1/staged/"
                                  "public_process_controller_role_file_v1_composition.json")
    assert sha(role_receipt.read_bytes()) == next(value for key, value in reference.items()
                                                  if key.endswith(role_receipt.name))
    roles = json.loads(role_receipt.read_bytes())
    names = roles["role_order"]
    # Extend only the comparator's output envelope; the original Release::load,
    # typed manifest, helper seal, and exact source pins remain unchanged.
    base = 'json!({"catalog":hia_contract::sha256(&release.catalog), "images":images})'
    extended = ('json!({"catalog":hia_contract::sha256(&release.catalog), "images":images, '
                '"protocol": release.supervisor_protocol, "witness": release.witness, '
                '"lifecycle_owner": release.lifecycle_owner, "terminal_artifacts": release.terminal_artifacts.is_some()})')
    assert role.RUST.count(base) == 1
    role.RUST = role.RUST.replace(base, extended)
    stock, stock_source = role.oracle(args.runtime, args.output, roles["runtime_references"])
    carrier, images = load_images(args.native, args.carrier)
    image = images["controller_manifest"]
    catalog = (args.runtime / "src/mcp/hia_tool_catalog.json").read_bytes()
    fixture = role.executable(args.output)
    release = args.output / "private-installed-role-contents"
    release.mkdir()
    pins = [None]
    for name, raw in zip(names[1:], [catalog] + [fixture] * 18, strict=True):
        (release / name).write_bytes(raw)
        pins.append(sha(raw))
    path = release / names[0]
    result = comparisons(carrier, image, stock, path, names, pins)
    assert image.call(b"notvalid", carrier.Guarded(1024), carrier.Guarded(1024)) == INVALID
    assert image.call(b"HCMAQ001", carrier.Guarded(1024), carrier.Guarded(1024)) == INVALID
    arena = typed(image, carrier, path.read_bytes())
    assert image.call(b"HCMAQ001" + arena, carrier.Guarded(47), carrier.Guarded(1024)) == SHORT
    for native in images.values():
        native.close()
    (args.output / "QUALIFICATION.json").write_text(json.dumps(dict(
        status="PASS", cases=result, stock_original_source_sha256=stock_source,
        stock_original_binary_sha256=sha(stock.read_bytes()), public_route_qualified=False,
        rejected_typed_diagnostic_text_qualified=False,
    ), indent=2, sort_keys=True) + "\n")
    print(f"{len(result)} typed and startup-policy comparisons; 3 ABI controls")


if __name__ == "__main__":
    main()
