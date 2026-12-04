#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute inventory HIA machine code against the exact installed original."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess

support = runpy.run_path(str(Path(__file__).with_name("test_ssh_proxy_policy.py")))
words = support["words"]
ABSENT = (1 << 64) - 1


def request(raw, peer, port=None, op=1):
    name = peer.encode()
    override = port if port is not None else ABSENT
    return b"HSINVR01" + words(op, override, len(name)) + name[:64].ljust(64, b"\0") + raw


def fingerprint(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def lexical(oracle, raw):
    if len(raw) > 262144:
        return False
    try:
        json.loads(raw.decode("utf-8"), object_pairs_hook=oracle["_unique_object"])
    except (ValueError, RecursionError):
        return False
    return True


def fixture_document(address="192.0.2.1", additions=b"", extra=b""):
    row = b'{"transport":"ethernet","address":"' + address.encode() + b'"' + additions + b'}'
    return b'{"version":1,"peers":{"fixture":{"endpoints":[' + row + b']}' + extra + b'}}'


def suite(main, corpus):
    yield "installed", main.read_bytes(), "main", None
    for index, raw in enumerate((
        fixture_document("::ffff:224.1.1.1"),
        fixture_document("::ffff:0.0.0.0"),
        fixture_document("::ffff:169.254.6.9"),
        fixture_document("::ffff:169.254.6.9", b',"interface":"eth0"'),
        fixture_document("::1", b',"source":"::ffff:169.254.6.9","interface":"eth0"'),
        fixture_document("1:2:3:4:5:6:7:8"), fixture_document("1:2:3:4:5:6:7::"),
        fixture_document("1:2:3:4:5:6:7:8::"), fixture_document("::1:2:3:4:5:6:7:8"),
        fixture_document("1:2::3::4"), fixture_document("fe80:1:2:3:4:5::", b',"interface":"eth0"'),
        fixture_document("::192.0.2.1"), fixture_document("::192.0.02.1"),
        fixture_document(extra=rb',"unused":{"\ud800":1,"\ud800":2}'),
        fixture_document(extra=rb',"unused":{"\ud800":1,"\ud801":2}'),
        fixture_document(extra=rb',"unused":{"\ud83d\ude00":1,"' + "😀".encode() + b'":2}'),
        fixture_document(extra=b',"unused":{"\xed\xa0\x80":1}'),
        fixture_document(extra=b',"unused":' + b'[' * 8000 + b'0' + b']' * 8000),
        fixture_document(extra=b',"unused":' + b'9' * 4300),
        fixture_document(extra=b',"unused":' + b'9' * 4301),
        fixture_document(extra=b',"unused":' + b'9' * 4301 + b'e-4300'),
        fixture_document(extra=b',"unused":[NaN,Infinity,-Infinity]'),
        fixture_document(extra=b',"unused":[NaN,]'),
        fixture_document(extra=b',"unused":{"float":1e-}'),
        fixture_document(extra=b',"unused":[00]'),
        fixture_document(extra=b',"unused":{"a":1,}'),
    )):
        yield f"extra-{index:02d}", raw, "fixture", None
    if corpus:
        records = json.loads((corpus / "RESULT.json").read_bytes())["cases"]
        for name, row in records.items():
            argv = row["argv"]
            port = int(argv[argv.index("--port") + 1]) if "--port" in argv else None
            yield name, (corpus / f"{name}.json").read_bytes(), argv[argv.index("--peer") + 1], port


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("elf", "policy-elf", "original", "inventory", "evidence"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--corpus", type=Path)
    args = parser.parse_args()
    args.elf = args.elf.resolve(strict=True)
    args.policy_elf = args.policy_elf.resolve(strict=True)
    if fingerprint(args.original) != support["ORIGINAL"]:
        parser.error("the exact original selector is required")
    oracle = runpy.run_path(str(args.original))
    work = args.evidence
    work.mkdir(mode=0o700)
    results = {}
    for name, raw, peer, port in suite(args.inventory, args.corpus):
        native_in = request(raw, peer, port)
        lexical_in = request(raw, peer, port, op=0)
        original_in = work / f"{name}.json"
        original_in.write_bytes(raw)
        (work / f"{name}.input").write_bytes(native_in)
        try:
            ordered, total = oracle["load_peer"](original_in, peer, port)
        except (ValueError, OSError, OverflowError, RecursionError) as error:
            expected = sorted_expected = None
            (work / f"{name}.oracle").write_text(f"{type(error).__name__}: {error}\n",
                                                 encoding="utf-8", errors="backslashreplace")
        else:
            supplied = sorted(ordered, key=lambda row: row["original_order"])
            expected = b"HSPPRQ01" + words(0, support["bits"](total), len(ordered))
            expected += b"".join(support["endpoint"](row) for row in supplied)
            sorted_expected = b"HSPPRP01" + words(0, len(ordered), support["bits"](total))
            sorted_expected += b"".join(support["endpoint"](row, expected=True) for row in ordered)
            (work / f"{name}.oracle").write_bytes(expected)
        returned = subprocess.run([str(args.elf)], input=native_in, timeout=8, capture_output=True)
        (work / f"{name}.output").write_bytes(returned.stdout)
        (work / f"{name}.stderr").write_bytes(returned.stderr)
        scalar = subprocess.run([str(args.elf)], input=lexical_in, timeout=8, capture_output=True)
        (work / f"{name}.lexical-input").write_bytes(lexical_in)
        (work / f"{name}.lexical-output").write_bytes(scalar.stdout)
        (work / f"{name}.lexical-stderr").write_bytes(scalar.stderr)
        expected_lexical = lexical(oracle, raw)
        lexical_match = (scalar.returncode == 0 and len(scalar.stdout) == 16
                         and scalar.stdout.startswith(b"HSINVJ01")) if expected_lexical else (
                         scalar.returncode > 0 and not scalar.stdout)
        policy_code = None
        if expected is None:
            matched = returned.returncode > 0 and not returned.stdout
        else:
            matched = returned.returncode == 0 and returned.stdout == expected
            if matched:
                ordered_result = subprocess.run([str(args.policy_elf)], input=returned.stdout,
                                                timeout=8, capture_output=True)
                policy_code = ordered_result.returncode
                (work / f"{name}.ordered").write_bytes(ordered_result.stdout)
                (work / f"{name}.policy-stderr").write_bytes(ordered_result.stderr)
                matched = policy_code == 0 and ordered_result.stdout == sorted_expected
        results[name] = {"original_admitted": expected is not None, "inventory_exit": returned.returncode,
                         "original_lexical": expected_lexical, "lexical_exit": scalar.returncode,
                         "policy_exit": policy_code,
                         "matched": matched and lexical_match and not returned.stderr and not scalar.stderr}
    failed = [name for name, row in results.items() if not row["matched"]]
    report = {"status": "FAIL" if failed else "PASS", "original_sha256": fingerprint(args.original),
              "actual_inventory_elf_sha256": fingerprint(args.elf), "actual_policy_elf_sha256": fingerprint(args.policy_elf),
              "cases": results, "failed": failed}
    (work / "RESULT.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{report['status']}: {len(results)} inventory cases; mismatches: {failed}")
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
