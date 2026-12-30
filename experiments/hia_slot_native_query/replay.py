# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build and test one native slot query in a new private directory."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from author import generate, LEDGER, CATALOG

COMPILER = "b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"
COMMANDS = {
    "selector": "bd02cb0de4024846b51bfa5511a068c7742fe7317c3511ccf3279a49711dd815",
    "selector-again": "b7eeb02560cb6afc48002030fefb8413b97d885a83702b81869485a80fa174ad",
    "bounded3": "f7fe3276bd5e34ab784c4acd3584c0d747e3b327160e07d5e126057f5d557501",
}
# Each tuple records the original source, flat image and object.
EXTRA = {
    "slot_ledger": (LEDGER["source_sha256"], LEDGER["image_sha256"],
                    "d24d04541235bc1cdab547f371572b9c9a9d3cad1caf8cce7d37fc0f87596388"),
    "slot_status_result": ("874a149513cb364c4716bef05d97f1b32d274cf574a101c8a740052243f60194",
                           "ee22d73ea35a7d116f1999e00b294e799a8d4b5675f679b50b1b086391abc380",
                           "c5d0b0ef21f42501387ef09ef7df7366c00c2fcfbd77ab5dd530fe30e66edfda"),
    "frame": ("35bf8f98f575a40ec7f496a3095a28f0b5808d20a6ac5a560bb1147e2deb696a",
              "be6c5b7a3292cd8ef5b4275430cb9e37af4ba90956be3b1d3869fe0c0d1bad09",
              "120bb7e073bb4c283c258c1ef9e381e4248139f767ac1acb5d52544c358fc696"),
}
MODULES = {"ledger": "slot_ledger", "result": "slot_status_result", "frame": "frame",
           "sdk": "mcp_sdk_request", "input": "mcp_input_diagnostic", "output": "agent_response_schema"}
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    raw = path.read_bytes()
    require(path == path.resolve(strict=True) and digest(raw) == expected, "wrong identity: " + path.name)
    return raw


def execute(work, *argv, data=b""):
    process = subprocess.run(argv, cwd=work, input=data, env=ENV, capture_output=True, timeout=20)
    require(not process.returncode and not process.stderr, (str(argv[0]), process.returncode, process.stderr[:500]))
    return process.stdout


def build(hepta, commands, work):
    from tools.qualify_hia_selfhost import inspect_selfhost_object, profile_source
    inventory = checked(hepta / "experiments/hia_wide_direct/native.list",
                        "f8cf254f984ac241abe9e12f7c1121a51418eccd9416b1f2c7aeb923b28497d0")
    pins = {name: (profile, source, flat, obj) for name, profile, source, flat, obj
            in (row.split() for row in inventory.decode().splitlines())}
    for name, values in EXTRA.items():
        pins[name] = ("ordinary", *values)
    for name, expected in COMMANDS.items():
        path = work / name
        path.write_bytes(checked(commands / name, expected))
        path.chmod(0o500)
    products, flats, objects = {}, {}, []
    for role, name in MODULES.items():
        profile, source_sha, raw_sha, object_sha = pins[name]
        directory = HERE if role == "frame" else hepta / "examples/hia_bootstrap"
        source = checked(directory / (name + ".hepta"), source_sha)
        if role == "frame":
            require(generate(hepta) == source, "HIA adapter no longer reproduces")
        require(profile == ("HBR1" if role in {"sdk", "input"} else "ordinary"), "wrong profile")
        replies = []
        for mode, target, identity in ((b"f", source, raw_sha),
                                       (b"o", profile_source(source, "selfhost_elf"), object_sha)):
            data = (mode.upper() if profile == "HBR1" else mode) + source
            frame = execute(work, "./selector", data=data)
            require(frame == execute(work, "./selector-again", data=data)
                    and frame == (b"HBR1" if profile == "HBR1" else b"") + target, "framing mismatch")
            body = execute(work, "./bounded3", data=frame)
            require(digest(body) == identity, "native output differs: " + role)
            replies.append(body)
        flat, obj = replies
        require(inspect_selfhost_object(obj)["text_sha256"] == raw_sha, "object text differs")
        (work / (name + ".original.o")).write_bytes(obj)
        target = role + ".o"
        symbol = "slot_" + role
        execute(work, "objcopy", "--redefine-sym", "f0=" + symbol, name + ".original.o", target)
        objects.append(target)
        flats[symbol] = flat
        products[role] = {"program": name, "profile": profile, "source_sha256": source_sha,
                          "object_sha256": object_sha, "flat_sha256": raw_sha, "flat_bytes": len(flat)}
    bridge = (HERE / "query.c").read_bytes()
    (work / "query.c").write_bytes(bridge)
    execute(work, "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-O2",
            "-fPIE", "-pie", "-Wl,-z,defs,-z,noexecstack,-z,relro,-z,now,--build-id=none",
            "query.c", *objects, "-l:libsqlite3.so.0", "-o", "slot-query")
    # Resolve the final executable's virtual and file addresses independently.
    table = execute(work, "readelf", "-WS", "slot-query")
    section = re.search(rb"\] \.text\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", table)
    require(section is not None, "missing executable text")
    base, file_offset, size = (int(x, 16) for x in section.groups())
    libraries = sorted(name.decode() for name in re.findall(rb"\(NEEDED\).*?\[(.*?)\]",
                       execute(work, "readelf", "-d", "slot-query")))
    require(libraries == ["libc.so.6", "libsqlite3.so.0"], "unexpected direct runtime library")
    symbols = execute(work, "nm", "--defined-only", "slot-query")
    executable = (work / "slot-query").read_bytes()
    for name, flat in flats.items():
        match, = re.findall(rb"^([0-9a-f]+) T " + name.encode() + rb"$", symbols, re.M)
        relative = int(match, 16) - base
        offset = file_offset + relative
        require(0 <= relative <= size - len(flat) and executable[offset:offset+len(flat)] == flat,
                "linked HIA bytes changed: " + name)
    return {"products": products, "linked_images_identical": len(flats),
            "direct_dependencies": libraries, "total_hia_text_bytes": sum(map(len, flats.values())),
            "driver_sha256": digest(bridge), "executable_sha256": digest(executable)}


def fixture(service):
    from hepta.hia_agent_store import wire
    maximum = str((1 << 64) - 1)
    rows = [("zero", "0", "0", 0), ("leased", maximum, "7", 13),
            ("epoch-max", "0", maximum, 1), ("generation", "01", "7", 0),
            ("epoch", "0", str(1 << 64), 0), ("artifact", "0", "1", 0), ("missing", "0", "1", 0)]
    with service.store.transaction():
        db = service.store.db
        for slot, gen, epoch, leases in rows:
            artifact = {"id": slot, "sha256": digest(slot.encode()), "uri": "hia://artifacts/" + slot}
            if slot == "artifact":
                del artifact["sha256"]
            raw = wire(artifact).decode()
            db.execute("INSERT INTO slots VALUES (?,?,?,?,?)", (slot, "local-context", gen, epoch, "fixture-abi"))
            if slot != "missing":
                db.execute("INSERT INTO versions VALUES (?,?,?)", (slot, gen, raw))
            if slot == "leased":
                db.execute("INSERT INTO versions VALUES (?,?,?)", (slot, "1", raw))
            for i in range(leases + 1):
                generation = "1" if slot == "leased" and i % 2 else gen
                db.execute("INSERT INTO leases VALUES (?,?,?,?,?)",
                           (f"{slot}-{i}", slot, generation, raw, int(i < leases)))


def check_calls(hepta, compiler, work, executable_sha):
    from hepta.hia_agent_service import HIAAgentService
    from hepta.hia_agent_store import wire
    from hepta.hia_slot_ledger_native import SELECTOR
    from tests.test_hia_slot_ledger_native import SlotLedgerNativeTests as Ledger
    from jsonschema import Draft202012Validator
    catalog = json.loads(checked(hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", CATALOG))
    definition = catalog["tools"][11]
    require(definition["name"] == "hia_slot_status", "unexpected schema ordinal")
    validator = Draft202012Validator(definition["outputSchema"])
    def arguments(slot):
        return {"catalog_sha256": CATALOG, "request_key": "local-" + slot, "target_slot": slot}
    def request(args, name="hia_slot_status"):
        return wire({"id": 1, "jsonrpc": "2.0", "method": "tools/call",
                     "params": {"name": name, "arguments": args}})
    reference = {}
    db_dir = work / "fixture"
    with patch.dict(os.environ, {"HEPTA_HIA_SLOT_LEDGER_DEVELOPMENT_COMPILER": str(compiler)}):
        Ledger.setUpClass()
    try:
        with patch.dict(os.environ, {SELECTOR: str(Ledger.manifest)}):
            service = HIAAgentService(db_dir)
            try:
                require(service.catalog_sha256 == CATALOG and service._slot_result is None
                        and service._slot_ledger.image._observation_identity() == LEDGER,
                        "unexpected reference component")
                fixture(service)
                for slot in ("absent", "zero", "leased", "epoch-max"):
                    args = arguments(slot)
                    observed = service._observe_slot(slot, service._slot_ledger.snapshot_result_observation)
                    result = service._reference_slot_status_result(args, observed)
                    source, present = service._reference_slot_snapshot_with_presence(slot)
                    require(observed.snapshot == source and observed.present is present,
                            "independent hosted observation differs")
                    expected = {"contract_version": "hepta.hia.agent-native.v1", "status": "completed",
                                "request_id": "slot-local", "result": result}
                    validator.validate(expected)
                    reference[slot] = wire(expected)
                require(service.store.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0,
                        "fixture checkpoint failed")
            finally:
                service.close()
    finally:
        Ledger.tearDownClass()
    database = db_dir / "state.sqlite3"
    require(sorted(p.name for p in db_dir.glob("state.sqlite3*")) == ["state.sqlite3"], "unexpected WAL state")
    before = digest(database.read_bytes())
    database.chmod(0o400)
    def query(raw):
        checked(work / "slot-query", executable_sha)
        return subprocess.run([work / "slot-query"], input=raw, cwd=db_dir, env={"PATH": ""},
                              capture_output=True, timeout=10)
    passed, refused = {}, {}
    for slot, expected in reference.items():
        raw = request(arguments(slot))
        result = query(raw)
        require(result.returncode == 0 and not result.stderr and result.stdout == expected,
                ("reference mismatch", slot, result.returncode, result.stderr))
        validator.validate(json.loads(result.stdout))
        body = json.loads(expected)["result"]
        passed[slot] = {"request_sha256": digest(raw), "envelope_sha256": digest(expected),
                        "present": body["present"], "current": body["current"], "leases": body["in_flight_leases"],
                        "receipt_sha256": body["native_observation"]["slot_ledger"]["receipt_sha256"]}
    good = arguments("zero")
    cases = {
        "other_tool": (request(good, "unknown"), "projection 0"),
        "missing_key": (request({k:v for k,v in good.items() if k != "request_key"}), "input 125"),
        "extra_field": (request({**good, "execute": True}), "input 115"),
        "wrong_catalog": (request({**good, "catalog_sha256": "f"*64}), "target 0"),
        "retired_catalog": (request({**good, "catalog_sha256":
            "96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"}), "target 0"),
        "wrong_id": (request(good).replace(b'"id":1', b'"id":2'), "projection 0"),
        "noncanonical_arguments": (request(good).replace(b'"target_slot":', b'"target_slot": '), "target 0"),
        "leading_zero_generation": (request(arguments("generation")), "result 4294967244"),
        "overflow_epoch": (request(arguments("epoch")), "result 4294967245"),
        "incomplete_artifact": (request(arguments("artifact")), "output 1"),
        "absent_version": (request(arguments("missing")), "sqlite 0"),
        "over_limit": (b" " * 4097, "extent 4097"),
    }
    for label, (raw, reason) in cases.items():
        result = query(raw)
        require(result.returncode == 2 and not result.stdout and result.stderr == (reason + "\n").encode(),
                ("unexpected refusal", label, result.returncode, result.stderr))
        refused[label] = reason
    require(digest(database.read_bytes()) == before and
            sorted(p.name for p in db_dir.glob("state.sqlite3*")) == ["state.sqlite3"], "fixture changed")
    (work / "request.json").write_bytes(request(arguments("leased")))
    (work / "reference.json").write_bytes(reference["leased"])
    return {"native_matches_reference": passed, "empty_stdout_on_refusal": refused,
            "database_unchanged": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("hepta-root", "runtime-root", "commands", "work"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    require(not any(key.startswith("HEPTA_HIA_") for key in os.environ), "clear HIA selections")
    hepta, runtime, commands = [p.resolve(strict=True) for p in
                               (args.hepta_root, args.runtime_root, args.commands)]
    work = args.work.resolve()
    require(all(p not in work.parents for p in (hepta, runtime, commands, HERE)), "use private scratch output")
    os.umask(0o077)
    checked(runtime / "src/mcp/hia_tool_catalog.json", CATALOG)
    checked(hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", CATALOG)
    checked(hepta / "docs/HIA_SELFHOST_CORE_SUPPORT.json",
            "64b3c64bf9d77bc6a635e6e979a2fcd2be8afeb20fbe292eb684045f36ccc1c3")
    compiler = commands / "bounded.flat"
    checked(compiler, COMPILER)
    sys.path.insert(0, str(hepta))
    from tools.build_hia_json_preflight import current_sources
    files = current_sources()
    work.mkdir(mode=0o700)
    images = build(hepta, commands, work)
    result = check_calls(hepta, compiler, work, images["executable_sha256"])
    require(current_sources() == files, "Hepta inputs changed")
    checked(compiler, COMPILER)
    checked(runtime / "src/mcp/hia_tool_catalog.json", CATALOG)
    print(json.dumps({"schema": "hepta.slot.local-query.v1", "scope": "offline_snapshot_for_test_only",
        "catalog_sha256": CATALOG, "ledger_fixture": LEDGER, "native_query_requires_python": False,
        "installed_service_observed": False, "mcp_endpoint_qualified": False,
        "production_route_registered": False, **images, **result}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
