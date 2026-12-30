# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare two pinned native HIA slot result programs without installing a route."""
import argparse
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from unittest.mock import patch

HEPTA = "b02a624f1e3d387968b826433644f0ba6c47061b"
RUNTIME = "0d16ac6684deffd6340f24a3d7de3067c58bc88d"
COMPILER = "b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"
CATALOG = "e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9"
RETIRED = "96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"
OLD = "hia/native/public_hia_slot_status_result_v1.hepta"
NEW = "examples/hia_bootstrap/slot_status_result.hepta"
RUNTIME_INPUTS = {
    OLD: "8dd62b3183a210c4c46738ffb4ca24945a730bfb657807da150b9a2e8899758b",
    "src/mcp/hia_tool_catalog.json": CATALOG,
    "scripts/check_hia_rewrite_coverage.py": "c40f755382999f5b7b582f6abb8fe13016da616a45bb75a82e669061c54ccefc",
    "src/mcp/server.rs": "0bb53869a2fd492ab56c01584805e712faaca6b9512a576cd30c64929c1fbaf9",
    "hia/native/runtime_mcp_sources.json": "3399f570e61ad80d33a62a271d2c4770d7b02ba8198bed0490acb07b8dded1cc",
    "hia/native/migration.json": "0357897a0d32af34d9d6f00fc3cb38dc3129c39057ad222eadec6884adc23e65",
}
HEPTA_INPUTS = {
    NEW: "874a149513cb364c4716bef05d97f1b32d274cf574a101c8a740052243f60194",
    "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json": CATALOG,
    "docs/HIA_SELFHOST_CORE_SUPPORT.json": "64b3c64bf9d77bc6a635e6e979a2fcd2be8afeb20fbe292eb684045f36ccc1c3",
    "examples/hia_bootstrap/slot_ledger.hepta": "fbd8e74c95458534c61bdd06ce90dfc1a0fb46950df366846b29c3670a8359b9",
    "tools/qualify_hia_selfhost.py": "4ecf8bc5029dc2ee6c64bb359deca1a8e3103c5a39e281427c7b04ea4879a80e",
    "tools/hia_selfhost_child.py": "e7558d8f5d2adbae94125666f551df223546ecd078c2eccd8c56448af4c4400d",
    "tests/test_hia_slot_ledger_native.py": "cfd2224fa96ef8c6a08a5aeb44f9d7576bf7fbaa611813ee0233edac7d5dcef8",
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read(path, expected):
    raw = path.read_bytes()
    require(path.resolve(strict=True) == path and sha256(raw).hexdigest() == expected,
            "unexpected input identity: " + path.name)
    return raw


def inputs(runtime, hepta, compiler):
    read(compiler, COMPILER)
    for root, hashes in ((runtime, RUNTIME_INPUTS), (hepta, HEPTA_INPUTS)):
        for name, digest in hashes.items():
            read(root / name, digest)


def relation(old, new):
    """Require the entire source delta to encode the old and current catalogs."""
    lines = old.splitlines(keepends=True)
    require(len(lines) == len(new.splitlines(keepends=True)), "program length changed")
    differences = []
    words = [bytearray(), bytearray()]
    for number, (left, right) in enumerate(zip(lines, new.splitlines(keepends=True)), start=1):
        if left.startswith(b"fn "):
            function = left.partition(b"(")[0]
        if left == right:
            continue
        require(function == b"fn f23", "unexpected function delta")
        for side, line in enumerate((left, right)):
            match = re.fullmatch(rb'  (v[0-9]+):u64 = const\(\) \{"value":([0-9]+)\}\n', line)
            require(match is not None, "unexpected instruction delta")
            if side == 0:
                register = match[1]
            require(match[1] == register, "different destination")
            words[side].extend(int(match[2]).to_bytes(8, "little"))
        differences.append(number)
    require(len(differences) == 8 and words == [RETIRED.encode(), CATALOG.encode()],
            "catalog matcher is not the complete source change")
    return differences


def build(folder, compiler, label, raw):
    from tools.qualify_hia_selfhost import compile_stage
    from hepta.hia_slot_result_native import NativeSlotResult
    path, report = compile_stage(folder, label, compiler, raw)
    require(report["artifact_sha256"] == COMPILER and report["input_sha256"] == sha256(raw).hexdigest()
            and report["source_unchanged"] is True and report["forbidden_compiler_modules_loaded"] == [],
            "development compiler receipt mismatch")
    image = read(path, report["produced_sha256"])
    return NativeSlotResult(image, report["produced_sha256"]), {
        "source_sha256": report["input_sha256"], "image_sha256": report["produced_sha256"],
        "image_bytes": len(image), "source_bytes": len(raw)}


def refusal(image, document, expected):
    from hepta.hia_agent_store import AgentRejected, wire
    try:
        image._run(wire(document))
    except AgentRejected as error:
        require(error.code == expected, "unexpected rejection " + error.code)
        return error.code
    raise ValueError("native owner accepted invalid fixture")


def compare(service, old, current, images):
    from slot_protocol import schemas
    from hepta.hia_agent_store import wire
    from tests.test_hia_agent_slot_status import domain_rows
    require(service.catalog_sha256 == CATALOG and service._slot_result is None
            and service._slot_ledger is not None, "unexpected local selection")
    maximum = str((1 << 64) - 1)
    with service.store.transaction():
        for slot, gen, epoch in (("zero", "0", "0"), ("leased", maximum, "7")):
            artifact = wire({"id": slot, "sha256": sha256(slot.encode()).hexdigest(),
                             "uri": "hia://artifacts/" + slot}).decode()
            service.store.db.execute("INSERT INTO slots VALUES (?,?,?,?,?)",
                                     (slot, "local-context", gen, epoch, "fixture-abi"))
            service.store.db.execute("INSERT INTO versions VALUES (?,?,?)", (slot, gen, artifact))
            if slot == "leased":
                service.store.db.execute("INSERT INTO leases VALUES (?,?,?,?,?)",
                                         ("lease", slot, gen, artifact, 1))
    before = domain_rows(service.store)
    observations = []
    for slot in ("absent", "zero", "leased"):
        snapshot = service._observe_slot(slot, service._slot_ledger.snapshot_result_observation)
        require(snapshot.connection is service.store.db and snapshot.owner is service._slot_ledger,
                "unexpected observation owner")
        args = {"catalog_sha256": CATALOG, "request_key": "fixture-" + slot, "target_slot": slot}
        data = {"arguments": args, "snapshot": snapshot.snapshot, "present": snapshot.present,
                "ledger_receipt": snapshot.receipt.hex(), "catalog_sha256": CATALOG,
                "ledger_identity": service._slot_ledger.image._observation_identity()}
        expected = service._reference_slot_status_result(args, snapshot)
        result = current._run(wire(data))
        native = result["native_observation"]
        require(wire(result) == wire(expected) and native["execution_authority_granted"] is False
                and native["is_formal_proof"] is False and result["snapshot_is_adoption_authority"] is False
                and native["slot_ledger"]["receipt_sha256"] == sha256(snapshot.receipt).hexdigest(),
                "native result differs from reference or original receipt")
        historical = deepcopy(data)
        historical["catalog_sha256"] = historical["arguments"]["catalog_sha256"] = RETIRED
        previous = old._run(wire(historical))
        require(wire(previous) == wire({**expected, "catalog_sha256": RETIRED}),
                "historical result changed outside the catalog field")
        observations.append({"schemas": schemas(images, args, result, previous),
                             "slot": slot, "present": result["present"], "version": result["current"],
                             "leases": result["in_flight_leases"], "native_matches_reference": True,
                             "ledger_receipt_sha256": native["slot_ledger"]["receipt_sha256"],
                             "runtime_on_current": refusal(old, data, "E_HIA_SLOT_RESULT_INPUT"),
                             "hepta_on_retired": refusal(current, historical, "E_HIA_SLOT_RESULT_INPUT")})
    errors = {}
    cases = [
        ("argument_catalog", ("arguments", "catalog_sha256"), RETIRED, "E_HIA_SLOT_RESULT_INPUT"),
        ("snapshot_fields", ("snapshot", "extra"), False, "E_HIA_FIELDS"),
        ("target", ("snapshot", "target_slot"), "different", "E_HIA_SLOT_STATUS"),
        ("authority", ("snapshot", "snapshot_is_adoption_authority"), True, "E_HIA_SLOT_STATUS"),
        ("context", ("snapshot", "context"), None, "E_HIA_SLOT_STATUS"),
        ("version_fields", ("snapshot", "current", "extra"), False, "E_HIA_FIELDS"),
        ("generation", ("snapshot", "current", "generation"), "01", "E_HIA_RANGE"),
        ("epoch", ("snapshot", "current", "epoch"), str(1 << 64), "E_HIA_RANGE"),
        ("lease_type", ("snapshot", "in_flight_leases"), False, "E_HIA_RANGE"),
        ("lease_range", ("snapshot", "in_flight_leases"), -1, "E_HIA_RANGE"),
        ("receipt", ("ledger_receipt",), "", "E_HIA_SLOT_NATIVE_CUSTODY"),
        ("identity", ("ledger_identity", "manifest_sha256"), "", "E_HIA_SLOT_RESULT_INPUT"),
    ]
    for label, keys, replacement, expected in cases:
        invalid = deepcopy(data)
        obj = invalid
        for key in keys[:-1]:
            obj = obj[key]
        obj[keys[-1]] = replacement
        errors[label] = refusal(current, invalid, expected)
    require(domain_rows(service.store) == before and not service.store.db.in_transaction,
            "slot observation affected domain state")
    return observations, errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-root", type=Path, required=True)
    parser.add_argument("--hepta-root", type=Path, required=True)
    parser.add_argument("--commands", type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, "use python -I -B")
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "clear HIA selections")
    runtime, hepta, commands = [p.resolve(strict=True) for p in
                                (args.runtime_root, args.hepta_root, args.commands)]
    compiler = commands / "bounded.flat"
    inputs(runtime, hepta, compiler)
    sys.path[:0] = [str(Path(__file__).resolve().parent), str(hepta), str(runtime / "scripts")]
    from check_hia_rewrite_coverage import audit
    from hepta.hia_agent_service import HIAAgentService
    from hepta.hia_slot_ledger_native import SELECTOR
    from tests.test_hia_slot_ledger_native import SlotLedgerNativeTests as Ledger
    from tools.build_hia_json_preflight import current_sources
    from slot_protocol import load
    sources = current_sources()
    images, bindings = load(runtime, hepta, commands)
    coverage = audit(runtime)
    require("hia_slot_status" in coverage["current_tools_missing_from_registry"],
            "slot registration has changed")
    retained, selected = read(runtime / OLD, RUNTIME_INPUTS[OLD]), read(hepta / NEW, HEPTA_INPUTS[NEW])
    changed = relation(retained, selected)
    with tempfile.TemporaryDirectory(prefix="slot-compare-") as name:
        folder = Path(name)
        old, runtime_image = build(folder, compiler, "retained", retained)
        current, hepta_image = build(folder, compiler, "selected", selected)
        with patch.dict(os.environ, {"HEPTA_HIA_SLOT_LEDGER_DEVELOPMENT_COMPILER": str(compiler)}):
            Ledger.setUpClass()
        try:
            with patch.dict(os.environ, {SELECTOR: str(Ledger.manifest)}):
                service = HIAAgentService(folder / "state")
                try:
                    observations, errors = compare(service, old, current, images)
                    ledger_identity = service._slot_ledger.image._observation_identity()
                finally:
                    service.close()
        finally:
            Ledger.tearDownClass()
    inputs(runtime, hepta, compiler)
    require(sources == current_sources() and coverage == audit(runtime), "source changed during comparison")
    print(json.dumps({"schema": "hepta.runtime.slot-result-comparison.v1",
        "hepta_revision": HEPTA, "runtime_revision": RUNTIME,
        "scope": "isolated_development_compiler_result_abi", "compiler_sha256": COMPILER,
        "coverage": {k: coverage[k] for k in ("current_declaration_count", "registry_declaration_count",
            "current_registered_route_count", "current_unregistered_route_count", "current_tools_missing_from_registry")},
        "retained_runtime": {**runtime_image, "embedded_catalog_sha256": RETIRED},
        "selected_hepta": {**hepta_image, "embedded_catalog_sha256": CATALOG},
        "changed_function": "f23", "changed_lines": changed, "ledger": ledger_identity,
        "protocol_components": bindings, "observations": observations, "negative_controls": errors,
        "qualified_current_source_cold_build": False, "production_replacement_qualified": False,
        "installed_service_observed": False, "route_registered": False}, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
