#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Prepare the private 29-member HIASET01 wheel qualification without starting a Worker."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys


HEPTA = "d458514b6da89bdd1bdbee4576d32af46f5fbaae"
GATE = "847c0c75a22ba77a145201aa410cce37a023b22e29379aef271558f1fc3960a4"
COLLECTION = "a955dc817d5cdd09bff7b4091a9e30c380dd38b527f4847f1e40b8e2df761d33"
IDENTITY = {
    "backend_sha256": "d9893c53210a4530a9610828b8793ce8aa29638a6f9d29c4e0ff4fd2c07e8437",
    "catalog_sha256": "e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9",
    "native_helpers_sha256": "9e1d4800a8696ae2057db93eefac22767249e5a2a8894623f7a7de8af394dacb",
    "worker_sha256": "217ea4560123b71e1605e0bbafcc917b645478821acfcd5a8807d06c52531fc3"
}
INVENTORY = {
    "HIA_AGENT_NATIVE_TOOL_CATALOG.json": "e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9",
    "agent-binary64-format.image.bin": "3525b9b66f060e59b8758a6b8584ff76ed72d64a8ecf6402a8218bae0873b36c",
    "agent-binary64.image.bin": "6b0c8dfa8818c8abc709580144c343cf8cb89cdf364c1167d04b9c9650390651",
    "agent-data-json.image.bin": "3da1f9607215ea958e6214c1129c31d6e46bd67d6f2e38c9add27bf98b833d1b",
    "agent-identity.image.bin": "1bd36398eb798e05a10e5314750959cfcc7391bc8229b6fe8137b10db6d27860",
    "agent_binary64.json": "940dfa196d70b8370172d6e8003bc49f101fe2f18767672a394548148a1b1096",
    "agent_binary64_format.json": "058483c44211e06096d267df6c71c710986ce1d296e1edb5ea9002c0c4c6c127",
    "agent_data_json.json": "775b019d675e8b1bd24a509eb95893cd462c00b13cc595a76a2cd5cabf4931fe",
    "agent_identity.json": "5bc997ef16566692209f2725a2faad96984f7931fae057fe2f6b35b18af34e8a",
    "execution-budget.image.bin": "aed38392f7ace064342884dcd9b9c4fe21a5267ccaf8108d96e9296a9a949826",
    "execution_budget.json": "7176005435a04bac0c99046ecd30db62ed98a49a95f4a50ab4d94fd88b2fc838",
    "helpers_bundle.json": "0fbae22e906d6f3c0e271d31c234ff811723a123bd2e703623b5afc9af42c8bb",
    "hia_core-0.3.0-py3-none-any.whl": "895db452c3c4e9fbe2d9310f7feeaa5a7dcb8be74ed0024d858aad59d90f68b9",
    "json-wire.image.bin": "5398e4650793378075bc0eb2297669fa606a6f886e5c604fe71810abc11d5bab",
    "json_wire.json": "cd4e467a02be668ebd9a059b6307344312a325f0abb373147a60c2b2cf7fec1e",
    "owned-lease-transition.image.bin": "c12688ad8f2401640d91d9847b4478722cf7db60e4be77e2e600379c50778671",
    "owned_lease_transition.json": "6bd371c9b33507bb3b465deeb0a017de86de4fc697cc9336330595faf75a158e",
    "report_bundle.json": "86457eafe4b0c797ae1d7db196e8a929d542013227a27734d27310bec522c8ef",
    "retirement-state.image.bin": "4f1bb39cbb9b63460b2a3b3d954297e7ad0938825b14727428b72a65c784bc94",
    "retirement_state.json": "ec933fc6db1836470863d43422528f777ae537e2550c0c617256e782272ca6cf",
    "slot-ledger.image.bin": "c91d34c14ee556599cc777d66bd15f1b70e0279fc36e32ab0e9ad13bd5938b98",
    "slot-result.image.bin": "ee22d73ea35a7d116f1999e00b294e799a8d4b5675f679b50b1b086391abc380",
    "slot_ledger.json": "3d20b991f02f47e5216094a04384a078d62e30d676905a560caa4eb26a2a9142",
    "slot_result.json": "0c9c19ae78e0f82dcf412186cdcce011ad52cd8d6f1239551b2b65a37ce47a0b",
    "worker-bundle.json": "9e1d4800a8696ae2057db93eefac22767249e5a2a8894623f7a7de8af394dacb",
    "worker-report.image.bin": "5bb1aec5392376873df962ce1dcbfa68108e6a530392e04cef7935e787b59143",
    "worker-request.image.bin": "c4f14ee85785990e52909a43e5426ccae9c048f1dc336a3e24d431ec255b5f2a",
    "worker_report.json": "76dc35f9d696694742bff94f00cf8b06426403dfb9c5b34bb0ae7c0b5d38fc70",
    "worker_request.json": "1ad9d7ec152cda020ca4bc6af9ca1841f5ade677616587875b3c45b94a13fabb"
}

# This exact block was instantiated with private absolute paths in the two-host trial.
PROBE = """import zipfile,stat
wheel_install=root
assert wheel_install==pathlib.Path(@WHEEL@)
depot=pathlib.Path(@DEPOT@)
pins=@PINS@
assert len(pins)==29 and {p.name for p in depot.iterdir()}==set(pins)
assert hashlib.sha256((depot.parent.parent/'worker.hiapack').read_bytes()).hexdigest()==@COLLECTION@
for n,h in pins.items():
 p=depot/n
 assert p.resolve()==p and p.is_file() and p.stat().st_nlink==1 and stat.S_IMODE(p.stat().st_mode)==0o400
 assert hashlib.sha256(p.read_bytes()).hexdigest()==h
wheel,=depot.glob('*.whl')
with zipfile.ZipFile(wheel) as archive:
 entries=archive.namelist()
 assert len(entries)==535 and {str(p.relative_to(wheel_install)) for p in wheel_install.rglob('*') if p.is_file()}==set(entries)
 for name in entries:
  p=wheel_install/name
  assert p.resolve()==p and p.is_file() and p.stat().st_nlink==1 and stat.S_IMODE(p.stat().st_mode)==0o400
  assert p.read_bytes()==archive.read(name)
root=pathlib.Path(@SOURCE@)
assert root.is_absolute() and root.resolve(strict=True)==root
"""


def need(ok, message):
    if not ok:
        raise ValueError(message)


def remote_path(value):
    # Paths are inserted into two nested Python string literals in the frozen observer.
    need(type(value) is str and re.fullmatch(r"(?:/[A-Za-z0-9_.-]+)+", value)
         and all(name not in (".", "..") for name in value[1:].split("/")), "invalid absolute remote path")
    return Path(value)


def replace_one(body, old, new):
    need(body.count(old) == 1, "unexpected observer shape")
    return body.replace(old, new)


def render(original, source, base):
    need(sha256(original).hexdigest() == GATE, "expected Runtime 7c1ec65 lifecycle observer")
    raw = original.decode("utf-8")
    probe = PROBE
    for field, value in (("@WHEEL@", str(base / "installed")), ("@DEPOT@", str(base / "depot" / COLLECTION)),
                         ("@PINS@", INVENTORY), ("@COLLECTION@", COLLECTION), ("@SOURCE@", str(source))):
        probe = replace_one(probe, field, repr(value))
    marker = "head=subprocess.check_output("
    raw = replace_one(raw, marker, probe + marker)
    marker = "and all(observed.get(key) == worker[key] for key in PIN_FIELDS)"
    body = replace_one(raw, marker,
                       'and observed.get("native_helpers_sha256") == worker["native_helpers_sha256"] ' + marker)
    compile(body, "<private wheel observer>", "exec")
    return body.encode("utf-8")


def prepare(template, base, remote, directory, gate):
    original = gate.read_bytes()
    config = deepcopy(template)
    worker = config["hia_worker"]
    name = worker["host"]
    need(set(config["hosts"]) == {name}, "expected one dedicated Worker")
    host = config["hosts"][name]
    source = remote_path(worker["working_directory"])
    remote_path(worker["python_executable"])
    base, remote = remote_path(base), remote_path(remote)
    need(not (source.is_relative_to(base) or base.is_relative_to(source)
              or remote.is_relative_to(source) or source.is_relative_to(remote)
              or base.is_relative_to(remote)), "private directories overlap")
    if remote.is_relative_to(base):
        need(remote.parent == base and remote.name not in ("installed", "depot", "worker.hiapack"),
             "remote session collides with installed data")
    need(directory.is_absolute() and directory.resolve() == directory and not directory.exists(),
         "use a new absolute private output directory")
    need(all(worker.get(k) == IDENTITY[k] for k in ("backend_sha256", "catalog_sha256", "worker_sha256")),
         "template does not bind the d458514 source")
    observer = render(original, source, base)
    installed, depot = base / "installed", base / "depot" / COLLECTION
    output = directory / "qualified"
    worker.update(working_directory=str(installed), state_root=str(remote / "worker-state"),
                  artifact_roots=[str(remote / "inputs")], native_helpers_manifest=str(depot / "worker-bundle.json"),
                  native_helpers_sha256=IDENTITY["native_helpers_sha256"])
    config.update(state_dir=str(directory / "qualified.controller-state"), controller_workspace_roots=[str(output)])
    host.update(allowed_read_path_prefixes=[str(remote), str(installed), str(depot), worker["python_executable"]],
                allowed_write_path_prefixes=[str(remote)], remote_state_dir=str(remote / "owner-state"))
    # Reuse the original validator before writing even a private configuration.
    lifecycle = {"__name__": "frozen_lifecycle", "__file__": str(gate)}
    exec(compile(original, str(gate), "exec"), lifecycle)
    lifecycle["validate_config"](config, output, remote)
    need(gate.read_bytes() == original, "observer changed")
    directory.mkdir(mode=0o700)
    for name, data in (("observe.py", observer), ("qa.json", json.dumps(config, sort_keys=True).encode("utf-8"))):
        path = directory / name
        with path.open("xb") as stream:
            stream.write(data)
        path.chmod(0o400)
        need(path.read_bytes() == data, "written file changed")
    return {"hepta_revision": HEPTA, "gate_sha256": sha256(observer).hexdigest(), "collection_sha256": COLLECTION,
            "members": len(INVENTORY), "worker_started": False}


def main():
    need(sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", type=Path, required=True)
    parser.add_argument("--remote-collection-root", required=True)
    parser.add_argument("--remote-root", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    gate = Path(__file__).resolve().with_name("hia_cross_host_lifecycle.py")
    summary = prepare(json.loads(args.template.read_bytes()), args.remote_collection_root,
                      args.remote_root, args.output, gate)
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
