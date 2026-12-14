#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author native socket-root ownership and exact current Unix mux command bytes."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
SUPPORT = "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
IMPORT = "1b4d6de0115336311904226c2ed77f8579aaa1bb5515fa904050d42988a8d912"
LITERALS = dict(ssh="ssh", T="-T", o="-o", batch="BatchMode=yes", connect="ConnectTimeout=8",
    strict="StrictHostKeyChecking=yes", forward="ForwardAgent=no", master="ControlMaster=yes",
    passenger="ControlMaster=no", S="-S", persist="ControlPersist=no", fork="ForkAfterAuthentication=no",
    clear="ClearAllForwardings=yes", local="PermitLocalCommand=no", remote="RemoteCommand=none",
    N="-N", n="-n", proxy="ProxyCommand=/usr/bin/false")


def fixed(mode):
    args = ["ssh", "T", "o", "batch", "o", "connect", "o", "strict", "o", "forward", "o",
            "master" if mode else "passenger", "S", None, "o", "persist", "o", "fork", "o", "clear",
            "o", "local", "o", "remote", "N" if mode else "o", "n" if mode else "proxy", None]
    if not mode:
        args.append(None)
    assert len(args) == (27 if mode else 28)
    return 68 + sum(9 + (len(LITERALS[name]) if name else 0) for name in args)


def literals():
    result = []
    for name, text in LITERALS.items():
        data = text.encode()
        lines = [f"def lit_{name}(o:mutbuf,at:u64) -> u64:", f"    put(o,at,{len(data)})"]
        at = 0
        while at + 8 <= len(data):
            lines.append(f"    put(o,at+{8+at},{int.from_bytes(data[at:at+8], 'little')})")
            at += 8
        for index, value in enumerate(data[at:] + b"\0", at):
            lines.append(f"    store(o,at+{8+index},{value})")
        lines.append(f"    return at+{9+len(data)}")
        result.append("\n".join(lines))
    return "\n\n".join(result) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, out = args.runtime.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    support_raw = (root / "authoring/public_publication_v1/source_support.py").read_bytes()
    assert PIN(support_raw)["sha256"] == SUPPORT
    support = ModuleType("ssh_master_lifecycle_source_support")
    exec(compile(support_raw, "source_support.py", "exec"), support.__dict__)
    source = (root / "native/ssh_capture_future.hepta").read_bytes()
    assert PIN(source)["sha256"] == IMPORT
    for name in ("root", "wire"):
        pseudo = Path(__file__).with_name(name + ".pseudo").read_bytes()
        constants = dict(SHORT=0xFFFFFFFE, INVALID=0xFFFFFFFF, WAIT=0xFFFFFFDF, MAXIMUM=0xFFFFFFFFFFFFFFFF)
        if name == "root":
            magic = (("REQUEST", "HSMRQ001"), ("ACK", "HSMRA001"), ("EFFECT", "HSMRE001"),
                     ("RESULT", "HSMRR001"), ("STATE", "HSMR0001"))
            generated = pseudo.decode()
        else:
            magic = (("REQUEST", "HSMXQ001"), ("RESULT", "HSMXR001"), ("COMMAND", "HSDCMD01"))
            constants.update(MASTER_FIXED=fixed(True), PASSENGER_FIXED=fixed(False))
            generated = pseudo.decode() + "\n" + literals()
        constants.update({key: int.from_bytes(value.encode(), "little") for key, value in magic})
        raw, aliases, proof = support.compile_new(support.tools(args.hepta), source,
            dict(read64="f4", get="f5", put="f6"), generated, constants, "runtime_ssh_master_" + name)
        proof.update(schema="hepta.runtime.ssh-master-" + name + ".author.v1", aliases=aliases,
            author=PIN(Path(__file__).read_bytes()), pseudo=PIN(pseudo), generated_authoring=PIN(generated.encode()),
            source_support=PIN(support_raw), original_sources={path: PIN((root / path).read_bytes()) for path in
                ("src/mcp/runtime/ssh_direct_master.rs", "src/mcp/runtime/ssh.rs")},
            runtime_python_required=False, runtime_rust_required=False, actual_native_qualified=False,
            current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
        (out / ("ssh_master_" + name + ".hepta")).write_bytes(raw)
        (out / ("ssh_master_" + name + "_composition.json")).write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
        print(json.dumps(dict(name=name, **{key: proof[key] for key in ("source", "functions", "blocks", "operations")})))


if __name__ == "__main__":
    main()
