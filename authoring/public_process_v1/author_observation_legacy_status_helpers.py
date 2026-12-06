#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the original initial-environment helper selection and admission policy."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
from types import ModuleType

HERE = Path(__file__).resolve().parent
PREFIX = "public_process_observation_legacy_helpers_v1"
P = "authoring/public_process_v1/"
REFERENCES = {
    "authoring/public_publication_v1/source_support.py": "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/extract_body_adapter.hepta": "eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964",
    "native/extract_body_adapter_composition.json": "15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b",
    "src/mcp/hia_request_prepare.rs": "337dfe9c3fabef24d1a58e8251efedc2407e431645aa05e13a4f2893bab7faa2",
    "src/mcp/hia_controller_release.rs": "4cdd185f8903e6a3cd7262c41fdf77d079b2fcdd88ece9fdb65bdb590bb15df0",
    "src/mcp/hia_wire_candidate.rs": "48afacfd78ce2c8b42cb76e49e3c9329a69db6bfd34277e755e2f3a212d86d63",
    "src/mcp/hia_helper_process.rs": "cb062f12a9f21abbcef52457db6a287023ee2e9cc9dff8f7d0a62bc07b84dba2",
    P + "statx_metadata.pseudo": "be16c368549ef1761cfc3a4fa83ec9a3b95be451f766628d13983d1d77671766",
    P + "statx_metadata_native_bridge.h": "652088355210fe44b45a547513a37c7f134badd2e12643c092b4368b16407b53",
    P + "staged/public_process_observation_legacy_wire_v1.hepta": "cf1bf489ee05dcffedd24cfd141dedef0fae87443c2c1d81f527661c74197b80",
    P + "staged/public_process_observation_legacy_wire_v1_composition.json": "de78652361b7c17d015572e7952ca7ffc9a8be163fb651c13619a8b8583ac2fd",
}
STANDARD = {
    "env.rs": "6a400a2643398dcffef0e8fce71c71325d6d97ee00a91e134b4d86e6657b7b40",
    "sys/env/unix.rs": "e5064454406e01abf75dbdde672fe82f789c58924eb2105ee5097e096b3a21c6",
    "io/mod.rs": "6dc2214a87c8f1b1b90c99f1a447ce76e7dfcf0c762fc46b9432343525491fdf",
    "fs.rs": "bac06d50380e9bc8e7a95a89d209cd9aabe0970e4ec589e5d265ccc44a70f9c4",
    "sys/fs/unix.rs": "77c6419ee048c348d9ed4bef226ce6ceb735d6077d0eb9f6bcac0ef46fa7b86d",
    "sys/fd/unix.rs": "2ee7c01303945c9ab29c6d6269b07d7c244f6d6e689e3de2c2acc72cddf3415a",
    "os/fd/owned.rs": "7dfc471fedb90c0ac426845f2fe584216b5d1af27bc846d05fc5631d93f8319d",
    "sys/pal/unix/mod.rs": "4a0fe2ece40299f70a5c4a028154c36d318153d2da3d72b88e0e578454ba6c83",
}


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def capture(path):
    path = Path(path).absolute()
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and path.resolve(strict=True) == path, path
    data = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    assert all(getattr(before, name) == getattr(after, name) for name in fields), path
    return data, stat.S_IMODE(before.st_mode)


def write_bytes(raw, at="at"):
    lines = []
    whole = len(raw) // 8 * 8
    for offset in range(0, whole, 8):
        lines.append(f"        put(w,{at}+{offset},{int.from_bytes(raw[offset:offset+8], 'little')})")
    for offset in range(whole, len(raw)):
        lines.append(f"        store(w,{at}+{offset},{raw[offset]})")
    return lines


def literals(originals):
    request = originals["src/mcp/hia_request_prepare.rs"][0].decode()
    sizes = ["def key_size(role:u64,phase:u64) -> u64:"]
    writer = ["def write_key(w:mutbuf,at:u64,role:u64,phase:u64) -> u64:"]
    keys = []
    for role, name in enumerate(("POLL", "WITNESS", "TERMINAL", "LIFECYCLE")):
        for phase, suffix in ((1, "PATH"), (2, "SHA")):
            symbol = "JOB_" + name + "_" + suffix
            found = re.findall(r"const " + symbol + r': &str = "([^"\n]+)";', request)
            assert len(found) == 1, symbol
            raw = found[0].encode()
            keys.append(dict(role=role, phase=phase, original_symbol=symbol, value=found[0]))
            sizes.extend((f"    if role=={role} and phase=={phase}:", f"        return {len(raw)}"))
            writer.append(f"    if role=={role} and phase=={phase}:")
            writer.extend(write_bytes(raw))
            writer.append(f"        return {len(raw)}")
    sizes.append("    return 0")
    writer.append("    return 0")
    wire = originals["src/mcp/hia_wire_candidate.rs"][0]
    match = re.findall(rb'sealed\(c"([^"\n]+)", &contents, true\)', wire)
    assert len(match) == 1
    memfd = match[0]
    seal = ["def write_memfd(w:mutbuf,at:u64) -> u64:"]
    seal.extend(line[4:] for line in write_bytes(memfd))
    seal.append(f"    return {len(memfd)}")
    return "\n\n".join(("\n".join(sizes), "\n".join(writer), "\n".join(seal))) + "\n", keys, memfd


def merge_utf8(api, support, adapter, composition, originals):
    document = api[3](adapter).as_dict()
    roots = {name: composition["aliases"][name] for name in (
        "load", "get", "put", "child", "region", "region_capacity", "reserve",
        "request_grow", "pending_grow", "admit_growth", "delivery_again")}
    source = P + "staged/public_process_observation_legacy_wire_v1.hepta"
    record = source.removesuffix(".hepta") + "_composition.json"
    raw = originals[source][0]
    info = json.loads(originals[record][0])
    assert info["source"] == pin(raw)
    old = api[3](raw).as_dict()
    functions = {fn["name"]: fn for fn in old["functions"]}
    selected = info["aliases"]["utf8"]
    pending, closure = [selected], set()
    while pending:
        name = pending.pop()
        if name in closure:
            continue
        closure.add(name)
        pending.extend(op["attrs"]["function"] for block in functions[name]["blocks"]
                       for op in block["ops"] if op["op"] == "call")
    ordered = sorted(closure, key=lambda name: int(name[1:]))
    mapping = {name: "f" + str(len(document["functions"]) + i) for i, name in enumerate(ordered)}
    inverse = {v: k for k, v in mapping.items()}
    proof = {}
    for name in ordered:
        fn = copy.deepcopy(functions[name])
        fn["name"] = mapping[name]
        for block in fn["blocks"]:
            for op in block["ops"]:
                if op["op"] == "call":
                    op["attrs"]["function"] = mapping[op["attrs"]["function"]]
        restored = copy.deepcopy(fn)
        restored["name"] = inverse[fn["name"]]
        for block in restored["blocks"]:
            for op in block["ops"]:
                if op["op"] == "call":
                    op["attrs"]["function"] = inverse[op["attrs"]["function"]]
        assert restored == functions[name]
        document["functions"].append(fn)
        proof[name] = dict(destination=mapping[name], ast_sha256=support.SHA(support.CANON(functions[name])))
    roots["utf8"] = mapping[selected]
    document["module"] = "runtime_legacy_helpers_primitive_imports"
    combined = api[4](document).encode()
    assert api[3](combined).as_dict() == document
    return combined, roots, proof


def derive(runtime, hepta, rust_std):
    runtime, hepta, rust_std = (Path(p).resolve(strict=True) for p in (runtime, hepta, rust_std))
    originals = {name: capture(runtime / name) for name in REFERENCES}
    standard = {name: capture(rust_std / name) for name in STANDARD}
    assert {name: pin(value[0])["sha256"] for name, value in originals.items()} == REFERENCES
    assert {name: pin(value[0])["sha256"] for name, value in standard.items()} == STANDARD
    author = capture(Path(__file__))
    pseudo = capture(HERE / "observation_legacy_status_helpers.pseudo")
    path = "authoring/public_publication_v1/source_support.py"
    support = ModuleType("legacy_helpers_source_support")
    support.__file__ = str(runtime / path)
    exec(compile(originals[path][0], support.__file__, "exec", dont_inherit=True), support.__dict__)
    for name, module in tuple(sys.modules.items()):
        if name == "hepta" or name.startswith("hepta.") or name == "tools" or name.startswith("tools."):
            location = getattr(module, "__file__", None)
            assert not location or Path(location).resolve().is_relative_to(hepta)
    api = support.tools(hepta)
    primitive = originals["native/extract_body_adapter.hepta"][0]
    composition = json.loads(originals["native/extract_body_adapter_composition.json"][0])
    assert composition["source"] == pin(primitive)
    renamed, changes = support.renamed(api, primitive, {"HEXACA01": "PJSEAA01"}, "legacy_helpers_continuation_adapter")
    merged, roots, imports = merge_utf8(api, support, renamed, composition, originals)
    generated, keys, memfd = literals(originals)
    constants = dict(INVALID=0xffffffff, SHORT=0xfffffffe, RESOURCE=0xfffffff6,
        FIRST_ERROR=0xffff0000, CALL=0xfffffff0, GROW=0xffffffd0, WAIT=0xffffffdf,
        DELIVERY=0xffffffcd, MAX_U32=(1 << 32)-1, MAXIMUM=(1 << 64)-1,
        NO_FD=(1 << 64)-1, MAX_FD=(1 << 31)-1, NEGATIVE_ERRNO=(1 << 64)-4095,
        ACTION=256, MEMFD_NAME_SIZE=len(memfd))
    constants.update({name: support.WORD(value) for name, value in {
        "REQUEST": "PJSENQ01", "RESPONSE": "PJSER001", "STATE": "PJSES001", "ACK": "PJSEAA01",
        "CAP_REPLY": "PJSFR001", "ENV_REQUEST": "PJSEVQ01", "ENV_REPLY": "PJSEVR01",
        "SYS_REQUEST": "PJSESQ01", "SYS_REPLY": "PJSESR01", "META_REQUEST": "PJSEMQ01",
        "META_REPLY": "PJRSMR01", "HASH_REQUEST": "PJSEHQ01", "INSTALLED_REQUEST": "PJSIAQ01",
    }.items()})
    raw, aliases, proof = support.compile_new(api, merged, roots, pseudo[0].decode() + "\n" + generated,
                                             constants, "runtime_" + PREFIX)
    loaded = {}
    for name, module in tuple(sys.modules.items()):
        if name == "hepta" or name.startswith("hepta.") or name == "tools" or name.startswith("tools."):
            location = getattr(module, "__file__", None)
            if location:
                path = Path(location).resolve(strict=True)
                assert path.is_relative_to(hepta)
                loaded[path] = capture(path)
    for name, value in originals.items():
        assert capture(runtime / name) == value
    for name, value in standard.items():
        assert capture(rust_std / name) == value
    for path, value in loaded.items():
        assert capture(path) == value
    assert capture(Path(__file__)) == author
    assert capture(HERE / "observation_legacy_status_helpers.pseudo") == pseudo
    proof.update(schema="hepta.runtime.public-process.observation-legacy-helpers-author.v1", aliases=aliases,
        author=pin(author[0]), pseudo=pin(pseudo[0]),
        runtime_references={name: pin(value[0]) for name, value in originals.items()},
        rust_1_95_sources={name: pin(value[0]) for name, value in standard.items()},
        loaded_compiler_sources={str(path.relative_to(hepta)): pin(value[0]) for path, value in loaded.items()},
        action_magic_changes=changes, original_utf8_closure_inverse=imports,
        fixed_environment_keys=keys, original_sealed_name=memfd.decode(),
        initial_process_environment_only=True, environment_mutation_not_implemented=True,
        installed_roles_delegate_to_same_status5=True, raw_receipt_is_installed_only=True,
        independent_environment_sticky_roles=[0, 1, 2, 3], environment_memfd_may_be_zero=True,
        same_shared_statx_anchor_required=True, syscall_and_cache_commit_policy_owned_by_HIA=True,
        native_executed=False, rust_executed=False, public_route_qualified=False)
    return {PREFIX + ".hepta": raw, PREFIX + ".pseudo": pseudo[0],
            PREFIX + "_composition.json": support.ENCODE(proof)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "rust-std", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    generated = derive(args.runtime, args.hepta, args.rust_std)
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    for name, raw in generated.items():
        (args.output / name).write_bytes(raw)
    print(json.dumps({name: pin(raw) for name, raw in generated.items()}, sort_keys=True), flush=True)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
