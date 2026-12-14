#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose the complete original installed native status continuation."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import sys
from types import ModuleType

HERE = Path(__file__).resolve().parent
PREFIX = "public_process_observation_status_owner_v1"
REFERENCES = {
    "authoring/public_publication_v1/source_support.py": "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/extract_body_adapter.hepta": "eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964",
    "native/extract_body_adapter_composition.json": "15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b",
    "src/mcp/runtime/jobs.rs": "821a8be6322d641021955f6bf12511c53f7c3a9bd2941012a9e3dd36a5a43204",
    "src/mcp/runtime/native_jobs.rs": "7694bc766af2bdc6f6827ea497e566eafa0c397a8638a4588f0fbd72c1794e56",
    "src/mcp/hia_request_prepare.rs": "337dfe9c3fabef24d1a58e8251efedc2407e431645aa05e13a4f2893bab7faa2",
    "src/mcp/hia_controller_release.rs": "4cdd185f8903e6a3cd7262c41fdf77d079b2fcdd88ece9fdb65bdb590bb15df0",
    "src/mcp/hia_wire_candidate.rs": "48afacfd78ce2c8b42cb76e49e3c9329a69db6bfd34277e755e2f3a212d86d63",
    "src/mcp/hia_helper_process.rs": "cb062f12a9f21abbcef52457db6a287023ee2e9cc9dff8f7d0a62bc07b84dba2",
    "native/serde_json_span.hepta": "eb7bf96e7944d8d69fa0ee441ecbf3fc2a79daaa233a3f9706f0fc324eb39f7d",
    "native/serde_error.hepta": "14eea1ebc4bd12cb10e961d61bea58dded9befb15a3c67191fe6301577bc00e9",
    "native/public_process_original_errno_v1.hepta": "47932421785118ce245079ae00572a8ef4fa393666774a0268cb31bf93462daa",
    "authoring/public_process_v1/observation_schedule.pseudo": "85d1063f31a741633f04d779defa18b70fb8accfae1b0d6e4c0c5a7d96aee078",
    "authoring/public_process_v1/author_observation_schedule.py": "f17677900134d9b0f1d26ab5bf0f3768efd901a77306e49f856974ff531dade9",
    "authoring/public_process_v1/observation_lifecycle.pseudo": "3da91d840149cc73becf5a9620ba6acd4bc5722ec1cb644b4d4c3eb794f825eb",
    "authoring/public_process_v1/author_observation_lifecycle.py": "b0c82029fb5265129d86833045743aaebea7c408ae4480c2233b01240d917c57",
    "authoring/public_process_v1/observation_terminal.pseudo": "464e28dcd812760b9fbff44c1458c38fdaa7d53e1851b28cb470cd9733649b93",
    "authoring/public_process_v1/author_observation_terminal.py": "760944a87de206ed6c8722d2b1601eab47a2f23fca216a2edd27e8433dd19cf2",
    "authoring/public_process_v1/staged/public_process_observation_schedule_v1_composition.json": "dda3e5a4b35559ac37a6510707311afb88b59bd2ff4605089593dbb2008a6b3e",
    "authoring/public_process_v1/staged/public_process_observation_schedule_v1.hepta": "47168d6cb741f60990e925074cdbdeb3115786d8fdd60cb68c20b6d7b744831e",
    "authoring/public_process_v1/staged/public_process_observation_terminal_v1_composition.json": "6ac23cd59fcc66e4cbd251cdd4f951a35719b463e3c4f3ae870cc674031841c0",
    "authoring/public_process_v1/staged/public_process_observation_terminal_v1.hepta": "c8a88888aa69cb798197bcdfbde3677aa1843c511a701c21726562f477f5be93",
    "authoring/public_process_v1/staged/public_process_observation_lifecycle_v1_composition.json": "32497ae06026b21ec9903b48b9111c95e1c9540697dd71a567cd169774ef557b",
    "authoring/public_process_v1/staged/public_process_observation_lifecycle_v1.hepta": "9414b71bb5e0dbf371867add324a4ab4595416b3243e7829c16be6c07dd8af86"
}
STANDARD = {
    "time.rs": "28a33c12597bbbb33342681696734d83d1a8045c0b6f8d70e7bfb468161eae62",
    "sys/time/unix.rs": "2250ca181d117737d32734c50156a7a9e74852251a17bf70b2a002b8d6fbac43",
    "sys/pal/unix/time.rs": "4f48c25a49fedfba0ac1c33bbe10374c7e31ea0282cb98ef1cc2b9ae52cc345d",
}
ERRORS = (
    b"HIA job observation unavailable",
    b"HIA terminal job state unavailable",
    b"HIA systemd lifecycle state unavailable",
    b"HIA job observation unavailable: HIA job observation admission failed",
    b"HIA job observation unavailable: invalid HIA job observation response",
    b"native status requires all six HIA facts; unsupported legacy profile, no fallback",
)
CHILDREN = (
    "actual-installed-cell-and-raw-selection", "original-status5-acquisition",
    "original-observation-schedule", "original-monotonic-clock",
    "installed-native-status-snapshot", "original-terminal-projection",
    "original-Value-parser", "original-lifecycle-projection",
    "original-five-second-helper", "original-Value-error",
    "original-one-hundred-millisecond-sleep", "original-errno-Display",
)

def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def capture(path):
    path = Path(path).absolute()
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and path.resolve(strict=True) == path
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    assert all(getattr(before, key) == getattr(after, key) for key in fields), path
    return raw, stat.S_IMODE(before.st_mode)

def literals():
    size = ["def error_size(context:u64) -> u64:"]
    write = ["def write_error(w:mutbuf,at:u64,context:u64) -> u64:"]
    for context, raw in enumerate(ERRORS, 1):
        size += [f"    if context=={context}:", f"        return {len(raw)}"]
        write.append(f"    if context=={context}:")
        whole = len(raw) // 8 * 8
        for offset in range(0, whole, 8):
            write.append(f"        put(w,at+{offset},{int.from_bytes(raw[offset:offset+8], 'little')})")
        for offset in range(whole, len(raw)):
            write.append(f"        store(w,at+{offset},{raw[offset]})")
        write.append(f"        return {len(raw)}")
    size.append("    return 0")
    write.append("    return 0")
    return "\n".join(size) + "\n\n" + "\n".join(write) + "\n"

def derive(runtime, hepta, rust_std):
    runtime, hepta, rust_std = (Path(p).resolve(strict=True) for p in (runtime, hepta, rust_std))
    originals = {name: capture(runtime / name) for name in REFERENCES}
    standard = {name: capture(rust_std / name) for name in STANDARD}
    assert {name: pin(raw[0])["sha256"] for name, raw in originals.items()} == REFERENCES
    assert {name: pin(raw[0])["sha256"] for name, raw in standard.items()} == STANDARD
    author = capture(Path(__file__))
    pseudo = capture(HERE / "observation_status_owner.pseudo")
    support_name = "authoring/public_publication_v1/source_support.py"
    support = ModuleType("observation_status_owner_author_support")
    support.__file__ = str(runtime / support_name)
    exec(compile(originals[support_name][0], support.__file__, "exec", dont_inherit=True), support.__dict__)
    for name, module in tuple(sys.modules.items()):
        if name == "hepta" or name.startswith("hepta.") or name == "tools" or name.startswith("tools."):
            filename = getattr(module, "__file__", None)
            assert not filename or Path(filename).resolve().is_relative_to(hepta)
    api = support.tools(hepta)
    composition = json.loads(originals["native/extract_body_adapter_composition.json"][0])
    primitive = originals["native/extract_body_adapter.hepta"][0]
    assert composition["source"] == pin(primitive)
    for leaf in ("schedule", "terminal", "lifecycle"):
        base = "authoring/public_process_v1/staged/public_process_observation_" + leaf + "_v1"
        assert json.loads(originals[base + "_composition.json"][0])["source"] == pin(originals[base + ".hepta"][0])
    request = originals["src/mcp/hia_request_prepare.rs"][0]
    native = originals["src/mcp/runtime/native_jobs.rs"][0]
    for literal in ERRORS[:3]:
        assert literal in request
    assert b"HIA job observation admission failed: {error}" in request
    assert b"invalid HIA job observation response" in request
    assert ERRORS[5] in native
    renamed, changes = support.renamed(api, primitive, {"HEXACA01": "PJSTA001"}, "observation_status_owner_adapter")
    roots = {name: composition["aliases"][name] for name in (
        "load", "get", "put", "child", "region", "region_capacity", "reserve",
        "request_grow", "pending_grow", "admit_growth", "delivery_again")}
    constants = dict(INVALID=0xffffffff, SHORT=0xfffffffe, FAULT=0xfffffff9, CANCELLED=0xfffffff7,
        FIRST_ERROR=0xffff0000, CALL=0xfffffff0, GROW=0xffffffd0, WAIT=0xffffffdf, DELIVERY=0xffffffcd,
        MAX_U32=(1<<32)-1, MAX_FD=(1<<31)-1, MAXIMUM=(1<<64)-1, ACTION=256)
    constants.update({name: support.WORD(value) for name, value in {
        "REQUEST":"PJSTQ001", "RESPONSE":"PJOOR001", "STATE":"PJSTS001", "ACK":"PJSTA001",
        "OP_REQUEST":"PJONOQ01", "PROFILE":"PJBNP001", "PAYLOAD":"HIAJOBQ1",
        "CAP_REQUEST":"PJSTCQ01", "CAP_INFO":"PJSTCR01", "CAP_REPLY":"PJSFR001",
        "ACQUIRE_REQUEST":"PJSTAQ01", "STARTUP_STATE":"HCSRS001",
        "SCHEDULE_REQUEST":"PJSOQ001", "SCHEDULE_REPLY":"PJSOR001",
        "POLL_REQUEST":"HIAJPL01", "POLL_REPLY":"HIAJPO01",
        "CLOCK_REQUEST":"PJONC001", "CLOCK_REPLY":"PJONCT01",
        "TERMINAL_REQUEST":"PJTOQ001", "TERMINAL_REPLY":"PJTOR001",
        "LIFECYCLE_REQUEST":"PJLOQ001", "LIFECYCLE_REPLY":"PJLOR001",
        "VALUE_REQUEST":"HJSVS002", "VALUE_REPLY":"HJSVR002",
        "FILTER_REQUEST":"PJSFFQ01", "FILTER_REPLY":"PHPRS001",
        "DIAGNOSTIC_REQUEST":"HSJERQ01", "DIAGNOSTIC_REPLY":"HSJERR01",
        "SLEEP_REQUEST":"PJSSLP01", "SLEEP_REPLY":"PJSSLR01",
        "ERRNO_REQUEST":"HMDERQ01", "ERRNO_REPLY":"HMDERR01",
    }.items()})
    raw, aliases, proof = support.compile_new(api, renamed, roots,
        pseudo[0].decode() + "\n" + literals(), constants, "runtime_" + PREFIX)
    compiler_sources = {}
    for name, module in tuple(sys.modules.items()):
        if name == "hepta" or name.startswith("hepta.") or name == "tools" or name.startswith("tools."):
            filename = getattr(module, "__file__", None)
            if filename:
                path = Path(filename).resolve(strict=True)
                assert path.is_relative_to(hepta)
                compiler_sources[path] = capture(path)
    for name, value in originals.items():
        assert capture(runtime / name) == value
    for name, value in standard.items():
        assert capture(rust_std / name) == value
    for path, value in compiler_sources.items():
        assert capture(path) == value
    assert capture(Path(__file__)) == author and capture(HERE / "observation_status_owner.pseudo") == pseudo
    proof.update(schema="hepta.runtime.public-process.observation-status-owner-author.v1",
        aliases=aliases, action_magic_changes=changes, local_children=dict(enumerate(CHILDREN)),
        author=pin(author[0]), pseudo=pin(pseudo[0]), generated_error_literals=pin(literals().encode()),
        runtime_references={name: pin(raw[0]) for name, raw in originals.items()},
        rust_1_95_sources={name: pin(raw[0]) for name, raw in standard.items()},
        loaded_compiler_sources={str(p.relative_to(hepta)): pin(v[0]) for p, v in compiler_sources.items()},
        route=3, original_preflight_order=["witness","terminal","lifecycle"],
        original_helpers_timeout_seconds=5, original_sleep_milliseconds=100,
        started_clock_after_window_once=True, elapsed_nanoseconds_saturated_u64=True,
        snapshot_deadline_owned_by_original_operation=True,
        actual_installed_cell_required=True, private_capability_not_public_json=True,
        raw_owned_fd_each_call=True, original_raw_receipt_bytes_retained=True,
        pool_environment_and_legacy_implemented=False, public_route_qualified=False,
        native_executed=False, rust_executed=False)
    return {PREFIX+".hepta": raw, PREFIX+".pseudo": pseudo[0],
            PREFIX+"_composition.json": support.ENCODE(proof)}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","rust-std","output"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    result = derive(args.runtime, args.hepta, args.rust_std)
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    for name, raw in result.items():
        (args.output/name).write_bytes(raw)
    print(json.dumps({name: pin(raw) for name, raw in result.items()}, sort_keys=True), flush=True)

if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
