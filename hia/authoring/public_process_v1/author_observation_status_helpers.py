#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author installed status-helper selection and the original sticky clone policy."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import sys
from types import ModuleType

HERE = Path(__file__).resolve().parent
PREFIX = "public_process_observation_status_helpers_v1"
REFERENCES = {
    "authoring/public_publication_v1/source_support.py": "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/extract_body_adapter.hepta": "eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964",
    "native/extract_body_adapter_composition.json": "15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b",
    "src/mcp/hia_request_prepare.rs": "337dfe9c3fabef24d1a58e8251efedc2407e431645aa05e13a4f2893bab7faa2",
    "src/mcp/hia_controller_release.rs": "4cdd185f8903e6a3cd7262c41fdf77d079b2fcdd88ece9fdb65bdb590bb15df0",
    "src/mcp/hia_wire_candidate.rs": "48afacfd78ce2c8b42cb76e49e3c9329a69db6bfd34277e755e2f3a212d86d63",
    "authoring/public_process_v1/controller_manifest.pseudo": "49e8c84a145eaca7d7f07d6b48eb8751627af7f837957ed9c57c7ef61d45cb20",
    "authoring/public_process_v1/staged/public_process_controller_startup_v1.hepta": "7fbdb60ea33d58b86e303fd243103225612a77231fb9057f24d3f3a74cb5e245",
    "authoring/public_process_v1/staged/public_process_controller_startup_v1_composition.json": "42a3d7af45631a9b5f66a1c5fd265ae6af264ffff9aa417a51f9a8fec7aeab73",
}
STANDARD = {
    "fs.rs": "bac06d50380e9bc8e7a95a89d209cd9aabe0970e4ec589e5d265ccc44a70f9c4",
    "sys/fs/unix.rs": "77c6419ee048c348d9ed4bef226ce6ceb735d6077d0eb9f6bcac0ef46fa7b86d",
    "sys/fd/unix.rs": "2ee7c01303945c9ab29c6d6269b07d7c244f6d6e689e3de2c2acc72cddf3415a",
    "os/fd/owned.rs": "7dfc471fedb90c0ac426845f2fe584216b5d1af27bc846d05fc5631d93f8319d",
    "sys/pal/unix/mod.rs": "4a0fe2ece40299f70a5c4a028154c36d318153d2da3d72b88e0e578454ba6c83",
}


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def capture(path):
    path = Path(path).absolute()
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and path.resolve(strict=True) == path, path
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    assert all(getattr(before, key) == getattr(after, key) for key in fields), path
    return raw, stat.S_IMODE(before.st_mode)


def derive(runtime, hepta, rust_std):
    runtime, hepta, rust_std = (Path(p).resolve(strict=True) for p in (runtime, hepta, rust_std))
    original = {name: capture(runtime / name) for name in REFERENCES}
    standard = {name: capture(rust_std / name) for name in STANDARD}
    for table, expected in ((original, REFERENCES), (standard, STANDARD)):
        assert {name: pin(value[0])["sha256"] for name, value in table.items()} == expected
    author = capture(Path(__file__))
    policy = capture(HERE / "observation_status_helpers.pseudo")
    support_name = "authoring/public_publication_v1/source_support.py"
    support = ModuleType("status_helpers_author_support")
    support.__file__ = str(runtime / support_name)
    exec(compile(original[support_name][0], support.__file__, "exec", dont_inherit=True), support.__dict__)
    for name, module in tuple(sys.modules.items()):
        if name == "hepta" or name.startswith("hepta.") or name == "tools" or name.startswith("tools."):
            location = getattr(module, "__file__", None)
            assert not location or Path(location).resolve().is_relative_to(hepta)
    api = support.tools(hepta)
    composition = json.loads(original["native/extract_body_adapter_composition.json"][0])
    primitive = original["native/extract_body_adapter.hepta"][0]
    assert composition["source"] == pin(primitive)
    startup = json.loads(original["authoring/public_process_v1/staged/public_process_controller_startup_v1_composition.json"][0])
    assert startup["source"] == pin(original["authoring/public_process_v1/staged/public_process_controller_startup_v1.hepta"][0])
    names = startup["role_order"]
    assert len(names) == len(set(names)) == 20
    assert names[11] == "hia-worker-prepare" and names[13] == "hia-agent-job-terminal-receipt"
    roots = {name: composition["aliases"][name] for name in ("load", "put")}
    constants = {name: support.WORD(value) for name, value in {
        "REQUEST": "PJSFQ001", "RESPONSE": "PJSFR001", "STARTUP_STATE": "HCSRS001",
    }.items()}
    constants.update(INVALID=0xffffffff, SHORT=0xfffffffe, MAXIMUM=(1 << 64) - 1,
                     NO_FD=(1 << 64) - 1, MAX_FD=(1 << 31) - 1,
                     NEGATIVE_ERRNO=(1 << 64) - 4095, ALIGN=(1 << 64) - 8)
    raw, aliases, proof = support.compile_new(api, primitive, roots, policy[0].decode(), constants,
                                             "runtime_" + PREFIX)
    compiler_sources = {}
    for name, module in tuple(sys.modules.items()):
        if name == "hepta" or name.startswith("hepta.") or name == "tools" or name.startswith("tools."):
            location = getattr(module, "__file__", None)
            if location:
                path = Path(location).resolve(strict=True)
                assert path.is_relative_to(hepta)
                compiler_sources[path] = capture(path)
    for name, value in original.items():
        assert capture(runtime / name) == value
    for name, value in standard.items():
        assert capture(rust_std / name) == value
    for path, value in compiler_sources.items():
        assert capture(path) == value
    assert capture(Path(__file__)) == author and capture(HERE / "observation_status_helpers.pseudo") == policy
    proof.update(schema="hepta.runtime.public-process.observation-status-helpers.v1", aliases=aliases,
        author=pin(author[0]), pseudo=pin(policy[0]),
        runtime_references={name: pin(value[0]) for name, value in original.items()},
        rust_1_95_standard_sources={name: pin(value[0]) for name, value in standard.items()},
        loaded_compiler_sources={str(p.relative_to(hepta)): pin(v[0]) for p, v in compiler_sources.items()},
        roles=["poll", "witness", "terminal", "lifecycle", "raw-receipt"],
        startup_ordinals=[11, 11, 11, 11, 13],
        minimum_versions=[1, 3, 1, 1, 4], independent_sticky_cache_roles=[0, 1, 2, 3],
        each_call_owned_clone_roles=[4], clone_command="F_DUPFD_CLOEXEC", minimum_clone_fd=3,
        clone_eintr_retried=False, request_bytes=1760, response_bytes=112,
        actual_installed_controller_branch=True, environment_fallback_implemented=False,
        public_job_key_predicate_included=False, error_string_rendering_qualified=False,
        native_executed=False, public_route_qualified=False)
    return {PREFIX + ".hepta": raw, PREFIX + ".pseudo": policy[0],
            PREFIX + "_composition.json": support.ENCODE(proof)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "rust-std", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    generated = derive(args.runtime, args.hepta, args.rust_std)
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in generated.items():
        (args.output / name).write_bytes(raw)
    print(json.dumps({name: pin(raw) for name, raw in generated.items()}, sort_keys=True))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
