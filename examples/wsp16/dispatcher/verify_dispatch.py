"""Build and run the in-process MCP probe in a disposable copy of one Runtime revision."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REVISION = "f3cba776349f25d01b609d3ec0c804d4376a582c"
NATIVE = "examples/wsp16/rust/native16.rs"
PINS = {
    "src": "dc8eef3c0bbd78b1fc01f53e1d251a9d3ceabee5c7f7b3008d8b7306887f5416",
    "vendor": "71e0bcc11b1cfb2b3ed19852199bfa3fa2ff19cdee1ae3e7c7fa1379781ddc5f",
    "Cargo.toml": "bf00111f6ec88df9df4d0d1d14c125a64ce4f6bdc6724ba20e70498f56dcae7f",
    "Cargo.lock": "1509860cac0e7f26e6a845edfec1c87ae3bd92380ecaa357457e5263e861d631",
    NATIVE: "b8f5eb8d7801343dc4d7511a70802cffe33bf6862fc88b52e1b3a5790f004786",
}
PRESERVED = {
    "src/mcp/weight_program.rs": "cb6a5a83ddd5b1768cee7469591d55d83f511a7c2b62c84f09b523c719be9120",
    "src/mcp/energy.rs": "786c884c5c9c5418b182ef535cd2b470d4f9587d1e373692a26038d7db2967a0",
    "src/mcp/runtime/request_audit.rs": "b5189f2923153ffa83d0b45a7cdf89873b0f17ebbe6ec1b174c05bab291d73da",
    "Cargo.toml": PINS["Cargo.toml"],
    "Cargo.lock": PINS["Cargo.lock"],
}
LIBS = {
    "libwsp16_action.so": "3cd569401129a3962a64cae8b575aa183f3839e2731362526e790d4dc929155a",
    "libwsp16_choose16.so": "e487b4b8f28fa87304463aecdc78736c90c4b02316f4de02c4ebe3aa550299e3",
    "libwsp16_cuts.so": "c7ec2928432079d720e50b62fc4b7ef46d5fe3b848b91a331ea13c6b5d81a6c9",
    "libwsp16_patch.so": "e3e828f14fe5f047726eb44269f7cae94c6153eed9b2e45c0985a22c0238ca18",
    "libwsp16_risk.so": "4f7df6f969f7b835a36d2f59de0c1537287bad7e581997ddcf7616d8d083955b",
    "libwsp16_settle.so": "8724895e3cc6d7f0021d6199f07a8b245045c7528104ae662f1764ca2ffb3740",
    "libwsp16_witness.so": "66f3ed3346591fe44d09e0a74d24c5ad66e452f93ee756950f3431fac72787c0",
    "libroute16.so": "1418d6057325b99eb63268b2656701bd186c97a9e93a0ac11e35c696b82adb02",
}
SOURCES = ["panel24.rs", "dispatcher.rs", "coupled.rs", "handler.inc", "probe.rs", "verify_dispatch.py"]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree(path: Path) -> str:
    h = hashlib.sha256()
    for item in sorted(path.rglob("*")):
        check(not item.is_symlink(), "unexpected symlink")
        if item.is_file():
            h.update(item.relative_to(path.parent).as_posix().encode() + b"\0")
            h.update(hashlib.sha256(item.read_bytes()).digest())
    return h.hexdigest()


def verify(path, pins):
    for name, expected in pins.items():
        item = path / name
        computed = tree(item) if item.is_dir() else sha(item)
        check(computed == expected, f"mismatched input {name}")


def isolate(origin: Path, target: Path):
    for name in PINS:
        before, after = origin / name, target / name
        after.parent.mkdir(exist_ok=True, parents=True)
        if before.is_dir():
            shutil.copytree(before, after, symlinks=True)
        else:
            shutil.copyfile(before, after)
    verify(target, PINS)

    lib = target / "src/lib.rs"
    lib.write_text(lib.read_text().replace(
        "pub mod mcp;", "extern crate self as hepta_runtime;\npub mod mcp;"))
    mcp = target / "src/mcp"
    mod = mcp / "mod.rs"
    mod.write_text(mod.read_text() + "\npub mod wsp16_isolated;\n")
    server = mcp / "server.rs"
    server_src = server.read_text()
    anchor = '\n\t"weight_artifact_patch",'
    check(server_src.count(anchor) == 1, "tool list")
    server_src = server_src.replace(anchor, '\n\t"weight_space_preview",' + anchor)
    pos = server_src.index("\n\t#[tool(", server_src.index("async fn weight_semantic_replay("))
    server.write_text(server_src[:pos] + "\n" + (HERE / "handler.inc").read_text() + server_src[pos:])

    # Keep the native parser, validation, patch, simulations, risk and NDU checks.
    # The historical Backend below this marker expected 12 output rows.
    marker = "#[cfg(runtime_host)]\nimpl wp::Backend for Offline"
    native = (target / NATIVE).read_text()
    check(native.count(marker) == 1, "historical adapter boundary")
    prefix = native.partition(marker)[0]
    module = mcp / "wsp16_isolated.rs"
    module.write_text("#![allow(unexpected_cfgs)]\n" + prefix +
                      "\n".join((HERE / name).read_text() for name in SOURCES[:3]))
    (target / "tests").mkdir()
    shutil.copyfile(HERE / "probe.rs", target / "tests/wsp16_isolated.rs")
    verify(target, PRESERVED)


def run(args, scratch: Path):
    root = args.runtime.resolve()
    temp = scratch / "test-runtime"
    native, route = args.native.resolve(), args.route.resolve()
    check(not any(c.isspace() for c in str(native)), "native path must be whitespace-free")
    for name, expected in LIBS.items():
        path = (route if name == "libroute16.so" else native) / name
        check(sha(path) == expected, f"unexpected HIA library {name}")
    isolate(root, temp)
    env = {k: os.environ[k] for k in ("PATH", "CARGO_HOME", "RUSTUP_HOME", "HOME") if k in os.environ}
    env.update(
        TMPDIR=str(scratch),
        CARGO_TARGET_DIR=str(scratch / "target"),
        CARGO_INCREMENTAL="0",
        CARGO_BUILD_JOBS="2",
        CARGO_PROFILE_DEV_DEBUG="0",
        CARGO_PROFILE_DEV_OPT_LEVEL="0",
        CARGO_PROFILE_DEV_BUILD_OVERRIDE_OPT_LEVEL="0",
        RUSTFLAGS=("-C link-arg=-Wl,--threads=1 --cfg wsp16_dispatch_test "
                   f"--cfg runtime_host -L native={native}"),
        LIBRARY_PATH=os.pathsep.join([str(route), str(native)]),
        LD_LIBRARY_PATH=os.pathsep.join([str(route), str(native)]),
    )
    if args.build_cache:
        cache = args.build_cache.resolve()
        check(not cache.is_relative_to(root), "use a disposable cache outside Runtime")
        env["CARGO_TARGET_DIR"] = str(cache)

    def command(*cmd) -> str:
        return subprocess.run(cmd, cwd=temp, env=env, check=True, text=True,
                              stdout=subprocess.PIPE).stdout.strip()

    receipt = {
        "revision": REVISION,
        "pins": PINS,
        "preserved": PRESERVED,
        "libraries": LIBS,
        "adapter": {name: sha(HERE / name) for name in SOURCES},
        "test_src": tree(temp / "src"),
        "rustc": command("rustc", "-V"),
        "cargo": command("cargo", "-V"),
        "transport": "rmcp/tokio::io::duplex",
        "default_features": False,
    }
    check(receipt["rustc"].startswith("rustc 1.95.0 "), "requires rustc 1.95.0")
    for label in (["public", "bound"] if args.private else ["public"]):
        if label == "bound":
            env["WSP16_FIXTURE"] = str(args.private.resolve())
            env["WSP16_TABLE"] = str(args.table.resolve())
        output = command("cargo", "test", "--frozen", "--no-default-features", "--test",
                         "wsp16_isolated", "--", "--nocapture", "--test-threads=1")
        rows = re.findall(r"WSP16_RECEIPT (\{.*\})", output)
        check(len(rows) == 1 and "1 passed; 0 failed" in output, "incomplete probe")
        receipt[label] = json.loads(rows[0])
        check((receipt[label]["private"] is not None) == (label == "bound"), "wrong evidence")
        verify(temp, PRESERVED)
    verify(root, PINS)
    print(json.dumps(receipt, sort_keys=True, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", type=Path, help="Trusted pinned HeptaRuntime checkout")
    parser.add_argument("native", type=Path, help="Seven frozen HIA shared objects")
    parser.add_argument("route", type=Path, help="Bound libroute16.so directory")
    parser.add_argument("--private", type=Path, help="Pinned T/N and two binary32 payloads")
    parser.add_argument("--table", type=Path, help="Pinned V in twelve Q24 little-endian i64")
    parser.add_argument("--build-cache", type=Path, help="Optional trusted disposable Cargo target")
    args = parser.parse_args()
    check(bool(args.private) == bool(args.table), "provide both --private and --table")
    with tempfile.TemporaryDirectory(prefix="wsp16-isolated-") as name:
        run(args, Path(name))


if __name__ == "__main__":
    main()
