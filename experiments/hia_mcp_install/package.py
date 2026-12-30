# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Package the identical inventory server sources and the reviewed offline HIA tools."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib

HERE = Path(__file__).resolve().parent
NAME = "hia-mcp-linux-x86_64"
DERIVED = "1f69611074746a052fb984c64fc83273c6a7a07d38194814c65adc185f29ef75"
STAGE = "ecd89f418e018347306958a7028eac10404ff0c673dde9c8e620ab44ee185b58"
TOOLS = "2698a8d65ea697d3fc91d971186167b6420c71d697f899504c23808ea1eb6b64"
RUNTIME = "d3cda2ac15280c6c5dc864dee1a2eb8481ccbca790d71c54d7ed698c12e79050"
LEGACY = "1044e28ea68a18d6a0681cff9cd5f835e26e91c9a669dab01256b9592f64ca51"


def require(ok, error):
    if not ok:
        raise ValueError(error)


def sha(raw):
    return sha256(raw).hexdigest()


def read(path, expected=None):
    require(path.is_file() and not path.is_symlink(), "missing file " + path.name)
    raw = path.read_bytes()
    require(expected is None or sha(raw) == expected, "changed file " + path.name)
    return raw


def manifest(path, expected):
    raw = read(path, expected)
    return {name: digest for digest, name in (line.split() for line in raw.decode().splitlines())}


def put(path, raw, mode=0o400):
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(mode)


def dependencies(lock):
    return {(p["name"], p["version"], p["checksum"]) for p in tomllib.loads(lock.decode())["package"]
            if "source" in p}


def derive(inventory, core_dir, base, destination):
    read(inventory / "stage.py", STAGE)
    sys.path.insert(0, str(inventory))
    import stage

    destination.mkdir()
    core = stage.shared(core_dir)
    core.shared(base)
    pins = manifest(inventory / "derived.sha256", DERIVED)
    require(stage.derive(core, base, destination) == pins, "inventory sources differ")


def compile_server(source, runtime, build, inventory):
    require(subprocess.check_output(["rustc", "-V"], text=True).startswith("rustc 1.95.0 "), "compiler")
    frozen = read(HERE / "standalone.lock")
    require(dependencies(frozen) <= dependencies(read(runtime / "Cargo.lock", RUNTIME)), "unknown dependency")
    pins = manifest(inventory / "derived.sha256", DERIVED)
    build.mkdir()
    (build / "src").mkdir()
    for name, digest in pins.items():
        put(build / "src" / name, read(source / "src" / name, digest))
    put(build / "Cargo.toml", read(HERE / "standalone.toml"))
    put(build / "Cargo.lock", frozen)
    cargo = Path(os.environ["CARGO_HOME"]).resolve(strict=True)
    env = dict(PATH=os.environ["PATH"], CARGO_HOME=str(cargo), LC_ALL="C",
               CARGO_ENCODED_RUSTFLAGS=f"--remap-path-prefix={cargo}=/cargo\x1f--remap-path-prefix={build}=/src")
    subprocess.run(["cargo", "build", "--frozen", "--release", "--jobs", "2"], check=True,
                   cwd=build, env=env, timeout=900)
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--frozen", "--format-version", "1", "--filter-platform",
         "x86_64-unknown-linux-gnu"], cwd=build, env=env, timeout=60))
    binary = read(build / "target/release/server")
    for path in (str(cargo), str(build), "/workspace/", "/home/", "/root/"):
        require(path.encode() not in binary, "local build path in optimized binary")
    return binary, metadata


def licenses(metadata):
    # Preserve each crate's provided license/notice text. Identical texts are grouped.
    texts = {}
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    for name in ("Apache-2.0", "MIT"):
        text = read(sysroot / "share/doc/rust/licenses" / (name + ".txt"))
        texts[text] = ["Rust 1.95.0 " + name]
    for c in sorted(metadata["packages"], key=lambda pkg: (pkg["name"], pkg["version"])):
        if not c["source"]:
            continue
        directory = Path(c["manifest_path"]).parent
        files = sorted(f for f in directory.iterdir() if f.is_file() and
                       f.name.lower().startswith(("license", "copying", "notice", "copyright")))
        require(bool(files), "missing notices " + c["name"])
        for f in files:
            texts.setdefault(read(f), []).append(f'{c["name"]} {c["version"]} {f.name}')
    header = (b"Rust stdio adapter based on hepta-runtime, modified for offline HIA assembly.\n"
              b"Copyright 2026 Muvon Un Limited and TrillionniumFoundation. Apache-2.0.\n"
              b"Dependency notices for the Linux x86-64 build follow.\n")
    return header + b"".join(b"\n=== " + ", ".join(names).encode() + b" ===\n\n" + text + b"\n"
                               for text, names in texts.items())


def package(source, commands, hepta, binary, metadata, output):
    output.mkdir()
    dest = output / NAME
    dest.mkdir()
    session = dest / "session"
    session.mkdir()
    (session / "bin").mkdir()
    (session / "scratch").mkdir()
    (dest / "examples").mkdir()
    put(session / "server", binary, 0o500)
    for name, digest in manifest(source / "src/files.sha256", TOOLS).items():
        data = read(commands / name, digest)
        put(session / "bin" / name, data, 0o400 if name.endswith(".sha256") else 0o500)
    for name in ("install.sh", "config.sh", "hia-mcp", "selftest.sh"):
        put(dest / name, read(HERE / name), 0o500)
    put(dest / "README.md", read(HERE / "使用说明.md"))
    put(dest / "LICENSES.txt", licenses(metadata))
    put(dest / "client.example.json", read(HERE / "client.example.json"))
    examples = {e["mode"]: e["source"].encode() for e in json.loads(read(source / "src/examples.json"))}
    put(dest / "examples/shift.hepta", examples["elf"])
    put(dest / "examples/count.json", examples["core-exports"])
    put(dest / "examples/legacy_core.json",
        read(hepta / "tests/fixtures/hia_payload_bound/legacy_core.core.hepta", LEGACY))
    lines = [f"{sha(read(p))}  {p.relative_to(dest)}\n" for p in sorted(dest.rglob("*")) if p.is_file()]
    put(dest / "SHA256SUMS", "".join(lines).encode())
    for path in (session / "bin", session, dest / "examples"):
        path.chmod(0o500)
    archive = output / (NAME + ".tar.xz")
    env = dict(LC_ALL="C", PATH="/usr/bin:/bin", XZ_OPT="-6e -T1")
    subprocess.run(["tar", "--sort=name", "--format=gnu", "--mtime=@0", "--owner=0", "--group=0",
                    "--numeric-owner", "-cJf", archive.name, NAME], cwd=output, env=env, check=True)
    digest = sha(read(archive))
    put(output / (archive.name + ".sha256"), f"{digest}  {archive.name}\n".encode())
    return {"archive_sha256": digest, "archive_bytes": archive.stat().st_size,
            "server_sha256": sha(binary), "server_bytes": len(binary),
            "toolchain_sha256": TOOLS, "derived_sources_sha256": DERIVED,
            "runtime_lock_sha256": RUNTIME, "standalone_lock_sha256": sha(read(HERE / "standalone.lock")),
            "file_manifest_sha256": sha(read(dest / "SHA256SUMS"))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("runtime-root", "hepta-root", "work"):
        parser.add_argument("--" + key, type=Path, required=True)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--bin", type=Path, help="directory containing the 13 pinned HIA tools and manifests")
    inputs.add_argument("--inventory-work", type=Path, help="reuse the verified inventory replay directory")
    parser.add_argument("--inventory", type=Path, default=HERE.parent / "hia_text_inventory_mcp")
    parser.add_argument("--base", type=Path, default=HERE.parent / "hia_x64_mcp")
    parser.add_argument("--core", type=Path, default=HERE.parent / "hia_core_mcp")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    roots = [p.resolve(strict=True) for p in (args.runtime_root, args.hepta_root, args.inventory)]
    runtime, hepta, inventory = roots
    work = args.work.resolve()
    if args.bin:
        commands = args.bin.resolve(strict=True)
        base = args.base.resolve(strict=True)
        core = args.core.resolve(strict=True)
        roots.extend((commands, base, core))
        source = work / "inventory"
    else:
        source = args.inventory_work.resolve(strict=True)
        roots.append(source)
        commands = source / "session/bin"
    require(not any(p in work.parents for p in [HERE, *roots]), "use new private build directory")
    os.umask(0o077)
    work.mkdir()
    if args.bin:
        derive(inventory, core, base, source)
    binary, metadata = compile_server(source, runtime, work / "build", inventory)
    report = package(source, commands, hepta, binary, metadata, work / "dist")
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
