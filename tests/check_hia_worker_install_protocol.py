#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reproduce an archived installer and measure its refusal of current hosted inputs."""

import argparse
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import time

pair = runpy.run_path(str(Path(__file__).resolve().with_name("hia_worker_store_pair.py")))
helpers = pair["helpers"]
digest, require, capture = (helpers[key] for key in ("digest", "require", "capture"))
HISTORICAL = "cb47c1688d72db1fa8ea6867629125a7a2332ae7af3a3135904175c891c4fc03"
HISTORICAL_BUILDER = "a269d454dbad5ec5ed9b7ab2e2fa6c43b34ff58f0324ae2e234d84a6bc4071fb"
HISTORICAL_INSTALL = "3a75ab154c53dee228eda0f29fd77a62ec507ed2dd3e0338733b28be99827f4a"
HISTORICAL_FIXTURE = "bf2cfbc9f9767be73240f8d612540f327025636d746914c480944698f333384a"
FIXTURE03 = "d1c0c3e8bfd89932db52684c5aeff183204d76d508cd4c01104e2cf7db4c8343"
BINDER = "50d3cbd077f033c2b2d5027bf6a68acff20c3f7fc41013a09eca4847554095c5"
CURRENT = "a1cba585fe93d51a3e2c8131bbfc5f362cd1b52b"
CURRENT_B3 = "b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"
CURRENT_CATALOG = "e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9"
STORE = "df647c2c3b149ca903fcad4e5429e36997e290071fae96518ac6905ff711781e"
ORDER = ("source_build_policy", "selfhost", "source_build_packer")


def result(command, wire=b"", *, cwd, timeout=60):
    return subprocess.run(command, input=wire, capture_output=True, env={"PATH": ""}, cwd=cwd, timeout=timeout)


def call(command, wire, cwd):
    proc = result(command, wire, cwd=cwd)
    require(proc.returncode == 0 and not proc.stderr and proc.stdout, "native command refused")
    return proc.stdout


def pack(magic, code, inputs):
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    raw = magic + struct.pack("<" + "Q" * len(inputs), *map(len, inputs)) + b"".join(inputs)
    source = ctypes.create_string_buffer(raw)
    output = ctypes.create_string_buffer((4 << 20) + 16)
    image = NativeHiaJsonImage(code, digest(code))
    size = image._checked_default_entry(source, len(raw), output, 4 << 20, None, 0)
    require(176 < size <= 4 << 20 and source.raw == raw + b"\0" and output.raw[4 << 20:] == bytes(16),
            "native packer changed extents")
    data = output.raw[:size]
    require(data.startswith(b"\x7fELF") and data.endswith(b"".join(inputs)), "native packer changed the payload")
    return data


def construct(args):
    out = args.output
    directory = args.archive / "examples/hia_bootstrap"
    inputs, programs, products = {}, {}, {}

    def source(name):
        raw = helpers["ordinary"](directory / (name + ".hepta"), 1 << 20)[0]
        require(inputs.setdefault(name, digest(raw)) == digest(raw), "assembly changed")
        return raw

    def publish(name, raw):
        path = out / name
        helpers["release"]["put"](path, raw, 0o500)
        products[name] = dict(bytes=len(raw), sha256=digest(raw))
        return path

    helpers["ordinary"](args.compiler, 1 << 20, helpers["SEED"])
    images = [call([args.compiler], source(name), out) for name in ORDER]
    builder = publish("cross-bootstrap", pack(b"HIASBL01", images[2], images))
    generations = []
    for index in range(3):
        images = [call([builder, "compile"], source(name), out) for name in ORDER]
        current = pack(b"HIASBL01", images[2], images)
        require(digest(images[1]) == HISTORICAL and digest(current) == HISTORICAL_BUILDER,
                "standalone generation differs from archived compiler")
        builder = publish(("stage-1", "stage-2", "hia-source-build")[index], current)
        generations.append(dict(compiler=digest(images[1]), builder=digest(current)))
    publish("compiler", images[1])

    def compile_one(name):
        if name not in programs:
            programs[name] = call([builder, "compile"], source(name), out)
        return programs[name]

    def program(name, magic, packer, *components):
        return publish(name, pack(magic, compile_one(packer), [compile_one(c) for c in components]))

    owner = program("hia-worker-install-owner", b"HIAWIPK1", "worker_install_owner_packer",
                    "worker_install_owner", "worker_install_dag", "sha256_stream")
    runner = program("hia-subprocess", b"HIASUPK1", "subprocess_packer", "subprocess")
    capture_tool = program("hia-source-capture", b"HIACAPK1", "source_capture_packer",
                           "source_capture", "sha256_stream")
    unbound = program("unbound", b"HIAENPK1", "worker_install_entry_packer", "worker_install_entry", "sha256_stream")
    binder = program("binder", b"HIASBL01", "source_build_packer", "worker_install_entry_bind",
                     "selfhost", "source_build_packer")
    pins = b"".join(sha256(path.read_bytes()).digest() for path in (owner, runner, builder, capture_tool))
    raw = unbound.read_bytes()
    entry = call([binder, "build"], b"HIAENBD1" + pins + raw, out)
    require(entry == raw[:824] + pins + raw[952:] and digest(entry) == HISTORICAL_INSTALL,
            "native entry differs from the observed installed product")
    published = publish("hia-worker-install", entry)
    require(call([published, "--help"], b"", out).startswith(b"usage: hia-worker-install "), "missing CLI usage")
    author = program("source-worker-install-bind", b"HIASBL01", "source_build_packer",
                     "source_worker_install_bind", "selfhost", "source_build_packer")
    require(digest(author.read_bytes()) == BINDER, "installation author differs")
    return dict(source_sha256=inputs, products=products, generations=generations)


def controls(args):
    # This fixture uses its own mechanical owner. Its historical assertion
    # named 01, but its source revision publishes only 03. Check exactly 03.
    from tools.hia_worker_protocols import PROTOCOLS, protocol
    require(PROTOCOLS == ("03",) and protocol().options_magic == b"HIAWOP03", "unsupported protocol")
    script = args.archive / "tools/qualify_hia_worker_install_entry.py"
    original = helpers["ordinary"](script, 1 << 20, HISTORICAL_FIXTURE)[0]
    match = b"assert options==b'HIAWOP01'"
    require(original.count(match) == 1, "historical fixture shape differs")
    revised = original.replace(match, b"assert options==b'HIAWOP03'")
    require(digest(revised) == FIXTURE03, "fixture changed outside protocol field")
    out = args.output
    path = out / "cli03.py"
    helpers["release"]["put"](path, revised)
    cli = [sys.executable, "-IB", path, "--unbound", out / "unbound", "--binder", out / "binder",
           "--runner", out / "hia-subprocess", "--seed", out / "hia-source-build",
           "--capture", out / "hia-source-capture", "--compiler", out / "compiler", "--output", out / "cli03"]
    proc = subprocess.run(cli, cwd=out, stdin=subprocess.DEVNULL, capture_output=True,
                          env={"PATH": "/usr/bin:/bin", "HOME": str(out), "TMPDIR": str(out)}, timeout=300)
    require(proc.returncode == 0 and not proc.stderr and proc.stdout.splitlines()[-1] == b"ENTRY_COMPONENT_PASSED 60",
            "CLI controls incomplete")
    records = [json.loads(line) for line in proc.stdout.splitlines()[:-1]]
    require(len(records) == len({row["case"] for row in records}) == 60
            and all(row["passed"] is True for row in records), "incomplete control inventory")
    demo = (out / "cli03/fresh/stdout.bin").read_bytes()
    header = struct.unpack_from("<8s15Q", demo)
    start = 288 + header[13] + header[14]
    require(demo[start:start + 8] == b"HIAWOP03", "wrong fresh option header")
    return dict(cases=[r["case"] for r in records], mechanical_owner_only=True, observed_options="HIAWOP03",
                original_fixture=HISTORICAL_FIXTURE, corrected_fixture=FIXTURE03)


def probe_frames(args):
    from tools.generate_hia_worker_install_bind import PROFILE_IMAGES, REFERENCES
    from tools.hia_worker_protocols import protocol
    identity = helpers["release"]["IDENTITY"]
    root = args.package.parent / "store" / STORE
    helper = capture(root / "worker-bundle.json", 0o400, identity["native_helpers_sha256"])
    launcher = capture(root / pair["LAUNCHER"], 0o500, pair["LAUNCHER_SHA"])
    package = bytes.fromhex(STORE)
    pins = b"".join(bytes.fromhex(identity[key + "_sha256"]) for key in ("catalog", "backend", "worker", "native_helpers"))
    roles = [row[1] for row in PROFILE_IMAGES] + [Path(row[1]).name for row in REFERENCES]
    require(len(roles) == 18 and not any((root / name).exists() for name in roles), "profile inventory changed")
    fixtures = {
        "identity_only": (4, 0, pins),
        "no_profile_executables": (1, 0, package, helper),
        "no_bound_capsule": (3, 0, helper, b"", launcher, pins, struct.pack("<Q", 0), package),
        "no_evaluate_full_roles": (5, 6, package, pins),
        "no_capsule_for_descriptor": (7, 6, package, launcher),
        "no_original_installation_products": (8, 0, package, helper),
    }
    observed = {}
    for key, (mode, variant, *parts) in fixtures.items():
        wire = struct.pack("<8s3Q", b"HIAWIB01", mode, variant, len(parts))
        wire += b"".join(struct.pack("<Q", len(value)) + value for value in parts)
        proc = result([args.output / "source-worker-install-bind", "build"], wire, cwd=args.output)
        if mode == 4:
            require(proc.returncode == 0 and not proc.stderr and proc.stdout == helpers["wire"](identity)[:-1],
                    "native identity formatting differs")
        else:
            require(proc.returncode == 16 and not proc.stdout and not proc.stderr, "incomplete frame accepted")
        observed[key] = dict(input_sha256=digest(wire), output_sha256=digest(proc.stdout),
                             stdout_bytes=len(proc.stdout), returncode=proc.returncode)
    return dict(frames=observed, profile_executables_absent=roles, native_protocol=protocol().number,
                required_helpers=protocol().helper_count, required_records=protocol().record_count)


def validate_inputs(args):
    pair["archived"](args.archive)
    require(args.source.is_absolute() and args.source.resolve(strict=True) == args.source, "canonical current source")
    git = ["git", "--no-replace-objects", "-C", args.source]
    for argv, expected in ((["rev-parse", "HEAD"], CURRENT), (["status", "--porcelain"], "")):
        observed = subprocess.run([*git, *argv], capture_output=True, timeout=60, stdin=subprocess.DEVNULL,
                                  env={"PATH": "/usr/bin:/bin", "GIT_OPTIONAL_LOCKS": "0"}, check=True)
        require(observed.stdout.decode().strip() == expected, "current checkout changed")
    helpers["ordinary"](args.b3, 1 << 20, CURRENT_B3)
    helpers["ordinary"](args.package, 10 << 20, STORE)
    helpers["ordinary"](args.compiler, 1 << 20, helpers["SEED"])
    cold = json.loads(helpers["ordinary"](args.cold, 64 << 20, args.cold_sha256)[0])
    require(cold["generation_sha256"] == [CURRENT_B3] * 3 and len(cold["source_manifest"]) == 2198,
            "current cold compiler or manifest differs")
    for relative, expected in cold["source_manifest"].items():
        path = args.source / relative
        require(path.resolve(strict=True) == path and path.is_relative_to(args.source)
                and digest(path.read_bytes()) == expected, "changed current cold source")
    name = "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
    require(digest((args.source / name).read_bytes()) == CURRENT_CATALOG, "changed catalog")
    old, current = (json.loads((root / name).read_bytes())["tools"] for root in (args.archive, args.source))
    require(len(old) == 11 and [row["name"] for row in current] == [row["name"] for row in old] + ["hia_slot_status"],
            "catalog tool delta differs")
    return sorted(str(path.relative_to(args.archive)) for path in
                  (args.archive / "examples/hia_bootstrap").glob("worker_install*")
                  if not (args.source / path.relative_to(args.archive)).exists())


def main():
    require(sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    cli = argparse.ArgumentParser(allow_abbrev=False)
    for key in ("archive", "source", "compiler", "b3", "cold", "package", "output"):
        cli.add_argument("--" + key, type=Path, required=True)
    cli.add_argument("--cold-sha256", required=True)
    cli.add_argument("--fixture-checks", action="store_true")
    args = cli.parse_args()
    started = time.monotonic()
    missing = validate_inputs(args)
    require(len(missing) == 24, "archived installation source delta changed")
    require(args.output.is_absolute() and args.output.resolve() == args.output and not args.output.exists()
            and not any(args.output.is_relative_to(p) for p in (args.source, args.archive, args.package.parent)),
            "fresh private output outside the inputs required")
    args.output.mkdir(mode=0o700)
    sys.path.insert(0, str(args.archive))
    products = construct(args)
    author = probe_frames(args)
    fixture = controls(args) if args.fixture_checks else None
    out = args.output / "private"
    command = [args.output / "hia-worker-install", "--output", out, "--compiler", args.b3,
               "--cold-report", args.cold, "--package", args.package, "--package-sha256", STORE,
               "--source", args.source, "--timeout-seconds", "120"]
    then = time.monotonic()
    proc = result(command, cwd=args.output, timeout=140)
    elapsed = time.monotonic() - then
    require(proc.returncode == 65 and not proc.stderr and not proc.stdout and not out.exists(),
            "unexpected native installer outcome. Inspect private output")
    for name, info in products["products"].items():
        capture(args.output / name, 0o500, info["sha256"])
    require(validate_inputs(args) == missing, "source changed during observation")
    report = dict(schema="hepta.audit.native-worker-install-compatibility.v1", status="EXPECTED_REFUSAL",
                  current= CURRENT, archived=pair["ARCHIVE"], package=STORE, seed=helpers["SEED"],
                  current_b3=CURRENT_B3, current_cold=args.cold_sha256, current_source_files_rechecked=2198,
                  missing_legacy_install_sources=missing, construction=products, author=author, controls=fixture,
                  returncode=proc.returncode, stdout_bytes=0, stderr_bytes=0, installer_seconds=elapsed,
                  total_seconds=time.monotonic() - started, current_installation_created=False,
                  native_worker_receipt_issued=False, production_activated=False)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
