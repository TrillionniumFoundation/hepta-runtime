#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Package and verify the six host components for the private ARM64 two-host check."""

import argparse
import base64
from hashlib import sha256
import json
import lzma
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys


HEPTA = "a1cba585fe93d51a3e2c8131bbfc5f362cd1b52b"
COMPILER = "b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"
CATALOG = "e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9"
WORKER = "624e7ee00dfc81f2a6862948dfe051c42ab7b81c1f9d58dacae6439288938ac8"
GATE = "847c0c75a22ba77a145201aa410cce37a023b22e29379aef271558f1fc3960a4"
OBSERVE = "07607c6763a4aae97f5817a123e498df1d8ce1d6c7e020ab005c9721b87a33ed"
MANIFESTS = {
    "container": "db91c51cf993738a34b35009622e3399e352fffc6040441f9ea587863021a591",
    "core_admission": "b1708c5f56757b74751faddbd0d7148088e18d97dffaecd9d0828daa52ba5268",
    "json_canonical": "b1617da3773c511378258747f971cb87c27a7259bff594e493cded4291954cb2",
    "json_decode": "4b71ef4f787e6f275e6f1826e6f90bca730f78f3a3540a8dadad80b1e0826e4b",
    "lowering": "ee876df183a70cca084aff3a34e91aec569ec31a95692a7db9ad7402ea818d33",
    "packet": "479b8e08d00c5848aa5feb5a01427ef6d5a8964945c57df9466060cac71e51b2"
}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def read(path, pin=None, size=4 << 20):
    need(path.resolve(strict=True) == path and path.is_file() and path.stat().st_nlink == 1
         and 0 < path.stat().st_size <= size, "original bounded input required")
    data = path.read_bytes()
    need(pin is None or sha256(data).hexdigest() == pin, "input digest differs")
    return data


def save(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o400)
    need(read(path) == raw, "written bytes changed")


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def module(name, pin):
    path = Path(__file__).resolve().with_name(name)
    read(path, pin)
    return runpy.run_path(str(path))


def validate(files):
    inventory, expected = {}, set()
    for role, pin in MANIFESTS.items():
        manifest = role + "/manifest.json"
        data = files[manifest]
        need(sha256(data).hexdigest() == pin, "manifest digest differs")
        record = json.loads(data)
        image = record["image_path"]
        need(record["compiler_sha256"] == COMPILER and image == Path(image).name and image.endswith(".image.bin"),
             "image locator or compiler differs")
        key = role + "/" + image
        need(sha256(files[key]).hexdigest() == record["image_sha256"], "image digest differs")
        expected.update((manifest, key))
        inventory[role] = record["image_sha256"]
    need(set(files) == expected, "unexpected member")
    return inventory


def pack(source, output):
    control = source / "hosted-arm64-native-json-core-owners/preparation.json"
    original = json.loads(read(control))
    files = {}
    for role, pin in MANIFESTS.items():
        row = original[role + "_identity"]
        for key in ("manifest", "image"):
            path = Path(row[key + "_path"])
            need(source in path.parents, "component outside local preparation")
            files[role + "/" + path.name] = read(path, pin if key == "manifest" else row["image_sha256"])
    validate(files)
    data = lzma.compress(json.dumps({k: base64.b64encode(v).decode() for k, v in files.items()},
                                    sort_keys=True).encode())
    save(output, data)
    return dict(files=12, bytes=len(data), sha256=sha256(data).hexdigest())


def install(source, package, expected, output):
    need(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 required")
    need(source not in output.parents and source != output, "use a private external directory")
    need(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "clean environment required")

    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", *args], cwd=source, text=True).strip()

    need(git("rev-parse", "HEAD") == HEPTA and not git("status", "--porcelain"), "exact clean source required")
    compressed = read(package, expected, 1 << 20)
    decoder = lzma.LZMADecompressor(memlimit=64 << 20)
    raw = decoder.decompress(compressed, max_length=4 << 20)
    need(decoder.eof and not decoder.unused_data, "bounded single archive required")
    table = json.loads(raw)
    need(json.dumps(table, sort_keys=True).encode() == raw, "archive must be canonical")
    files = {k: base64.b64decode(v, validate=True) for k, v in table.items()}
    images = validate(files)
    api = module("hia_arm64_host_pair.py", OBSERVE)
    output.mkdir(mode=0o700)
    for role in MANIFESTS:
        (output / role).mkdir(mode=0o700)
    for name, data in files.items():
        save(output / name, data)
    fields = {"hosted_scalar_object_owner_profile": api["PROFILE"]}
    for role, pin in MANIFESTS.items():
        prefix = "hosted_scalar_object_" + role + "_manifest"
        fields[prefix] = str(output / role / "manifest.json")
        fields[prefix + "_sha256"] = pin
    choices, pins = [], {}
    for label in ("macos", "android"):
        choice = {k: v for k, v in api["TARGETS"][label].items() if k != "objects"}
        choice.update(label=label, machine=183 if label == "android" else 0x0100000c)
        choices.append(choice)
        owner = dict(fields, hosted_scalar_object_profile=choice["profile"])
        p = subprocess.run([sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                            "--installation-manifest", *api["arguments"](owner)], cwd=source, input=b"",
                           capture_output=True, timeout=30)
        need(not p.returncode and not p.stderr, "installation query failed")
        row = json.loads(p.stdout)
        need(set(row) == {"catalog_sha256", "worker_sha256", "backend_sha256"} and row["catalog_sha256"] == CATALOG
             and row["worker_sha256"] == WORKER, "installation identity differs")
        pins[label] = row
    need(pins["android"]["backend_sha256"] != pins["macos"]["backend_sha256"], "target backend identity reused")
    need(all(read(output / k) == v for k, v in files.items()) and git("rev-parse", "HEAD") == HEPTA
         and not git("status", "--porcelain"), "source or component changed")
    profile = encoded(dict(selections=choices, pins=pins, fields=fields, images=images, origin="fresh-cross-build-private-a1"))
    save(output / "private.json", profile)
    return dict(pins=pins, images=images, binding=sha256(profile).hexdigest(), installation_queries=2, business_requests=0)


def prepare(template, calibration, expected, source, remote, target, output):
    api = module("hia_arm64_host_pair.py", OBSERVE)
    gate = module("hia_cross_host_lifecycle.py", GATE)
    record = json.loads(read(calibration, expected))
    config = json.loads(read(template))
    worker = config["hia_worker"]
    host = config["hosts"][worker["host"]]
    choice, = [c for c in record["selections"] if c["label"] == target]
    need(choice["profile"] == api["TARGETS"][target]["profile"]
         and worker["worker_sha256"] == WORKER and worker["catalog_sha256"] == CATALOG,
         "expected reviewed source template")
    roots = {Path(record["fields"]["hosted_scalar_object_" + role + "_manifest"]).parent.parent
             for role in MANIFESTS}
    base, = roots
    need(all(p.is_absolute() and ".." not in p.parts and p != Path("/") for p in (source, remote, base))
         and all(a != b and a not in b.parents and b not in a.parents
                 for a, b in ((source, remote), (source, base), (remote, base))), "remote directories overlap")
    for role, pin in MANIFESTS.items():
        key = "hosted_scalar_object_" + role + "_manifest"
        need(record["fields"][key] == str(base / role / "manifest.json")
             and record["fields"][key + "_sha256"] == pin, "selected owner differs")
    need(set(record["fields"]) == {"hosted_scalar_object_owner_profile"} | {
            "hosted_scalar_object_" + k + suffix for k in MANIFESTS for suffix in ("_manifest", "_manifest_sha256")},
         "invalid owner fields")
    actual = record["pins"][target]
    need(set(actual) == {"catalog_sha256", "worker_sha256", "backend_sha256"}
         and actual["catalog_sha256"] == CATALOG and actual["worker_sha256"] == WORKER, "installation differs")
    for name in ("native_helpers_manifest", "native_helpers_sha256"):
        worker.pop(name, None)
    worker.update(actual)
    worker.update(record["fields"])
    worker.update(hosted_scalar_object_profile=choice["profile"], working_directory=str(source),
                  state_root=str(remote / "worker-state"), artifact_roots=[str(remote / "inputs")])
    api["arguments"](worker)
    host.update(allowed_write_path_prefixes=[str(remote)], allowed_read_path_prefixes=[
        str(remote), str(source), str(base), worker["python_executable"]], remote_state_dir=str(remote / "owner-state"))
    qualified = output / "qualified"
    config.update(state_dir=str(output / "qualified.controller-state"), controller_workspace_roots=[str(qualified)])
    gate["validate_config"](config, qualified, remote)
    output.mkdir(mode=0o700)
    save(output / "qa.json", json.dumps(config, sort_keys=True).encode())
    return dict(target=target, launched=False)


def main():
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for verb, paths in (("pack", ("source", "output")), ("install", ("source", "package", "output")),
                        ("prepare", ("template", "calibration", "source", "remote", "output"))):
        child = actions.add_parser(verb)
        for name in paths:
            child.add_argument("--" + name, type=Path, required=True)
        if verb != "pack":
            child.add_argument("--expected", required=True)
        if verb == "prepare":
            child.add_argument("--target", choices=("android", "macos"), required=True)
    args = vars(parser.parse_args())
    verb = args.pop("action")
    output = args["output"]
    need(output.is_absolute() and output.resolve() == output and not output.exists(), "new private output required")
    print(json.dumps({"pack": pack, "install": install, "prepare": prepare}[verb](**args), sort_keys=True))


if __name__ == "__main__":
    main()
