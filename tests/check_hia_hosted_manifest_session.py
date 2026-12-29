#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run the pinned hosted Worker CLI directly in a new local test state."""

import argparse
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import time
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
component = runpy.run_path(str(HERE / "check_hia_hosted_manifest_v2.py"))
ordinary, digest, require = (component[k] for k in ("ordinary", "digest", "require"))
ID, PACKAGE = component["IDENTITY"], component["COLLECTION"]
ROOT = component["ROLE"]["CURRENT"]


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def check(root, source):
    installed, stage = root / "installed", root / "depot" / PACKAGE
    inventory = HERE / "hia_collection_prepare.py"
    require(digest(ordinary(inventory)) == component["REFERENCE"], "changed helper policy")
    expected = runpy.run_path(str(inventory))["INVENTORY"]
    expected[component["WHEEL"]] = component["WHEEL_PIN"]
    require(digest(ordinary(root / "worker.hiapack", 10 << 20)) == PACKAGE and
            {p.name for p in stage.iterdir()} == set(expected), "package changed")
    for name, pin in expected.items():
        require(digest(ordinary(stage / name, 10 << 20)) == pin, "member changed")
    raw = ordinary(stage / component["WHEEL"], 10 << 20)
    with ZipFile(BytesIO(raw)) as z:
        require(len(z.namelist()) == 537 and
                {p.relative_to(installed).as_posix() for p in installed.rglob("*") if p.is_file()} == set(z.namelist()),
                "wheel inventory changed")
        for name in z.namelist():
            require(ordinary(installed / name, 16 << 20) == z.read(name), "wheel bytes changed")
    for sub, value in ((["rev-parse", "HEAD"], ROOT), (["status", "--porcelain"], "")):
        p = subprocess.run(["git", "--no-replace-objects", "-C", source, *sub], stdin=subprocess.DEVNULL,
                           capture_output=True, check=True, timeout=90,
                           env={"PATH": "/usr/bin:/bin", "GIT_OPTIONAL_LOCKS": "0"})
        require(p.stdout.decode().strip() == value, "current source differs")
    require(digest(ordinary(source / "docs" / component["CATALOG"])) == ID["catalog_sha256"], "catalog differs")
    return installed, stage / "worker-bundle.json"


def main():
    require(sys.flags.isolated and sys.flags.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for key in ("current", "package-root", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    root, source, out = args.package_root, args.current, args.output
    require(all(p.is_absolute() and p.resolve() == p for p in (root, source, out)) and
            not out.exists() and not any(out.is_relative_to(p) for p in (source, root)), "new output required")
    installed, bundle = check(root, source)
    out.mkdir(mode=0o700)
    state = out / "state"
    state.mkdir(mode=0o700)
    sys.path.insert(0, str(source))
    from tools.hia_agent_native_qualification import ToolClient, Session, scripted_loop

    profile = dict(ID, state_root=str(state), native_helpers_manifest=str(bundle), working_directory=str(installed),
                   artifact_roots=[], python_executable=sys.executable)
    profile_pin = digest(wire(profile))
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
           "HOME": str(out), "TMPDIR": str(out)}
    cli = [sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
           "--native-helpers-manifest", bundle, "--expected-native-helpers-sha256", ID["native_helpers_sha256"]]
    observed = subprocess.run([*cli, "--installation-manifest"], input=b"", cwd=installed, env=env,
                              capture_output=True, timeout=120)
    require(observed.returncode == 0 and not observed.stderr and json.loads(observed.stdout) == ID,
            "hosted identity changed")
    cli.extend(["--state-root", state])
    for key in ("worker_sha256", "backend_sha256", "catalog_sha256"):
        cli.extend(["--expected-" + key.replace("_", "-"), ID[key]])
    cli.append("--request-json-stdin")
    replies = []
    start = time.monotonic()

    def record(event):
        with (out / "private.jsonl").open("ab") as stream:
            stream.write(wire(event) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())

    def call(name, arguments):
        request = dict(schema="hia-agent-worker-request-v1", tool=name, arguments=arguments,
                       profile_sha256=profile_pin, catalog_sha256=ID["catalog_sha256"])
        request["request_sha256"] = digest(wire(request))
        one = time.monotonic()
        proc = subprocess.run(cli, input=wire(request) + b"\n", capture_output=True, cwd=installed, timeout=120,
                              env=dict(env, HIA_TRANSPORT_ARGUMENTS_SHA256=digest(wire(arguments))))
        require(proc.returncode == 0 and not proc.stderr and proc.stdout, "hosted CLI refused " + name)
        report = json.loads(proc.stdout)
        require(report["schema"] == "hia-agent-worker-report-v1" and report["tool"] == name
                and report["complete"] is True and report["profile_sha256"] == profile_pin
                and report["request_sha256"] == request["request_sha256"]
                and all(report[key] == value for key, value in ID.items()), "response identity differs")
        replies.append(dict(tool=name, seconds=time.monotonic() - one))
        return report["response"]

    client = ToolClient(call, journal=record)
    session = Session(client, prefix="hosted-manifest")
    scene = scripted_loop(session, target_slot="private-rehearsal", source_format="hia-asm.v2")
    require(set(client.tools) == {row["tool"] for row in replies} and len(client.tools) == 12, "incomplete tool run")
    require(check(root, source) == (installed, bundle), "installed package changed")
    with (out / "private-scene.json").open("xb") as stream:
        stream.write(wire(scene) + b"\n")
    response = dict(schema="hepta.audit.hosted-helper-session.v1", hepta=ROOT, package=PACKAGE, identity=ID,
                    tools=Counter(r["tool"] for r in replies), calls=len(replies), elapsed_seconds=time.monotonic() - start,
                    intake=scene["source_format"], workload_complete=scene["evaluation"]["planned_workload_complete"],
                    outcome=scene["evaluation"]["outcome"], stale_status=scene["stale_adoption"]["status"],
                    restored=scene["slot_status"]["active_artifact"] == scene["baseline_build"]["native_artifact"],
                    runtime_ssh=False, installed_native_worker=False, activated=False)
    with (out / "report.json").open("x") as stream:
        json.dump(response, stream, sort_keys=True, indent=2)
        stream.write("\n")
    print(json.dumps(response, sort_keys=True))


if __name__ == "__main__":
    main()
