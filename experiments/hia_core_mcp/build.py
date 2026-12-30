# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build separately from the pinned x64 experiment. No writes to either checkout."""
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
BASE = "d327517f18c8856943298d3b6f17ad9bde8610b1f7b839ee2ae434147ee548b7"
BUNDLE = "2698a8d65ea697d3fc91d971186167b6420c71d697f899504c23808ea1eb6b64"
DERIVED = "daae0c37763433b9a7d95ad744dd17bef6da164bf06c2f779a5564dd179fef3b"
DESCRIBE = "hia_core_describe"
ASSEMBLE = "hia_core_assemble"
CORE = ["core-elf", "core-exports"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return sha256(raw).hexdigest()


def pins(path, digest):
    raw = path.read_bytes()
    require(sha(raw) == digest, "manifest changed")
    return {file: signature for signature, file in (line.split() for line in raw.decode().splitlines())}


def shared(base):
    for name, digest in pins(HERE / "base.sha256", BASE).items():
        path = base / name
        require(not path.is_symlink() and sha(path.read_bytes()) == digest, "wrong base " + name)
    spec = importlib.util.spec_from_file_location("x64_replay", base / "replay.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def catalog(base):
    desc, asm = json.loads((base / "tools.json").read_bytes())
    desc.update(name=DESCRIBE, description=(
        "Discover six HIA text modes and two primitive Core JSON modes. Each example is a complete "
        "hia_core_assemble request. No execution, proof or deployment."))
    output = desc["outputSchema"]
    props = output["properties"]
    props["examples"].update(minItems=8, maxItems=8)
    props.update(max_core_source_bytes={"const": 262144}, core_routes={"type": "object"},
                 core_contract={"type": "string"})
    for key in ("core_cli_sha256", "admit4_sha256", "version_sha256"):
        props[key] = props["emitter_sha256"]
    output["required"] = list(props)

    asm.update(name=ASSEMBLE, description=(
        "Call hia_core_describe first. Choose core-elf for primitive Core JSON with exports, "
        "core-exports for primitive Core JSON without exports. Use the other six modes for HIA text. "
        "Supply exports and a buffer bound only for exports and core-exports. Repeat identical input "
        "with next_offset to reassemble each page. Verify the full digest. No execution."))
    request = asm["inputSchema"]
    fields = request["properties"]
    fields["mode"]["enum"].extend(CORE)
    fields["source"].update(maxLength=262144, description=(
        "Exact UTF-8 source string. At most 131072 bytes of HIA text or 262144 bytes of primitive "
        "Core JSON without escapes. No NUL. The server never reads a caller-specified file."))
    fields["exports"]["description"] = "Distinct names in order. Omit embedded source exports."
    request["if"]["properties"]["mode"] = {"enum": ["exports", "core-exports"]}
    request["allOf"] = [{
        "if": {"properties": {"mode": {"not": {"enum": CORE}}}},
        "then": {"properties": {"source": {"maxLength": 131072}}},
    }]
    success, rejected = asm["outputSchema"]["oneOf"]
    props = success["properties"]
    props["mode"]["enum"].extend(CORE)
    props["entrypoint"] = {"enum": ["hia-x64", "hia-json-core"]}
    props["entrypoint_sha256"] = props["emitter_sha256"]
    for key in ("exports", "max_bytes_per_buffer"):
        props[key] = {"oneOf": [fields[key], {"type": "null"}]}
    success["required"] = list(props)
    rejected["properties"]["reason"]["enum"].append("core_admission_or_assembly_refused")
    return [desc, asm]


def sources(base, dest):
    dest.mkdir()
    for unit in ("server", "backend"):
        # Zero context is intentional. Pin both input and output.
        subprocess.run(["/usr/bin/patch", "--batch", "--fuzz=0", "--silent",
                        "-o", dest / f"{unit}.rs", base / f"{unit}.rs"],
                       input=(HERE / f"{unit}.patch").read_bytes(), cwd=dest,
                       timeout=10, check=True)
    examples = json.loads((base / "examples.json").read_bytes())
    examples.extend(json.loads((HERE / "core_examples.json").read_bytes()))
    for name, data in (("examples.json", examples), ("tools.json", catalog(base))):
        raw = json.dumps(data, indent=2, sort_keys=True).encode() + b"\n"
        (dest / name).write_bytes(raw)
    (dest / "files.sha256").write_bytes((HERE / "files.sha256").read_bytes())
    return {p.name: sha(p.read_bytes()) for p in sorted(dest.iterdir())}


def build(runtime, deps, commands, work, base):
    helper = shared(base)
    root = work / "src"
    require(sources(base, root) == pins(HERE / "derived.sha256", DERIVED), "derived sources differ")
    frozen = pins(HERE / "files.sha256", BUNDLE)
    home = work / "session"
    tools = home / "bin"
    tools.mkdir(parents=True)
    (home / "scratch").mkdir()
    manifests = ("extra.sha256", "commands.sha256")
    for name, digest in frozen.items():
        target = tools / name
        target.write_bytes(helper.read(commands / name, digest))
        target.chmod(0o400 if name in manifests else 0o500)
    for name in manifests:
        stage_pins = pins(tools / name, frozen[name])
        require(stage_pins.items() <= frozen.items(), "CLI installation differs")
    tools.chmod(0o500)
    version = subprocess.check_output(["rustc", "-V"], text=True).strip()
    require(version.startswith("rustc 1.95.0 "), "use Runtime's Rust compiler")
    subprocess.run([
        "rustc", "--edition=2021", "-Dwarnings", "-Cstrip=symbols", "-L", f"dependency={deps}",
        *helper.dependencies(runtime, deps), "-o", home / "server", root / "server.rs",
    ], cwd=work, env={"PATH": os.environ["PATH"]}, timeout=180, check=True)
    (home / "server").chmod(0o500)
    home.chmod(0o500)
    return helper, home, frozen, version
