# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Layer the one-artifact stdio endpoint over the reviewed Core MCP sources."""
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
CORE_BUILD = "4ff827b8d3a56f823a3e88fbc9d936d86c65cffd24ed3c12965a6599cfc40b89"
DERIVED = "1f69611074746a052fb984c64fc83273c6a7a07d38194814c65adc185f29ef75"
DESCRIBE = "hia_inventory_describe"
ASSEMBLE = "hia_inventory_assemble"
READ = "hia_inventory_read"
PAGE = 32768


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return sha256(raw).hexdigest()


def shared(path):
    script = path / "build.py"
    require(not script.is_symlink() and sha(script.read_bytes()) == CORE_BUILD, "wrong Core build")
    spec = importlib.util.spec_from_file_location("core_build", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def catalog(core, base):
    desc, asm = core.catalog(base)
    desc.update(name=DESCRIBE, description=(
        "Get eight examples for hia_inventory_assemble and the local assembler limits. "
        "A new assembly replaces the sole cached object in this private stdio session."))
    output = desc["outputSchema"]
    props = output["properties"]
    props.update(max_page_bytes={"const": PAGE}, max_source_bytes={"const": 1048576},
                 retention={"type": "string"})
    output["required"].append("retention")
    asm.update(name=ASSEMBLE, description=(
        "Assemble one HIA source. Call hia_inventory_describe for eight modes. "
        "Only exports and core-exports take an external export list and shared buffer bound. "
        "An attempt discards the preceding object. Returns the first page. Use hia_inventory_read "
        "for the rest before submitting more work. No execution, adoption or proof."))
    asm["annotations"].update(readOnlyHint=False, idempotentHint=False, destructiveHint=True)
    request = asm["inputSchema"]
    fields = request["properties"]
    offset = fields.pop("offset")
    offset.pop("default")
    fields["source"].update(maxLength=1048576, description=(
        "Exact HIA text, up to 1048576 UTF-8 bytes including HBE1/HBR1 framing, or primitive "
        "Core JSON as a string up to 262144 bytes. No NUL. Native limits also apply."))
    fields["length"].update(default=PAGE, maximum=PAGE)
    request["allOf"] = [{"if": {"properties": {"mode": {"enum": core.CORE}}},
                         "then": {"properties": {"source": {"maxLength": 262144}}}}]
    ok, err = asm["outputSchema"]["oneOf"]
    props = ok["properties"]
    props["bytes_hex"].update(maxLength=2*PAGE, pattern="^[a-f0-9]+$")
    props["generation"] = {"type": "integer", "minimum": 1, "maximum": 9007199254740991}
    ok["required"].append("generation")
    err["properties"]["reason"]["enum"].append("no_matching_artifact")
    page = {key: props[key] for key in ("sha256", "source_sha256", "generation")}
    page.update(offset=offset, length=fields["length"])
    read = {"name": READ, "description": (
        "Read bytes of the last object in this session without reassembly. Copy generation, "
        "source_sha256 and sha256 from the assembly result. Set offset to next_offset. "
        "Stop at null and verify the full SHA-256."),
        "annotations": desc["annotations"], "outputSchema": asm["outputSchema"],
        "inputSchema": {"type": "object", "properties": page, "additionalProperties": False,
                        "required": ["sha256", "source_sha256", "generation", "offset"]}}
    return [desc, asm, read]


def derive(core, base, work):
    previous = work / "previous"
    expected = core.pins(core.HERE / "derived.sha256", core.DERIVED)
    require(core.sources(base, previous) == expected, "Core sources differ")
    dest = work / "src"
    dest.mkdir()
    for unit in ("server", "backend"):
        subprocess.run(["/usr/bin/patch", "--batch", "--fuzz=0", "--silent",
                        "-o", dest / f"{unit}.rs", previous / f"{unit}.rs"],
                       input=(HERE / f"{unit}.patch").read_bytes(), cwd=dest,
                       timeout=10, check=True)
    for name in ("files.sha256", "examples.json"):
        (dest / name).write_bytes((previous / name).read_bytes())
    (dest / "cache.rs").write_bytes((HERE / "cache.rs").read_bytes())
    (dest / "tools.json").write_bytes(json.dumps(catalog(core, base), indent=2, sort_keys=True).encode()+b"\n")
    return {p.name: sha(p.read_bytes()) for p in sorted(dest.iterdir())}


def build(runtime, deps, commands, work, base, core_dir):
    core = shared(core_dir)
    helper = core.shared(base)
    require(derive(core, base, work) == core.pins(HERE / "derived.sha256", DERIVED), "different sources")
    pins = core.pins(core.HERE / "files.sha256", core.BUNDLE)
    home = work / "session"
    tools = home / "bin"
    tools.mkdir(parents=True)
    (home / "scratch").mkdir()
    for name, digest in pins.items():
        target = tools / name
        target.write_bytes(helper.read(commands / name, digest))
        target.chmod(0o400 if name.endswith(".sha256") else 0o500)
    tools.chmod(0o500)
    rust = subprocess.check_output(["rustc", "-V"], text=True).strip()
    require(rust.startswith("rustc 1.95.0 "), "expected Rust 1.95.0")
    subprocess.run([
        "rustc", "--edition=2021", "-Dwarnings", "-Cstrip=symbols", "-Copt-level=1",
        "-L", f"dependency={deps}", *helper.dependencies(runtime, deps),
        "-o", home / "server", work / "src/server.rs",
    ], cwd=work, env={"PATH": os.environ["PATH"]}, timeout=180, check=True)
    (home / "server").chmod(0o500)
    home.chmod(0o500)
    return home, helper, core, pins, rust
