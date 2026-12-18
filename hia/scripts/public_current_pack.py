# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute the complete original public packer with an admitted current compiler.

The retained packer stays byte-exact. Three unique call-site substitutions use
the fixed, source-admitted linker and the current compiler's sealed loader.
All original relocation, extent, table, capacity and byte-comparison guards run.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import stat
import types

ORIGINAL = "scripts/text_editor_create_private_pack.py"
ORIGINAL_PIN = {"bytes": 6507, "sha256": "8e83ddc5348aac1373dc6bef16b2f61aee9ef8b5d6a095cc17a5d944bed35c49"}
CHANGES = (
    ("    linker=native.compile('wide-elf-linker',native.hepta/'examples/hia_bootstrap/elf_static_linker.hepta',standalone=None)\n",
     "    linker=native.compile_linker('wide-elf-linker')\n"),
    ("    with NativeModule(linker,manifest_sha256=SHA(linker.read_bytes())) as module:\n",
     "    with native.open_module(linker) as module:\n"),
    ("    with NativeModule(packer,manifest_sha256=SHA(packer.read_bytes())) as module:\n",
     "    with native.open_module(packer) as module:\n"),
)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load_current_custody(build):
    """Execute only the captured adapter bytes in the admitted Runtime tree."""
    import public_current_member_compiler as current
    require(type(build) is current.CurrentPublicCompiler and build._v2 is True,
            "current component requires the admitted CurrentPublicCompiler")
    build._recheck()
    relative = "scripts/public_current_build_custody.py"
    path = build.runtime / relative
    raw = current.read(path)
    require(current.pin(raw) == build.binding["sources"].get(relative),
            "current custody executable source is not bound to Runtime")
    module = types.ModuleType("captured_current_build_custody")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    require(module.SELF == relative and module.SOURCE_BYTES == raw
            and current.read(path) == raw,
            "current custody captured executable source changed")
    build._recheck()
    return module


def derive(root):
    path = Path(root) / ORIGINAL
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o644 or path.resolve(strict=True) != path):
        raise ValueError("original complete packer source custody differs")
    raw = path.read_bytes()
    if pin(raw) != ORIGINAL_PIN:
        raise ValueError("original complete packer source differs")
    source = raw.decode()
    for before, after in CHANGES:
        if source.count(before) != 1 or after in source:
            raise ValueError("original packer compiler call anchor differs")
        source = source.replace(before, after)
    inverse = source
    for before, after in reversed(CHANGES):
        if inverse.count(after) != 1:
            raise ValueError("current packer compiler call inverse differs")
        inverse = inverse.replace(after, before)
    if inverse.encode() != raw or path.read_bytes() != raw:
        raise ValueError("whole original packer source inverse differs")
    return source, {"schema": "hepta.runtime.current-public-packer-source-relation.v1",
        "original": ORIGINAL_PIN, "derived": pin(source.encode()),
        "changes": [{"before": before, "after": after, "count": 1} for before, after in CHANGES],
        "whole_original_source_inverse_exact": True,
        "all_original_guards_retained": True, "original_source_changed": False,
        "native_compilation_or_execution_granted_by_derivation": False}


def pack(out, native, physical, configuration, images, view_images, view_slots, execute, source_root,
         *, create_images, body_images, authority_images, batch_images, extract_images):
    from public_current_member_compiler import CurrentPublicCompiler
    if type(native) is not CurrentPublicCompiler:
        raise ValueError("an admitted CurrentPublicCompiler is required for current packing")
    root = Path(source_root).resolve(strict=True)
    if native.runtime != root:
        raise ValueError("current packer Runtime source differs from compiler admission")
    native._recheck()
    source, relation = derive(root)
    current_custody = load_current_custody(native) if native._v2 else None
    fields = (current_custody.compiler_fields(native) if current_custody is not None
              else {"compiler_image_sha256": native.compiler_sha256})
    relation.update(compiler_dependency=native.identity, **fields,
                    runtime_source=native.runtime_tuple, actual_original_guarded_pack_executed=False,
                    whole_public_graph_current=False, public_behavior_qualified=False)
    module = types.ModuleType("_current_complete_public_pack")
    module.__file__ = str(root / ORIGINAL)
    exec(compile(source, module.__file__, "exec", dont_inherit=True), module.__dict__)
    try:
        result = module.pack(out, native, physical, configuration, images, view_images, view_slots,
            execute, root, create_images=create_images, body_images=body_images,
            authority_images=authority_images, batch_images=batch_images, extract_images=extract_images)
        native._recheck()
        if current_custody is not None:
            current_custody.check_compiler_fields(native, relation)
        else:
            require(relation["compiler_image_sha256"] == native.compiler_sha256,
                    "public component compiler custody changed")
        if derive(root)[0] != source:
            raise ValueError("complete original packer changed during actual execution")
        relation["actual_original_guarded_pack_executed"] = True
        return result
    finally:
        with (Path(out) / "CURRENT_PACKER_SOURCE_RELATION.json").open("x") as stream:
            stream.write(json.dumps(relation, indent=2, sort_keys=True) + "\n")
