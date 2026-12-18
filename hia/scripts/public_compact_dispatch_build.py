# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the compact-dispatch successor with the selected public compiler owner.

The 57-entry ABI is retained exactly, including repeated immutable images. The
full existing host graph remains present. Construction receipts establish source
and image custody; the original entry and installed gates establish behavior.
"""
from pathlib import Path
import ast
import hashlib
import json
import stat
import types

P = "authoring/public_process_v1/"
C = "authoring/public_observation_composition/"
W = "authoring/public_process_wait_v1/"
D = "authoring/public_dispatch_compact_v1/"
TABLE = "tests/hia_native/public_process_observation/build_observation_process_images.py"
TABLE_PIN = {"bytes": 10930, "sha256": "218b23a5159b43ba04b597bf65de11a26259317c02ccd118dd90ef1f6902a270"}
FRONTEND = "native/public_dispatch_compact_frontend_v1.hepta"
GATEWAY = "native/public_process_wait_gateway_v1.hepta"
VALIDATION = "native/public_observation_config_validation.hepta"
ASSEMBLY = {"bytes": 2431841, "sha256": "fc52611fc64ab9aafd1cb14ab721865ae07ea617bdc24fde4457e65aa17b93f0"}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def read(path):
    path = Path(path)
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1, "canonical ordinary observation input required: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    require(all(getattr(before, field) == getattr(after, field) for field in
                ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")),
            "observation input changed while reading: " + str(path))
    return raw


def module_at(path):
    module = types.ModuleType("current_observation_" + path.stem)
    module.__file__ = str(path)
    exec(compile(read(path), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def literal(node, names):
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name) and node.id in names:
        return names[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = literal(node.left, names), literal(node.right, names)
        require(type(left) is type(right) is str, "nonliteral observation path")
        return left + right
    if isinstance(node, (ast.List, ast.Tuple)):
        values = [literal(item, names) for item in node.elts]
        return values if isinstance(node, ast.List) else tuple(values)
    if isinstance(node, ast.Dict):
        keys, values = [literal(item, names) for item in node.keys], [literal(item, names) for item in node.values]
        require(len(keys) == len(set(keys)), "duplicate observation table key")
        return dict(zip(keys, values, strict=True))
    raise ValueError("nonliteral original observation table")


def process_table(root):
    raw = read(root / TABLE)
    require(pin(raw) == TABLE_PIN, "complete original process table source differs")
    selected = {}
    names = {"P": P, "S": P + "staged/"}
    for node in ast.parse(raw).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in {"MODULES", "GROUPS", "INTERFACES"}:
                    require(target.id not in selected, "duplicate original table declaration")
                    selected[target.id] = literal(node.value, names)
    require(set(selected) == {"MODULES", "GROUPS", "INTERFACES"}, "original process table domain differs")
    modules, groups = selected["MODULES"], selected["GROUPS"]
    slots = tuple(name for _, _, members in groups for name in members)
    require(len(modules) == 49 and len(slots) == 57
            and set(slots) | {"frontend", "gateway"} == set(modules)
            and all(start == sum(len(row[2]) for row in groups[:index])
                    for index, (_, start, _) in enumerate(groups))
            and modules["sha256"] == "@hepta/examples/hia_bootstrap/sha256.hepta",
            "complete original observation ABI differs")
    return modules, groups, slots, selected["INTERFACES"]


def prepared(root, previous):
    author = module_at(root / C / "prepare.py")
    result = author.prepare(root, previous.encode(), read(root / C / "retained_intent_pump.S"))
    require(pin(result["combined.S"]) == ASSEMBLY, "complete composed public assembly differs")
    successor = module_at(root / W / "author_integration.py")
    result["combined.S"], proof = successor.derive(result["combined.S"])
    result["WAIT_PREPARATION.json"] = encoded(proof)
    return result


def extend_adapter(root, previous):
    return prepared(root, previous)["combined.S"].decode()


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


def build_dependencies(root, build, folder, images, members):
    """Freshly compile 47 private images; retain the three selected direct owners."""
    root = Path(root).resolve(strict=True)
    area = folder / "public-observation-images"
    area.mkdir(mode=0o700)
    inputs = {}
    current_owner = getattr(build, "_v2", False)
    if current_owner:
        current_custody = load_current_custody(build)
        current_fields = current_custody.compiler_fields(build)

    def capture(path):
        path = Path(path).resolve(strict=True)
        raw = read(path)
        actual = pin(raw)
        require(str(path) not in inputs or inputs[str(path)] == actual,
                "observation input changed during construction")
        inputs[str(path)] = actual
        return raw

    capture(root / "scripts/public_observation_build.py")
    capture(root / "scripts/public_process_wait_build.py")
    capture(root / "scripts/public_compact_dispatch_build.py")
    capture(root / D / "integrate_source.py")
    capture(root / W / "author_integration.py")
    capture(root / W / "integrate_source.py")
    capture(root / TABLE)
    capture(root / "native/runtime_mcp_sources.json")
    if current_owner:
        capture(current_custody.adapter_source(build))
    modules, groups, slots, interfaces = process_table(root)
    for interface in interfaces:
        capture(root / P / interface)
    selection = module_at(root / D / "integrate_source.py")
    selected, successor = selection.selected_sources(root, capture, modules)
    require(selected["frontend"] == FRONTEND and selected["gateway"] == GATEWAY,
            "selected compact-dispatch direct sources differ")
    direct = {"frontend": "mcp", "gateway": "observation_gateway", "configuration_validation": "validation"}
    rows = {row["name"]: row for row in members}
    components, actual_images = {}, {}
    for name, relative in selected.items():
        source = build.hepta / relative[7:] if relative.startswith("@hepta/") else root / relative
        raw = capture(source)
        if name in direct:
            row = rows[direct[name]]
            require(row["source"] == relative and row["source_sha256"] == pin(raw)["sha256"],
                    "selected direct observation source differs")
            manifest = Path(row["manifest"]).resolve(strict=True)
        elif name == "sha256" and hasattr(build, "compile_sha256"):
            manifest = build.compile_sha256("public-observation-sha256")
        else:
            manifest = build.compile("public-observation-" + name.replace("_", "-"), source,
                                     standalone=None, buffer_profile="history.v1")
        metadata_raw = capture(manifest)
        metadata = json.loads(metadata_raw)
        if current_owner:
            admitted = current_custody.admit_member(build, manifest)
            require(admitted.metadata == metadata, "current observation member changed after admission")
            for path in admitted.input_paths:
                capture(path)
        image = (manifest.parent / metadata["image"]).resolve(strict=True)
        source_copy = (manifest.parent / metadata["source"]).resolve(strict=True)
        require(image.is_relative_to(manifest.parent) and source_copy.is_relative_to(manifest.parent),
                "observation manifest member escaped its construction")
        image_raw = capture(image)
        require(capture(source_copy) == raw and metadata["source_sha256"] == pin(raw)["sha256"]
                and metadata["image_sha256"] == pin(image_raw)["sha256"]
                and metadata["compiler_commit"] == build.identity["commit"]
                and (current_owner or metadata["compiler_sha256"] == build.compiler_sha256)
                and metadata.get("buffer_profile") == "history.v1"
                and metadata.get("standalone") is None,
                "complete observation source/compiler/image/profile binding differs: " + name)
        if name in direct:
            require(images[direct[name]].resolve(strict=True) == image,
                    "normal direct image differs from the observation table")
        capture(admitted.build_receipt if current_owner else manifest.parent / "build.json")
        components[name] = {"source_path": relative, "source": pin(raw),
            "manifest": str(manifest), "manifest_identity": pin(metadata_raw),
            "image": str(image), "image_identity": pin(image_raw),
            "fresh_private_compile": name not in direct, "direct_member": direct.get(name)}
        if current_owner:
            components[name]["current_member_custody"] = admitted.custody
        actual_images["observation_" + name] = image
    require(len(components) == 50 and sum(row["fresh_private_compile"] for row in components.values()) == 47,
            "complete observation component count differs")
    build._recheck()
    require(all(pin(read(Path(path))) == expected for path, expected in inputs.items()),
            "observation input changed before terminal construction readback")
    report = {"schema": "hepta.runtime.current-public-compact-dispatch-images.v1", "status": "NATIVE_BUILD_PASS",
        "compiler": build.identity,
        **(current_fields if current_owner else {"compiler_image_sha256": build.compiler_sha256}),
        "source_binding": pin(capture(root / "native/runtime_mcp_sources.json")),
        "retained_table": TABLE_PIN, "components": components, "wait_source_relation": successor,
        "groups": [{"name": name, "start": start, "members": list(members)} for name, start, members in groups],
        "process_slots": list(slots), "process_image_entries": 57,
        "immutable_repeated_image_entries": True, "actual_component_images": 50,
        "fresh_private_compiles": 47, "runtime_hia_image_instances": 47,
        "direct_member_images": direct, "inputs": inputs, "all_inputs_terminal_reread": True,
        "public_route_qualified": False, "whole_runtime_qualified": False, "production_activated": False}
    if current_owner:
        current_custody.check_compiler_fields(build, report)
    path = area / "CONSTRUCTION.json"
    path.write_bytes(encoded(report))
    report["construction"] = {"path": str(path), **pin(read(path))}
    return actual_images, report


def recheck_dependencies(build, report):
    build._recheck()
    current_owner = getattr(build, "_v2", False)
    if current_owner:
        current_custody = load_current_custody(build)
        current_custody.check_compiler_fields(build, report)
    require(report["status"] == "NATIVE_BUILD_PASS"
            and report["compiler"] == build.identity
            and (current_owner or report["compiler_image_sha256"] == build.compiler_sha256)
            and report["process_image_entries"] == 57 and len(report["components"]) == 50,
            "observation construction identity differs")
    for path, expected in report["inputs"].items():
        require(pin(read(Path(path))) == expected, "observation construction input changed: " + path)
    construction = report["construction"]
    raw = read(Path(construction["path"]))
    require(pin(raw) == {key: construction[key] for key in ("bytes", "sha256")}
            and json.loads(raw) == {key: value for key, value in report.items() if key != "construction"},
            "complete observation construction receipt changed")
    return report


def extend_physical(physical, images, fence, report):
    require(len(physical) == 173 and list(physical)[-5:] == [images[name] for name in fence],
            "complete current direct graph or fence signal range differs")
    original = dict(physical)
    extended = {path: list(labels) for path, labels in physical.items()}
    tail = [(images[name], extended.pop(images[name])) for name in fence]
    for name, row in report["components"].items():
        path = images["observation_" + name]
        require(str(path) == row["image"], "observation physical member differs")
        require(path not in [item[0] for item in tail], "observation image aliases a fence")
        extended.setdefault(path, []).append("observation_" + name)
    for path, labels in tail:
        extended[path] = labels
    require(len(extended) == 220 and list(extended)[-5:] == [images[name] for name in fence]
            and all(path in extended and all(label in extended[path] for label in labels)
                    for path, labels in original.items()),
            "complete retained graph or fixed observation extent differs")
    return extended


def pack(folder, build, physical, configuration, extra, view_images, view_names, execute, root,
         *, observation_build, **keywords):
    recheck_dependencies(build, observation_build)
    require(extra[142] == Path(observation_build["components"]["gateway"]["image"])
            and 143 not in extra and configuration["validation"] ==
            Path(observation_build["components"]["configuration_validation"]["image"]),
            "observation/configuration normal pack binding differs")
    projection = module_at(root / P / "observation_public_pack_projection.py")
    source, original_proof = projection.derive(read(root / "scripts/text_editor_create_private_pack.py"))
    proof = {"original_observation": original_proof}
    from public_current_member_compiler import CurrentPublicCompiler
    if type(build) is CurrentPublicCompiler:
        current = module_at(root / "scripts/public_current_pack.py")
        current_base, proof["current_compiler"] = current.derive(root)
        text = source.decode()
        for old, new in current.CHANGES:
            require(text.count(old) == 1 and new not in text, "current observation pack anchor differs")
            text = text.replace(old, new, 1)
        inverse = text
        for old, new in reversed(current.CHANGES):
            require(inverse.count(new) == 1, "current pack inverse is ambiguous")
            inverse = inverse.replace(new, old, 1)
        require(inverse.encode() == source, "complete original observation pack inverse differs")
        inverse = text
        for old, new in reversed(original_proof["changes"]):
            require(inverse.count(new) == 1, "observation pack inverse is ambiguous")
            inverse = inverse.replace(new, old, 1)
        require(inverse == current_base, "complete current public pack inverse differs")
        source = text.encode()
    else:
        from hia_native_build import NativeBuild
        require(type(build) is NativeBuild, "unrecognized public compiler owner")
    path = folder / "observation_public_pack.py"
    path.write_bytes(source)
    (folder / "observation_pack_relation.json").write_bytes(encoded(proof))
    derived = module_at(path)
    slots = [Path(observation_build["components"][name]["image"]) for name in observation_build["process_slots"]]
    result = derived.pack(folder, build, physical, configuration, extra, view_images, view_names,
                          execute, root, **keywords, observation_images=slots)
    require(read(path) == source, "selected observation pack changed during execution")
    recheck_dependencies(build, observation_build)
    return result
