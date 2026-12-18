# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Current construction of the separate complete 137-declaration catalog.

Seven sources, five runtime images, raw declarations and link/pack guards are
retained. This does not qualify public dispatch or any of the 137 tool bodies.
"""
from __future__ import annotations
import argparse
import ast
import copy
import json
from pathlib import Path
import struct
import sys
import types
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
import public_current_member_compiler as current

SELF = "scripts/public_current_full_catalog137_g3.py"
ORIGINAL = "scripts/hia_native_full_catalog.py"
ORIGINAL_PIN = {"bytes": 9823, "sha256": "000c686b81ad63176da679dd4ec05f35b463ab677146e2627e21d07b35f544a6"}
FACADE = "scripts/public_full_catalog_build.py"
FACADE_PIN = {"bytes": 4634, "sha256": "75feb0524895e208626b231cacd7f3070f5de5fffd0d3c849701f593b209d6ec"}
CUSTODY = "scripts/public_current_build_custody.py"
PAIRED = "scripts/public_current_paired_audit.py"
CONTROLS = "scripts/public_current_full_catalog137_controls_g3.py"
QUALIFIER = "scripts/public_current_full_catalog137_qualify_g3.py"
PROCESS = "scripts/hia_native_public_file_info_walk.py"
POLICY = "tests/hia_native/catalog_policy_ci/source"
POLICY_READER = POLICY + "/read_catalog.py"
CALLABLE = "qualification/multi_read_body/v1/codec_reserved_native_build"
OBJECT_READER = CALLABLE + "/scripts/build_callable.py"
AUTHOR_SUPPORT = "authoring/public_publication_v1/source_support.py"
MEMBERS = (
    ("owner", "native/public_current_catalog137_pipeline_v1.hepta", "serde-json.v1"),
    ("policy", "native/public_current_catalog_policy137_v1.hepta", "standard"),
    ("value", POLICY + "/native/serde_json.hepta", "serde-json.v1"),
    ("sdk", POLICY + "/native/sdk_catalog.hepta", "serde-json.v1"),
    ("retained", "native/runtime_mcp_catalog_ninth.hepta", "standard"),
    ("linker", CALLABLE + "/compiler/elf_static_linker.hepta", "history.v1"),
    ("packer", CALLABLE + "/native/runtime_mcp_image_packer.hepta", "history.v1"))
NAMES = {row[0] for row in MEMBERS}
RUNTIME_IMAGES = [row[0] for row in MEMBERS[:5]]
CURRENT_INPUTS = {SELF, ORIGINAL, FACADE, CUSTODY, PAIRED, CONTROLS, QUALIFIER, PROCESS, POLICY_READER,
                  OBJECT_READER, AUTHOR_SUPPORT, *(row[1] for row in MEMBERS)}

REPLAY = "authoring/current_catalog137_composition_v1/replay_pipeline.py"
METADATA = "authoring/current_catalog137_composition_v1/runtime_metadata_inputs.json"
ADDITIONAL_SOURCE_INPUTS = ("authoring/current_catalog137_composition_v1/replay_pipeline.py", "authoring/current_catalog137_composition_v1/author_pipeline.py", "authoring/current_catalog137_composition_v1/pipeline137.pseudo", "authoring/current_catalog137_composition_v1/declarations.json", "authoring/current_catalog137_composition_v1/runtime_metadata_inputs.json", "native/public_current_catalog137_pipeline_v1.hepta", "native/public_current_catalog137_pipeline_v1.json", "native/public_current_catalog137_declarations_v1.json", "native/public_current_catalog_policy137_v1.hepta", "authoring/current_catalog137_v1/CURRENT_NAMES.json", "authoring/current_catalog137_composition_v1/actual/Actual_Current137_Flags1_Wires.zip")
CURRENT_INPUTS.update(ADDITIONAL_SOURCE_INPUTS)

require, read, pin, encode = current.require, current.read, current.pin, current.encode
SOURCE_BYTES = read(Path(__file__).absolute())

ARGUMENTS = '''def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("source","hepta","bootstrap","output"):
        p.add_argument("--"+key,required=True,type=Path)
    a=p.parse_args();root=a.source.resolve(strict=True);hepta=a.hepta.resolve(strict=True);out=a.output.absolute()
'''
BOOTSTRAP = '''    build=out/"build";build.mkdir()
    shutil.copytree(a.bootstrap.resolve(strict=True),build/"bootstrap")
    native=NativeBuild(hepta,build)
    require(sha(native.bootstrap().read_bytes())==read_catalog.GENERATION,"qualified compiler differs")
'''
CHANGES = (
    (ARGUMENTS, '''def construct(a,compiler_factory,open_current,admit_compiler,compiler_fields,capture_support,compile_current_members,replay_current_catalog):
    root=a.source.resolve(strict=True);hepta=a.hepta.resolve(strict=True);out=a.output.absolute()
'''),
    ('    require(not out.exists(),"fresh build output required");out.mkdir(parents=True)\n',
     '    require(not out.exists(),"fresh build output required");out.mkdir(parents=True)\n'
     '    native=compiler_factory(out/"build");admit_compiler(native,root,hepta)\n'
     '    process,read_catalog,object_layout=capture_support(native)\n'),
    ('    from hia_native_public_file_info_walk import process\n',
     '    # The complete captured process function is an explicit input.\n'),
    ('    from hia_native_build import NativeBuild\n    from hia_native_loader import NativeModule\n',
     '    # Compiler ownership and sealed member loading are explicit inputs.\n'),
    ('    import read_catalog\n', '    # The complete captured policy reader is an explicit input.\n'),
    ('    from build_callable import object_layout\n', '    # The complete captured object reader is an explicit input.\n'),
    (BOOTSTRAP, '    admit_compiler(native,root,hepta)\n'),
    ('    for name,path,profile in sources:\n'
     '        started=time.monotonic()\n'
     '        manifest=native.compile("full-catalog-"+name,path,standalone=None,buffer_profile=profile)\n',
     '    compiled=compile_current_members(native,sources)\n'
     '    for (name,path,profile),(manifest,elapsed) in zip(sources,compiled,strict=True):\n'),
    ('"seconds":time.monotonic()-started', '"seconds":elapsed'),
    ('    with NativeModule(out/members["linker"]["manifest"],manifest_sha256=members["linker"]["manifest_pin"]["sha256"]) as module:\n',
     '    with open_current(native,out/members["linker"]["manifest"],manifest_sha256=members["linker"]["manifest_pin"]["sha256"]) as module:\n'),
    ('    with NativeModule(out/members["packer"]["manifest"],manifest_sha256=members["packer"]["manifest_pin"]["sha256"]) as module:\n',
     '    with open_current(native,out/members["packer"]["manifest"],manifest_sha256=members["packer"]["manifest_pin"]["sha256"]) as module:\n'),
    ('"schema":"hepta.runtime.full-catalog-capability-build.v1"', '"schema":"hepta.runtime.current137-catalog-capability-build.v1"'),
    ('        "source_files":source_before,"compiler":native.identity,"members":members,"author":author,\n',
     '        "source_files":source_before,"compiler":native.identity,**compiler_fields(native),"members":members,"author":author,\n'),
    ('if __name__=="__main__":main()\n', '    return native,result\n'))


CHANGES = CHANGES + (("    author=process(out,\"author\",[sys.executable,\"-I\",\"-B\",root/\"authoring/full_catalog/author_pipeline.py\",\n        \"--source\",root,\"--hepta\",hepta,\"--output\",out/\"authored\"],60)\n", "    author=replay_current_catalog(native,out/\"authored\",process)\n"), ("    for name in (\"full_catalog_pipeline.hepta\",\"full_catalog_pipeline_composition.json\"):\n", "    for name in (\"public_current_catalog137_pipeline_v1.hepta\",\"public_current_catalog137_pipeline_v1.json\"):\n"), ("    composition=json.loads((root/\"native/full_catalog_pipeline_composition.json\").read_bytes())\n", "    composition=json.loads((root/\"native/public_current_catalog137_pipeline_v1.json\").read_bytes())\n"), ("        (\"owner\",root/\"native/full_catalog_pipeline.hepta\",\"serde-json.v1\"),\n", "        (\"owner\",root/\"native/public_current_catalog137_pipeline_v1.hepta\",\"serde-json.v1\"),\n"), ("        (\"policy\",policy/\"native/catalog_policy.hepta\",\"standard\"),\n", "        (\"policy\",root/\"native/public_current_catalog_policy137_v1.hepta\",\"standard\"),\n"), ("    declarations=policy/\"catalog-input.json\";require(pin(declarations)==composition[\"declaration\"],\"complete declarations changed\")\n", "    declarations=root/\"native/public_current_catalog137_declarations_v1.json\";require(pin(declarations)==composition[\"declaration\"],\"complete declarations changed\")\n"), ("\"tools\":136", "\"tools\":137"), ("    bindings={name:pin(root/name) for name in paths}\n", "    paths=paths+(\"authoring/current_catalog137_composition_v1/replay_pipeline.py\", \"authoring/current_catalog137_composition_v1/author_pipeline.py\", \"authoring/current_catalog137_composition_v1/pipeline137.pseudo\", \"authoring/current_catalog137_composition_v1/declarations.json\", \"authoring/current_catalog137_composition_v1/runtime_metadata_inputs.json\", \"native/public_current_catalog137_pipeline_v1.hepta\", \"native/public_current_catalog137_pipeline_v1.json\", \"native/public_current_catalog137_declarations_v1.json\", \"native/public_current_catalog_policy137_v1.hepta\", \"authoring/current_catalog137_v1/CURRENT_NAMES.json\", \"authoring/current_catalog137_composition_v1/actual/Actual_Current137_Flags1_Wires.zip\")\n    bindings={name:pin(root/name) for name in paths}\n"))

def nodes(source, kind):
    return [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(source))
            if isinstance(node, kind)]


def calls(source, name):
    return [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == name]


def derive(original):
    """Recover every original byte and every original nonidentity guard."""
    require(type(original) is bytes and pin(original) == ORIGINAL_PIN,
            "complete original catalog constructor differs")
    source = original.decode()
    for before, after in CHANGES:
        require(source.count(before) == 1, "catalog constructor boundary context differs")
        source = source.replace(before, after)
    inverse = source
    for before, after in reversed(CHANGES):
        require(inverse.count(after) == 1, "catalog constructor inverse context differs")
        inverse = inverse.replace(after, before)
    original_guards = calls(original, "require")
    identity_guard = calls("def original_identity():\n" + BOOTSTRAP, "require")
    require(len(identity_guard) == 1 and original_guards.count(identity_guard[0]) == 1,
            "catalog original compiler identity guard differs")
    original_guards.remove(identity_guard[0])
    require(inverse.encode() == original
            and nodes(original, ast.Assert) == nodes(source, ast.Assert)
            and nodes(original, ast.Raise) == nodes(source, ast.Raise)
            and original_guards == calls(source, "require"),
            "complete catalog inverse or original semantic guard differs")
    return source.encode(), {"original": pin(original), "derived": pin(source.encode()),
        "whole_original_source_inverse_exact": True, "all_original_assert_nodes_exact": True,
        "all_original_raise_nodes_exact": True, "all_nonidentity_require_nodes_exact": True,
        "compiler_identity_replaced_by_complete_current_custody": True}


def admit_compiler(compiler, root, hepta):
    _compiler_source(compiler, root, hepta)
    compiler._recheck()


def _compiler_source(compiler, root, hepta):
    """Check this executing owner inside an explicit full-admission boundary."""
    require(type(compiler) is current.CurrentPublicCompiler and compiler._v2 is True
            and compiler.runtime == Path(root) and compiler.hepta == Path(hepta)
            and Path(__file__).absolute() == compiler.runtime / SELF
            and read(compiler.runtime / SELF) == SOURCE_BYTES
            and pin(SOURCE_BYTES) == compiler.binding["sources"].get(SELF),
            "catalog requires its source-bound admitted current compiler")


def captured_module(compiler, name, raw):
    """Execute captured source, independent of a cached same-name module."""
    admit_compiler(compiler, compiler.runtime, compiler.hepta)
    module = _captured_module(compiler, name, raw)
    compiler._recheck()
    return module


def _captured_module(compiler, name, raw):
    """Read and execute one exact source inside its caller's synchronous batch."""
    require(name in CURRENT_INPUTS and read(compiler.runtime / name) == raw
            and pin(raw) == compiler.binding["sources"].get(name),
            "catalog executable source is outside the complete Runtime binding")
    module = types.ModuleType("_captured_current_catalog_" + Path(name).stem)
    module.__file__ = str(compiler.runtime / name)
    if name == CONTROLS:
        owner = types.ModuleType("_captured_catalog_constructor")
        owner.__dict__.update(globals())
        module._captured_catalog = owner
    exec(compile(raw, module.__file__, "exec", dont_inherit=True), module.__dict__)
    require(read(compiler.runtime / name) == raw and getattr(module, "SOURCE_BYTES", raw) == raw,
            "catalog executable source changed while being captured")
    return module


def object_reader(compiler, captured):
    """Execute the complete original pure parser without its legacy driver."""
    admit_compiler(compiler, compiler.runtime, compiler.hepta)
    return _object_reader(compiler, captured)


def _object_reader(compiler, captured):
    raw = captured[OBJECT_READER]
    require(read(compiler.runtime / OBJECT_READER) == raw
            and pin(raw) == compiler.binding["sources"].get(OBJECT_READER),
            "catalog complete object reader source differs")
    definitions = [node for node in ast.parse(raw).body
                   if isinstance(node, ast.FunctionDef) and node.name == "object_layout"]
    require(len(definitions) == 1 and not definitions[0].decorator_list,
            "catalog original object reader definition differs")
    namespace = {"struct": struct, "require": require}
    exec(compile(ast.Module(body=definitions, type_ignores=[]),
                 str(compiler.runtime / OBJECT_READER), "exec", dont_inherit=True), namespace)
    return namespace["object_layout"]


def capture(compiler):
    admit_compiler(compiler, compiler.runtime, compiler.hepta)
    captured = _capture(compiler)
    recheck(compiler, captured)
    return captured


def _capture(compiler):
    facade_raw = read(compiler.runtime / FACADE)
    require(pin(facade_raw) == FACADE_PIN, "whole original catalog source owner differs")
    facade = _captured_module(compiler, FACADE, facade_raw)
    paths = {*CURRENT_INPUTS, *facade.source_paths(compiler.runtime)}
    require(paths <= compiler.binding["sources"].keys(), "complete catalog source domain is not bound")
    captured = {name: read(compiler.runtime / name) for name in sorted(paths)}
    require(all(pin(raw) == compiler.binding["sources"][name] for name, raw in captured.items()),
            "complete catalog source bytes differ from Runtime binding")
    derive(captured[ORIGINAL])
    return captured


def recheck(compiler, captured):
    admit_compiler(compiler, compiler.runtime, compiler.hepta)
    if hasattr(compiler, "_current137_metadata"):
        compiler._current137_metadata.recheck()
    require(all(read(compiler.runtime / name) == raw
                and pin(raw) == compiler.binding["sources"].get(name)
                for name, raw in captured.items()), "complete catalog source changed")


def compiler_fields(compiler):
    admit_compiler(compiler, compiler.runtime, compiler.hepta)
    return _captured_module(compiler, CUSTODY, read(compiler.runtime / CUSTODY)).compiler_fields(compiler)


def open_current(compiler, manifest, *, manifest_sha256):
    # open_module retains its own complete before/after owner admission and all
    # original sealing/mapping checks. Do not scan that same owner immediately
    # twice at this boundary; the exact executing adapter still must be bound.
    _compiler_source(compiler, compiler.runtime, compiler.hepta)
    require(pin(read(Path(manifest)))["sha256"] == manifest_sha256,
            "catalog expected current member manifest differs")
    return compiler.open_module(manifest)


def compile_current_members(compiler, sources):
    """Preserve the original seven complete sources and capacity declarations."""
    _compiler_source(compiler, compiler.runtime, compiler.hepta)
    require(type(sources) in (list, tuple) and len(sources) == len(MEMBERS),
            "complete original catalog compilation batch required")
    requests = []
    for actual, (name, relative, profile) in zip(sources, MEMBERS, strict=True):
        require(type(actual) in (list, tuple) and len(actual) == 3
                and actual[0] == name and Path(actual[1]) == compiler.runtime / relative
                and actual[2] == profile, "original catalog compilation order or source/profile differs")
        requests.append(("full-catalog-" + name, actual[1], profile))
    return compiler.compile_members(tuple(requests))


def read_build_document(raw, built):
    """Bind the entire saved JSON to the independently held constructor result.

    The original constructor returns five patch tuples. Its JSON encoder writes
    those as arrays, so compare the complete original encoding rather than
    Python tuple/list identity. No field is omitted or obtained from the file
    when constructing the expected bytes.
    """
    require(type(raw) is bytes and type(built) is dict,
            "complete catalog constructor result or saved bytes differ")
    pending, seen = [built], set()
    while pending:
        value = pending.pop()
        kind = type(value)
        if kind in (dict, list, tuple):
            if id(value) in seen:
                continue
            seen.add(id(value))
            if kind is dict:
                require(all(type(key) is str for key in value),
                        "catalog constructor JSON object key differs")
                pending.extend(value.values())
            else:
                pending.extend(value)
        else:
            require(kind in (str, int, float, bool, type(None)),
                    "catalog constructor JSON value differs")
    # This is the original sort/indent/newline encoding, with nonfinite floats
    # additionally refused. The encoder also rejects cyclic containers.
    require(raw == encode(built), "complete original catalog build serialization differs")
    return json.loads(raw, object_pairs_hook=current.unique)


class CatalogAdmission:
    """Keep whole original outputs and actual producers through publication."""
    def __init__(self, compiler, captured, pair, output, build_raw, record):
        self.compiler, self.captured, self.pair = compiler, dict(captured), pair
        self.output, self.build_raw, self.record = output, build_raw, copy.deepcopy(record)

    def recheck(self):
        self.pair.recheck()
        recheck(self.compiler, self.captured)
        require(read(self.output / "BUILD.json") == self.build_raw,
                "complete original catalog build changed before publication")
        return copy.deepcopy(self.record)


def admit(compiler, output, captured, relation, built):
    """Read all seven complete original producers; this executes no targets."""
    recheck(compiler, captured)
    require(captured == _capture(compiler), "catalog readback requires the complete original source domain")
    output = Path(output).resolve(strict=True)
    require(compiler.area == output / "build", "catalog compiler area differs")
    custody_api = _captured_module(compiler, CUSTODY, captured[CUSTODY])
    fields = custody_api.compiler_fields(compiler)
    pair_api = _captured_module(compiler, PAIRED, captured[PAIRED])
    recheck(compiler, captured)
    pair = pair_api.CompilerPair(compiler,
        {"compiler_custody": fields["compiler_custody"], "compiler_dependency": compiler.identity},
        compiler._core.profile, compiler._core.profile_raw, compiler.area, compiler._core.cold,
        types.SimpleNamespace(require=require, identity=pin, unique=current.unique))
    # Capture the whole build before its first semantic read, including files
    # that the producer reader does not otherwise need to open individually.
    pair.retained.append(compiler._core.admission.EvidenceTree(output, compiler._core.context.selection))
    raw = pair.read(output / "BUILD.json")
    document = read_build_document(raw, built)
    require(document["schema"] == "hepta.runtime.current137-catalog-capability-build.v1"
            and document["status"] == "PASS" and document["compiler"] == compiler.identity
            and document["runtime_images"] == RUNTIME_IMAGES and document["runtime_hia_images"] == 5
            and document["declaration"]["tools"] == 137 and set(document["members"]) == NAMES
            and document["public_dispatch_qualified"] is False
            and document["whole_runtime_replaced"] is False
            and document["precomputed_result_wire_used"] is False,
            "complete original catalog composition or qualification scope differs")
    require({key: document[key] for key in custody_api.COMPILER_FIELDS if key in document} == fields,
            "public component compiler custody changed")
    expected_paths = {str(compiler.area / "public-members" / ("full-catalog-" + name)
                          / "current-public.manifest.json") for name in NAMES}
    require(set(compiler.manifests) == expected_paths, "complete seven-member catalog compiler domain differs")
    paths = tuple(compiler.area / "public-members" / ("full-catalog-" + name)
                  / "current-public.manifest.json" for name, _, _ in MEMBERS)
    members = custody_api.admit_members(compiler, paths)
    require(type(members) is tuple and len(members) == len(MEMBERS),
            "complete seven-member catalog custody result differs")
    admitted = {}
    for (name, source_name, profile), path, member in zip(MEMBERS, paths, members, strict=True):
        row = document["members"][name]
        require(row["manifest"] == path.relative_to(output).as_posix()
                and row["source_path"] == source_name and row["profile"] == profile
                and row["source"] == pin(captured[source_name]), "catalog member source/profile relation differs")
        public_raw = pair.read(path)
        require(pin(public_raw) == row["manifest_pin"]
                and json.loads(public_raw, object_pairs_hook=current.unique) == member.metadata,
                "catalog complete public manifest differs")
        record = compiler.manifests[str(path)]
        require(json.loads(pair.read(path.parent / "CURRENT_PUBLIC_MEMBER.json"),
                           object_pairs_hook=current.unique) == record,
                "catalog registered original projection changed")
        original_path = Path(record["original_native_manifest"]["path"])
        require(original_path == compiler.area / "modules-build" / ("full-catalog-" + name) / "manifest.json",
                "catalog original producer directory differs")
        original = json.loads(pair.read_record(record["original_native_manifest"]), object_pairs_hook=current.unique)
        require(member.metadata == current.project_manifest(original, profile), "complete catalog capacity projection differs")
        source = pair.read(path.parent / member.metadata["source"])
        image = pair.read(path.parent / member.metadata["image"])
        require(source == captured[source_name]
                and pair.read(original_path.parent / original["source"]) == source
                and pair.read(original_path.parent / original["image"]) == image
                and row["image"] == (path.parent / member.metadata["image"]).relative_to(output).as_posix()
                and row["image_pin"] == pin(image), "catalog original/public source or image copy differs")
        producer = pair.admit_inner(original, image)
        if original["producer_path"] == "recursive-bool-g3":
            proof = producer.get("complete_original_source_projection", {})
            require(proof.get("schema") == "hepta.runtime.paired-complete-source-projection-readback.v1"
                    and proof.get("original_source") == pin(source)
                    and proof.get("whole_original_source_inverse_exact") is True
                    and proof.get("consumer_input_byte_exact") is True
                    and proof.get("complete_physical_directory_retained") is True
                    and proof.get("new_native_calls") == 0, "catalog complete G3 source projection differs")
        receipt_ref = {"path": str(member.build_receipt), **record["original_build_receipt"]}
        receipt = json.loads(pair.read_record(receipt_ref), object_pairs_hook=current.unique)
        require(receipt["compiler_dependency"] == compiler.identity
                and receipt["producer_receipts"] == original["producer_receipts"]
                and receipt["target_executed"] is False and receipt["whole_runtime_replaced"] is False,
                "catalog complete native producer ownership differs")
        admitted[name] = {"source": pin(source), "manifest": {"path": str(path), **pin(public_raw)},
                          "image": pin(image), "producer": producer, "original_build_receipt": receipt_ref}
    artifact_names = {"combined.S", "bridge.o", "declarations.bin", "link.input.bin", "link.output.bin",
        "link.workspace.bin", "prefix.elf", "pack.input.bin", "pack.output.bin", "pack.workspace.bin"}
    require(set(document["artifacts"]) == artifact_names, "complete catalog mechanical artifact domain differs")
    for name, expected in document["artifacts"].items():
        require(pin(pair.read(output / "capability" / name)) == expected, "complete catalog mechanical artifact differs")
    require(document["container"]["path"] == "capability/full-catalog.elf"
            and document["flat_image"]["path"] == "capability/full-catalog.image.bin"
            and document["flat_image"]["entry_offset"] == 0
            and document["flat_image"]["container_offset"] == 256, "catalog composite output paths or offsets differ")
    container = pair.read(output / document["container"]["path"])
    flat = pair.read(output / document["flat_image"]["path"])
    require(pin(container) == {key: document["container"][key] for key in ("bytes", "sha256")}
            and pin(flat) == {key: document["flat_image"][key] for key in ("bytes", "sha256")}
            and flat == container[256:] and document["pack_return"] == 32
            and pair.read(output / "capability/pack.output.bin") == b"HIAIMR02" + struct.pack("<3Q", 0, len(container), 0) + container,
            "complete catalog pack result or flat slice differs")
    require(set(document["image_offsets"]) == set(RUNTIME_IMAGES) and len(document["patches"]) == 5,
            "catalog complete runtime image layout differs")
    for name in RUNTIME_IMAGES:
        row = document["members"][name]
        image = pair.read(output / row["image"])
        at = document["image_offsets"][name]
        require(type(at) is int and at >= 256 and at + len(image) <= len(container)
                and container[at:at + len(image)] == image, "catalog complete embedded image differs")
    for index, (kind, at, member) in enumerate(document["patches"]):
        require(kind == 2 and member == index and type(at) is int and 256 < at <= len(container) - 4
                and container[at - 1] == 0xe9
                and at + 4 + struct.unpack_from("<i", container, at)[0] == document["image_offsets"][RUNTIME_IMAGES[index]],
                "catalog complete image branch patch differs")
    for name, expected in document["source_files"].items():
        require(name in captured and pin(captured[name]) == expected, "catalog original construction source differs")
    require(derive(captured[ORIGINAL])[1] == relation, "catalog whole original construction relation differs")
    report = {"schema": "hepta.runtime.current137-full-catalog-construction.v1",
        "status": "CURRENT_CATALOG_CONSTRUCTION_PASS", "runtime_source": compiler.runtime_tuple,
        "source_binding": pin(compiler.binding_raw), "compiler_dependency": compiler.identity, **fields,
        "source_inputs": {name: pin(value) for name, value in captured.items()}, "constructor_relation": relation,
        "actual_metadata_source_domain": compiler._current137_metadata_report,
        "build_manifest": {"path": str(output / "BUILD.json"), **pin(raw)},
        "members": admitted, "runtime_hia_images": 5, "complete_declaration_input_count": 137,
        "fresh_module_compiles": 7, "actual_linker_packer_calls": 2,
        "complete_original_producers_readmitted": True, "complete_original_output_directory_retained": True,
        "public_behavior_qualified": False, "public_dispatch_qualified": False,
        "whole_public_graph_current": False, "whole_runtime_replaced": False, "new_137_tool_catalog_qualified": False}
    held = CatalogAdmission(compiler, captured, pair, output, raw, report)
    held.recheck()
    return held



def prepare_metadata(compiler, captured):
    api = _captured_module(compiler, REPLAY, captured[REPLAY])
    held = api.Capture()
    for name, raw in captured.items():
        require(held.take(compiler.runtime / name, pin(raw)) == raw,
                "complete catalog source changed while establishing physical custody")
    require(held.take(compiler.runtime / current.BINDING) == compiler.binding_raw,
            "complete catalog binding changed while establishing physical custody")
    report = api.metadata_inputs(compiler.runtime.parent, captured[METADATA], held)
    held.recheck()
    compiler._current137_metadata = held
    compiler._current137_metadata_report = report


def replay_current_catalog(compiler, output, process):
    admit_compiler(compiler, compiler.runtime, compiler.hepta)
    raw = read(compiler.runtime / REPLAY)
    require(pin(raw) == compiler.binding["sources"].get(REPLAY), "complete replay source is not bound")
    source = compiler.runtime / REPLAY
    entry = ("import sys;__file__=" + repr(str(source)) + ";sys.argv[0]=__file__;"
             "__hia_current137_replay_executed_raw__=" + repr(raw) + ";"
             "exec(compile(__hia_current137_replay_executed_raw__,__file__,'exec',dont_inherit=True),globals())")
    step = process(output.parent, "author", [sys.executable, "-I", "-B", "-c", entry,
        "--source", compiler.runtime, "--hepta", compiler.hepta, "--output", output], 60)
    require(read(source) == raw, "captured current137 replay changed after execution")
    compiler._current137_metadata.recheck()
    admit_compiler(compiler, compiler.runtime, compiler.hepta)
    return step


def construct(args):
    """Run the complete original constructor with explicit current ownership."""
    root = args.source.resolve(strict=True)
    original = read(root / ORIGINAL)
    derived, relation = derive(original)
    module = types.ModuleType("_derived_complete_current_catalog")
    module.__file__ = str(root / ORIGINAL)
    exec(compile(derived, module.__file__, "exec", dont_inherit=True), module.__dict__)
    held = {}

    def factory(area):
        compiler = current.CurrentPublicCompiler(root, args.hepta, args.cold, area,
            compiler_profile=args.compiler_profile, expected_runtime_commit=args.expected_runtime_commit,
            expected_runtime_tree=args.expected_runtime_tree, expected_hepta_commit=args.expected_hepta_commit,
            expected_hepta_tree=args.expected_hepta_tree, g3_baseline=args.g3_baseline,
            g3_generations=args.g3_generations)
        held["captured"] = capture(compiler)
        prepare_metadata(compiler, held["captured"])
        require(held["captured"][ORIGINAL] == original, "catalog constructor changed before source admission")
        return compiler

    def support(compiler):
        captured = held["captured"]
        recheck(compiler, captured)
        process = _captured_module(compiler, PROCESS, captured[PROCESS]).process
        original_policy = _captured_module(compiler, POLICY_READER, captured[POLICY_READER])
        pins = dict(original_policy.SOURCE_PINS)
        policy_source = captured["native/public_current_catalog_policy137_v1.hepta"]
        pins["catalog-policy"] = (len(policy_source), pin(policy_source)["sha256"])
        policy = types.SimpleNamespace(source_check=original_policy.source_check, SOURCE_PINS=pins)
        parser = _object_reader(compiler, captured)
        recheck(compiler, captured)
        return process, policy, parser

    compiler, built = module.construct(args, factory, open_current, admit_compiler, compiler_fields, support,
                                      compile_current_members, replay_current_catalog)
    return admit(compiler, args.output, held["captured"], relation, built)


def options(args):
    result = []
    for name in ("source", "hepta", "cold", "output", "compiler_profile", "g3_baseline", "g3_generations",
                 "expected_runtime_commit", "expected_runtime_tree", "expected_hepta_commit", "expected_hepta_tree"):
        result.extend(("--" + name.replace("_", "-"), str(getattr(args, name))))
    return result


def bounded_construct(args):
    """Keep the original outer catalog construction limit of 180 seconds."""
    import subprocess
    import time
    output = args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists(),
            "fresh canonical catalog output required")
    prefix = output.parent / (output.name + ".current-build")
    command = [sys.executable, "-I", "-B", str(args.source / SELF), "--stage", "construct", *options(args)]
    started = time.monotonic()
    step = {"command": command, "timeout_seconds": 180, "status": "INCOMPLETE", "exit_code": None}
    with Path(str(prefix) + ".stdout").open("xb") as out, Path(str(prefix) + ".stderr").open("xb") as err:
        try:
            child = subprocess.run(command, cwd=args.source, stdin=subprocess.DEVNULL,
                                   stdout=out, stderr=err, timeout=180, check=False)
            step.update(exit_code=child.returncode, status="PASS" if child.returncode == 0 else "FAIL")
        except subprocess.TimeoutExpired:
            step.update(status="TIMEOUT", timeout=True)
    step["elapsed_seconds"] = time.monotonic() - started
    step["stdout"] = pin(read(Path(str(prefix) + ".stdout")))
    step["stderr"] = pin(read(Path(str(prefix) + ".stderr")))
    current.write(Path(str(prefix) + ".process.json"), encode(step))
    require(step["status"] == "PASS" and step["exit_code"] == 0,
            "complete current catalog construction did not pass its original 180-second bound")
    return step


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", choices=("bounded", "construct"), default="bounded")
    for name in ("source", "hepta", "cold", "output", "g3-baseline", "g3-generations"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("compiler-profile", "expected-runtime-commit", "expected-runtime-tree",
                 "expected-hepta-commit", "expected-hepta-tree"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    args.source = args.source.resolve(strict=True)
    args.output = args.output.absolute()
    require(sys.flags.optimize == 0, "original catalog assertions must execute")
    if args.stage == "bounded":
        result = bounded_construct(args)
    else:
        admission = construct(args)
        result = admission.recheck()
        receipt = args.output.parent / (args.output.name + ".current-construction.json")
        current.write(receipt, encode(result))
        admission.recheck()
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
