#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the complete retained-worker qualification with isolated append symbols.

The original qualification, physical controls, assertions and deadlines are
executed in full. Only its construction function receives explicit reversible
source substitutions. Old-name aliases exist solely in the test export object;
the production graph contains only the new append namespace.
"""
import ast
import hashlib
from pathlib import Path
import struct
import sys
from types import ModuleType

ORIGINAL_SHA = "c675d72372d23852bf4247a6564fdeb4606b3f15618d01a72e437b317d3b7785"
TESTS = "tests/hia_native/public_process_observation/"
NAMESPACE = "authoring/public_process_v1/observation_append_native_namespace.py"


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def object_semantics(raw, inverse):
    """Read actual ELF text and relocations; ignore only proven symbol names."""
    assert raw[:6] == b"\x7fELF\x02\x01"
    assert struct.unpack_from("<H", raw, 18)[0] == 62
    offset = struct.unpack_from("<Q", raw, 40)[0]
    size, count, string_index = struct.unpack_from("<HHH", raw, 58)
    assert size == 64
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, offset + index * size)
                for index in range(count)]

    def contents(section):
        start, length = section[4:6]
        assert start + length <= len(raw)
        return raw[start:start + length]

    names = contents(sections[string_index])
    section_names = [names[section[0]:].split(b"\0", 1)[0].decode() for section in sections]
    assert section_names.count(".text") == 1
    text_index = section_names.index(".text")
    relocations = []
    for section in sections:
        if section[1] != 4 or section[7] != text_index:
            continue
        symbols = sections[section[6]]
        strings = contents(sections[symbols[6]])
        symbol_bytes = contents(symbols)
        assert symbols[9] == 24 and section[9] == 24
        entries = contents(section)
        assert len(entries) % 24 == 0
        for index in range(0, len(entries), 24):
            place, info, addend = struct.unpack_from("<QQq", entries, index)
            symbol_index = info >> 32
            name_offset, binding, visibility, section_index, value, extent = struct.unpack_from(
                "<IBBHQQ", symbol_bytes, symbol_index * 24)
            name = strings[name_offset:].split(b"\0", 1)[0].decode()
            name = inverse.get(name, name)
            target_section = section_names[section_index] if section_index < len(sections) else section_index
            relocations.append(dict(offset=place, type=info & 0xffffffff,
                symbol=name, section=target_section, value=value, addend=addend))
    return contents(sections[text_index]), relocations


def compare_objects(old, new, mapping):
    old_text, old_relocations = object_semantics(old, {})
    new_text, new_relocations = object_semantics(new, {v: k for k, v in mapping.items()})
    assert old_text == new_text
    assert old_relocations == new_relocations
    return dict(original_object=pin(old), namespaced_object=pin(new),
        identical_instruction_bytes=pin(old_text), normalized_relocations=old_relocations,
        actual_assembled_instruction_bytes_equal=True, actual_relocations_equal=True)


def derived_construct(raw):
    source = raw.decode()
    nodes = [node for node in ast.parse(source).body
             if isinstance(node, ast.FunctionDef) and node.name == "construct"]
    assert len(nodes) == 1 and not nodes[0].decorator_list
    original = ast.get_source_segment(source, nodes[0])
    changed = original
    replacements = []

    def replace(before, after):
        nonlocal changed
        assert changed.count(before) == 1, (before, changed.count(before))
        assert after not in changed
        changed = changed.replace(before, after, 1)
        replacements.append((before, after))

    replace('    native=args.metadata_native\n', '''    namespace_driver = guard.capture(_namespace_driver_path)
    assert namespace_driver == _namespace_driver_bytes
    namespace_path = args.runtime / _namespace_source_relative
    namespace = util.module(namespace_path, guard, "retained_append_namespace")
    native=args.metadata_native
''')
    replace('    combined_path=args.output/"combined-native.S"\n', '''    original_combined = combined
    original_worker = guard.capture(paths["worker"])
    combined, namespaced_worker, namespace_proof = namespace.derive(combined, original_worker)
    worker_path = args.output / "worker-namespaced.S"
    worker_path.write_bytes(namespaced_worker)
    guard.capture(worker_path)
    paths["worker"] = worker_path
    combined_path=args.output/"combined-native.S"
''')
    replace('    elf=args.output/"retained-audit-native.elf"\n', '''    namespace_object_proofs = {}
    for name, raw_source in (("append", original_combined), ("worker", original_worker)):
        old_path = args.output / ("original-" + name + ".S")
        old_path.write_bytes(raw_source)
        guard.capture(old_path)
        old_object = args.output / ("original-" + name + ".o")
        build.run("assemble-original-" + name,
                  [build.tools["as"], "--64", "-o", old_object, old_path])
        namespace_object_proofs[name] = _namespace_compare_objects(
            guard.capture(old_object), guard.capture(args.output / ("production-" + name + ".o")),
            namespace_proof["symbols"])
    elf=args.output/"retained-audit-native.elf"
''')
    replace('    proof=dict(metadata_projection=whole,metadata_bridge_projection=bridge_proof,\n',
            '''    proof=dict(append_namespace=namespace_proof,
        assembled_namespace_proofs=namespace_object_proofs,
        qualification_construction_adapter=_namespace_construct_proof,
        namespace_driver=pin(namespace_driver),
        metadata_projection=whole,metadata_bridge_projection=bridge_proof,
''')
    replace('        changed=replace_once(combined,before,after)\n', '''        before = namespace.identifiers(before.decode(), namespace_proof["symbols"])[0].encode()
        after = namespace.identifiers(after.decode(), namespace_proof["symbols"])[0].encode()
        changed=replace_once(combined,before,after)
''')
    replace('    exports.write_text(EXPORTS)\n', '''    # The original Runtime and original observed C controls use the admitted
    # old public function names. These forwarding exports are test-only. The
    # production ELF above has already been linked without any such aliases.
    test_aliases = []
    for line in original_combined.decode().splitlines():
        if line.startswith(".global jobs_audit_"):
            old = line.split()[1]
            new = namespace_proof["symbols"][old]
            test_aliases.append(".global " + old + "\\n" +
                                old + ": jmp " + new + "\\n")
    assert len(test_aliases) == 9
    exports.write_text(EXPORTS + "\\n.section .text\\n" + "".join(test_aliases) +
                       '.section .note.GNU-stack,"",@progbits\\n')
    proof["test_only_original_append_names"] = dict(
        aliases=9, source=pin("".join(test_aliases).encode()),
        production_contains_these_aliases=False)
''')
    inverse = changed
    for before, after in reversed(replacements):
        assert inverse.count(after) == 1
        inverse = inverse.replace(after, before, 1)
    assert inverse == original
    return changed.encode(), dict(
        original_qualification=pin(raw), original_construct=pin(original.encode()),
        derived_construct=pin(changed.encode()),
        replacements=[dict(before=a, after=b) for a, b in replacements],
        whole_original_construct_inverse_exact=True,
        original_physical_and_raw_control_functions_unchanged=True,
        original_time_limits_unchanged=True,
    )


def main():
    # Leave the complete original argument parser and normal admission path
    # intact. This read selects only the source root required to load it.
    positions = [index for index, value in enumerate(sys.argv) if value == "--runtime"]
    assert len(positions) == 1 and positions[0] + 1 < len(sys.argv)
    runtime = Path(sys.argv[positions[0] + 1]).resolve(strict=True)
    path = runtime / (TESTS + "qualify_observation_audit_worker_native.py")
    raw = path.read_bytes()
    assert pin(raw)["sha256"] == ORIGINAL_SHA
    derived, proof = derived_construct(raw)
    module = ModuleType("retained_append_namespace_qualification")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    module._namespace_driver_path = Path(__file__).resolve(strict=True)
    module._namespace_driver_bytes = module._namespace_driver_path.read_bytes()
    module._namespace_source_relative = NAMESPACE
    module._namespace_construct_proof = proof
    module._namespace_compare_objects = compare_objects
    exec(compile(derived, str(module._namespace_driver_path) + ":construct", "exec"), module.__dict__)
    module.main()
    assert path.read_bytes() == raw
    assert module._namespace_driver_path.read_bytes() == module._namespace_driver_bytes


if __name__ == "__main__":
    main()
