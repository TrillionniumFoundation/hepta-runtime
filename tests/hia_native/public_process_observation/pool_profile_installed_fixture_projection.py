#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exact whole-source inverse for a private complete installed-engine fixture."""
import hashlib
import re

ORIGINAL = "2ca5fc0055ba7e7095c9b28ac959f038c5f26ce0071c46985331f37c8b6f8432"

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def derive_fixture(original, extension):
    assert pin(original)["sha256"] == ORIGINAL
    before = original.decode()
    changes = [
        ("    sub rsp, 512\n    mov r12, rsp\n    mov [r12 + 504], r15",
         "    sub rsp, 1536\n    mov r12, rsp\n    mov [r12 + 504], r15"),
        ("    mov ecx, 496\n    rep stosb\n    mov rdi, [r12 + 496]",
         "    mov ecx, 496\n    rep stosb\n"
         "    lea rdi, [r12 + 512]\n    mov ecx, 1024\n    rep stosb\n"
         "    lea rdi, [r12 + 544]\n    call hia_runtime_statx_native_init\n"
         "    test rax, rax\n    jnz fs_fixture_failure\n    mov rdi, [r12 + 496]"),
        ("    cmp qword ptr [r12 + 72], 1\n    ja fs_fixture_failure\n    cmp qword ptr [r12 + 80], 82",
         "    cmp qword ptr [r12 + 72], 1\n    ja fs_fixture_failure\n"
         "    cmp qword ptr [r12 + 80], 1000\n    je fs_fixture_authority_selector\n"
         "    cmp qword ptr [r12 + 80], 1001\n    je fs_fixture_authority_selector\n"
         "    cmp qword ptr [r12 + 80], 82"),
        ("    mov r15, [r12 + rax * 8]\n    cmp qword ptr [r12 + 80], 64",
         "    mov r15, [r12 + rax * 8]\n"
         "    cmp qword ptr [r12 + 80], 1000\n    je pool_capability_fixture_call\n"
         "    cmp qword ptr [r12 + 80], 1001\n    je pool_capability_fixture_call\n"
         "    cmp qword ptr [r12 + 80], 64"),
        ("fs_fixture_finish:\n    xor r13d, r13d",
         "fs_fixture_finish:\n    jmp pool_capability_fixture_finish\n"
         "pool_capability_fixture_original_finish:\n    xor r13d, r13d"),
    ]
    text = before
    for old, new in changes:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    restored = text
    for old, new in reversed(changes):
        assert restored.count(new) == 1
        restored = restored.replace(new, old)
    assert restored.encode() == original
    return text.encode() + b"\n" + extension, dict(original=pin(original), extension=pin(extension),
        whole_inverse_exact=True, changes=[dict(before=x, after=y) for x,y in changes],
        original_all_selectors_and_functions_preserved=True, private_only_selectors=[1000,1001])

def assembly_unit(raw, namespace, *, generated_c):
    """Keep complete instructions; isolate TU locals and make direct calls local."""
    before = raw.decode()
    assert not re.search(r"^\s*\.(?:data|bss|comm|lcomm|tbss|tdata)\b", before, re.M)
    globals_ = set(re.findall(r"^\s*\.(?:globl|global)\s+([\w.$]+)\s*$", before, re.M))
    symbols = set(re.findall(r"^([A-Za-z_.$][\w.$]*):", before, re.M))
    local = symbols - globals_
    local.update(re.findall(r"(?<![\w.$])\.L[\w.$]+", before))
    mapping = {name: (".L" + namespace + "_" + name[2:] if name.startswith(".L") else namespace + "_" + name)
               for name in sorted(local)}
    pattern = re.compile(r"(?<![\w.$])(?:" + "|".join(re.escape(k) for k in sorted(mapping, key=len, reverse=True)) + r")(?![\w.$])")
    text = pattern.sub(lambda m: mapping[m.group()], before) if mapping else before
    substitutions = []
    lines = text.splitlines(keepends=True)
    for i,line in enumerate(lines):
        after = line
        if re.match(r"^\s*\.section\s+(?:\.rodata(?:\.|,|\s|$)|\.note\.gnu\.property(?:,|\s|$))", line):
            # Preserve the compiler's complete immutable constants/notes as
            # bytes. The original flat HIA packer admits only one RX section;
            # it does not emit a GNU property segment for this mixed graph.
            after = "\t.section .text\n"
        match = re.match(r"^(\s*)\.(?:globl|global)(\s+)([\w.$]+)(\s*)$", line)
        if match:
            after = match[1] + ".local" + match[2] + match[3] + match[4]
        if after != line:
            substitutions.append(dict(line=i, before=line, after=after))
            lines[i] = after
    converted = "".join(lines)
    restored_lines = lines.copy()
    for row in substitutions:
        assert restored_lines[row["line"]] == row["after"]
        restored_lines[row["line"]] = row["before"]
    restored = "".join(restored_lines)
    inverse = {v:k for k,v in mapping.items()}
    reverse = re.compile(r"(?<![\w.$])(?:"+"|".join(re.escape(k) for k in sorted(inverse,key=len,reverse=True))+r")(?![\w.$])")
    restored = reverse.sub(lambda m: inverse[m.group()], restored) if inverse else restored
    assert restored == before
    return converted.encode(), dict(original=pin(raw), namespace=namespace, symbols=mapping,
        directive_changes=substitutions, generated_c=generated_c, whole_inverse_exact=True)

def compose(prefix, units):
    pieces = [prefix]
    proofs = []
    for index,(raw,generated) in enumerate(units):
        converted,proof = assembly_unit(raw,"pooltu"+str(index),generated_c=generated)
        pieces.append((b"\n.att_syntax prefix\n" if generated else b"\n.intel_syntax noprefix\n") + converted)
        proofs.append(proof)
    whole = b"\n".join(pieces)
    # GCC's original external-call marker is unnecessary once every new
    # definition has a local binding in the same immutable text section.
    plt = re.findall(rb"([A-Za-z_][A-Za-z_0-9]*)@PLT", whole)
    defined = set(re.findall(rb"^([A-Za-z_][A-Za-z_0-9]*):", whole, re.M))
    assert set(plt) <= defined, set(plt)-defined
    changes = []
    def replace_exact(raw, old, new):
        at, positions = 0, []
        while True:
            found = raw.find(old,at)
            if found < 0: break
            positions.append(found)
            at = found+len(old)
        assert positions
        changed = raw.replace(old,new)
        restored = changed
        for ordinal,position in reversed(list(enumerate(positions))):
            offset = position + ordinal*(len(new)-len(old))
            assert restored[offset:offset+len(new)] == new
            restored = restored[:offset]+old+restored[offset+len(new):]
        assert restored == raw
        return changed,dict(before=old.decode(),after=new.decode(),positions=positions,
            input=pin(raw),output=pin(changed),whole_inverse_exact=True)
    for name in sorted(set(plt)):
        old,new = name+b"@PLT",name
        whole, proof = replace_exact(whole,old,new)
        changes.append(proof)
    old=b"    call runtime_grow_owned\n"
    new=b"    call runtime_grow_owned_flat\n"
    assert whole.count(old)==1
    whole, alias = replace_exact(whole,old,new)
    return whole,dict(units=proofs,local_direct_calls=changes,
        original_extra_engine_alias=alias,
        original_prefix=pin(prefix),complete_source_units_retained=True,
        whole_projection_inverse_exact=True)
