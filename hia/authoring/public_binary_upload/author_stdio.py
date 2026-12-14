#!/usr/bin/env python3
"""Derive the upload's process byte entry from the retained public write entry."""
import argparse
import hashlib
import json
import re
from pathlib import Path


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--runtime', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    source = a.runtime / 'asm/public_binary_write_stdio.S'
    raw = source.read_bytes()
    code = raw.decode()
    edits = []

    def edit(before, after, count=1):
        nonlocal code
        assert code.count(before) == count, (before, code.count(before))
        offsets = [m.start()+i*(len(after)-len(before))
                   for i, m in enumerate(re.finditer(re.escape(before), code))]
        code = code.replace(before, after)
        edits.append(dict(before=before, after=after, count=count, after_offsets=offsets))

    edit('fixed HIA binary-write parent operation.', 'fixed HIA binary-upload parent operation.')
    edit('    cmp qword ptr [r15+24], 96\n', '    cmp qword ptr [r15+24], 176\n')
    edit('0x3130305157504248 /* HBPWQ001 */', '0x3130305150554248 /* HBUPQ001 */')
    edit('    cmp qword ptr [r12+24], 1\n    jne .Lbwh_fatal\n',
         '    mov rax, [r12+24]\n    cmp rax, 1\n    jb .Lbwh_fatal\n'
         '    cmp rax, 3\n    ja .Lbwh_fatal\n')
    edit('0x3130305257504248 /* HBPWR001 */', '0x3130305250554248 /* HBUPR001 */')
    edit('    cmp r14, 128\n    jb .Lbwh_fatal\n',
         '    cmp r14, 128\n    jb .Lbwh_fatal\n'
         '    mov rax, 0x3130305252554248 /* HBURR001 */\n'
         '    cmp [r13+64], rax\n    je .Lbwh_raw_error\n')
    edit('.Lbwh_format_grow:\n', '''.Lbwh_raw_error:
    /* The HIA error owner has already supplied the complete class prefix.
     * This branch checks the closed raw diagnostic frame, then publishes bytes. */
    cmp qword ptr [r13+72], 1
    jne .Lbwh_fatal
    cmp qword ptr [r13+88], 1
    jne .Lbwh_fatal
    mov rax, [r13+80]
    or rax, [r13+96]
    or rax, [r13+104]
    or rax, [r13+112]
    jnz .Lbwh_fatal
    lea rax, [r14-128]
    cmp [r13+120], rax
    jne .Lbwh_fatal
    mov [r15+88], rax
    lea rax, [r13+128]
    mov [r15+80], rax
    mov qword ptr [r15+64], 2
    mov qword ptr [r15+72], 1
    jmp .Lbwh_publish
.Lbwh_format_grow:
''')
    for before, after in (
        ('binary_parent_owner', 'binary_upload_parent'),
        ('public_binary_write_error', 'binary_upload_stdio_error'),
        ('.Lbwh_', '.Lbuh_'),
        ('.Lbrd_map', '.Lbu_map'),
        ('.Lbrd_grow', '.Lbu_grow'),
        ('B_MAX_INPUT', 'U_MAX_INPUT'),
        ('B_MAX_OUT', 'U_MAX_OUT'),
    ):
        edit(before, after, code.count(before))
    inverse = code
    for row in reversed(edits):
        for at in reversed(row['after_offsets']):
            assert inverse[at:at+len(row['after'])] == row['after']
            inverse = inverse[:at] + row['before'] + inverse[at+len(row['after']):]
    assert inverse.encode() == raw
    a.output.mkdir(parents=True, exist_ok=False)
    (a.output / 'binary_upload_stdio.S').write_text(code)
    (a.output / 'author_stdio.py').write_bytes(Path(__file__).read_bytes())
    proof = dict(schema='hepta.runtime.binary-upload-stdio-author.v1',
                 baseline={'path': str(source.resolve()), **pin(raw)},
                 assembly=pin(code.encode()), explicit_edits=edits,
                 whole_original_inverse=True, request='HBUPQ001', response='HBUPR001',
                 requires_stdin_eof=True, parent_death_signal_unchanged=True,
                 runtime_observer_installed=False, runtime_python_required=False,
                 application_policy_in_hia=True, executed=False, public_route=False)
    (a.output / 'AUTHOR.json').write_text(json.dumps(proof, sort_keys=True, indent=2)+'\n')
    print(json.dumps(proof['assembly'], sort_keys=True))


if __name__ == '__main__':
    main()
