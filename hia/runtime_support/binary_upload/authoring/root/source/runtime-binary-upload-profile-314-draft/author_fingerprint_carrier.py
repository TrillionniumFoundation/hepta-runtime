#!/usr/bin/env python3
"""Add checked mechanical FileIO capabilities without changing old bindings."""
import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'runtime-native-health/runtime_support/binary_write/source/parent/dependency/asm/binary_read_body_callable.S'

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    original = BASE.read_text()
    value = original
    changes = []
    def patch(old, new):
        nonlocal value
        assert value.count(old) == 1, (old, value.count(old))
        value = value.replace(old, new)
        changes.append((old, new))
    patch('    cmp qword ptr [rdi+184], 0\n    jne .Lbrd_release_bad\n',
          '    cmp qword ptr [rdi+184], 0\n    jne .Lbrd_release_bad\n    cmp qword ptr [rdi+416], 0\n    jne .Lbrd_release_bad\n')
    patch('    mov qword ptr [r12+184], 0\n    lea r13, [rip+.Lbrd_pairs]\n',
          '''    mov qword ptr [r12+184], 0
    mov rdi, [r12+416]
    test rdi, rdi
    jz .Lbrd_destroy_buffer_done
    mov rsi, [r12+424]
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lbrd_destroy_resource
    lea rdi, [r12+416]
    mov ecx, 5
    xor eax, eax
    rep stosq
.Lbrd_destroy_buffer_done:
    lea r13, [rip+.Lbrd_pairs]
''')
    patch('    cmp rbx, 9\n    je .Lbrd_os_euid\n',
          '    cmp rbx, 9\n    je .Lbrd_os_euid\n    cmp rbx, 23\n    je .Lbrd_os_buffer_release\n')
    patch('    cmp rbx, 19\n    je .Lbrd_os_seek\n',
          '''    cmp rbx, 19
    je .Lbrd_os_seek
    cmp rbx, 12
    je .Lbrd_os_isatty
    cmp rbx, 13
    je .Lbrd_os_tell
    cmp rbx, 20
    je .Lbrd_os_buffer_reserve
    cmp rbx, 21
    je .Lbrd_os_buffer_read
    cmp rbx, 22
    je .Lbrd_os_buffer_copy
''')
    patch('.Lbrd_root_path:\n    .asciz "/"\n',
          '.Lbrd_root_path:\n    .asciz "/"\n\n' + (HERE / 'fingerprint_capabilities.S').read_text())
    patch('    cmp qword ptr [r12+184], 0\n    jne .Lbrd_invoke_reject\n',
          '    cmp qword ptr [r12+184], 0\n    jne .Lbrd_invoke_reject\n    cmp qword ptr [r12+416], 0\n    jne .Lbrd_invoke_reject\n')
    patch('    mov rax, 0x3130305344524248 /* HBRDS001 */\n    cmp [rbp], rax\n    jne .Lbrd_invoke_failed\n',
          '    mov rax, 0x3130305344524248 /* HBRDS001 */\n    cmp [rbp], rax\n    jne .Lbrd_invoke_raw_error\n')
    patch('.Lbrd_invoke_final:\n    cmp qword ptr [r12+184], 0\n',
          '''.Lbrd_invoke_raw_error:
    mov rax, 0x3130305252554248 /* HBURR001 */
    cmp [rbp], rax
    jne .Lbrd_invoke_failed
    cmp qword ptr [rbp+8], 1
    jne .Lbrd_invoke_failed
    cmp qword ptr [rbp+24], 1
    jne .Lbrd_invoke_failed
    mov rax, [rbp+16]
    or rax, [rbp+32]
    or rax, [rbp+40]
    or rax, [rbp+48]
    jnz .Lbrd_invoke_failed
    mov rax, [r12+112]
    sub rax, 64
    cmp [rbp+56], rax
    ja .Lbrd_invoke_failed
    cmp qword ptr [rbp+56], 0
    je .Lbrd_invoke_failed
    cmp qword ptr [r12+184], 0
    jne .Lbrd_invoke_failed
    cmp qword ptr [r12+416], 0
    jne .Lbrd_invoke_failed
    jmp .Lbrd_invoke_borrow
.Lbrd_invoke_final:
    cmp qword ptr [r12+416], 0
    jne .Lbrd_invoke_failed
    cmp qword ptr [r12+184], 0
''')
    restored = value
    for old, new in reversed(changes):
        assert restored.count(new) == 1
        restored = restored.replace(new, old)
    assert restored == original
    output = args.output / 'binary_read_body_callable.S'
    output.write_text(value)
    record = dict(schema='hepta.runtime.upload-fingerprint-314-carrier.v1',
        source={'path': str(BASE), **identity(original.encode())},
        output={'path': str(output), **identity(value.encode())},
        author=identity(Path(__file__).read_bytes()),
        capabilities=identity((HERE / 'fingerprint_capabilities.S').read_bytes()),
        complete_base_inverse_exact=True, changes=len(changes),
        target_libc_profile='glibc >= 2.42 Linux tcgetattr TCGETS2',
        exact_isatty_ioctl_request=0x802c542a,
        application_decisions_in_hia=True, checked_scratch_maximum=8388608,
        actual_native_compiled=False, qualification_complete=False)
    (args.output / 'DERIVATION.json').write_text(json.dumps(record, sort_keys=True, indent=2) + '\n')
    print(json.dumps(record), flush=True)

if __name__ == '__main__':
    main()
