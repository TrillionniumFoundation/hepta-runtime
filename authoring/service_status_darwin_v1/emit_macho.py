#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit experimental HIA borrowed-byte Apple arm64 LLVM profile.

This adds a distinct, closed foreign ABI; it does not alter or call the old
Linux/scalar admission with a false target. The original independent verifier
and all internal HIA lowering are reused unchanged. Only the three borrowed
spans are mechanically marshalled to the verified internal entrypoint.

The caller owns real, live mappings for each declared span. Address arithmetic
and disjointness checks cannot establish that arbitrary foreign memory exists.
This is a trusted native boundary, not a memory sandbox or a refinement proof.
"""
from pathlib import Path
import argparse
import hashlib
import json
import subprocess
import sys

TARGET = 'arm64-apple-macosx11.0.0'
PROFILE = 'hepta.hia.borrowed-bytes.llvm-apple-arm64.experimental.v1'
ABI = 'hepta.runtime.borrowed-bytes.darwin-arm64.experimental.v1'
COMPILER = '6056b159a3a9201017976f9f2d6b37910c72ac51'
LLVM_SOURCE = '8ddd1a2fef1760b477c4f461eec0340b6674a7cfc8a5f7fdd9315c37e2f58630'
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
ENC = lambda obj: (json.dumps(obj, sort_keys=True, indent=2) + '\n').encode()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def wrapper(number):
    lines = ['define i32 @f0(ptr %p0, i64 %n0, ptr %p1, i64 %n1, ptr %p2, i64 %n2) {', 'entry:']
    bad = []
    for i in range(3):
        lines += [f'  %a{i} = ptrtoint ptr %p{i} to i64',
            f'  %z{i} = icmp eq i64 %a{i}, 0', f'  %nz{i} = icmp ne i64 %n{i}, 0',
            f'  %null{i} = and i1 %z{i}, %nz{i}',
            f'  %e{i} = add i64 %a{i}, %n{i}',
            f'  %wrap{i} = icmp ult i64 %e{i}, %a{i}',
            f'  %bad{i} = or i1 %null{i}, %wrap{i}']
        bad.append(f'%bad{i}')
    for a, b in ((0, 1), (0, 2), (1, 2)):
        n = f'{a}{b}'
        lines += [f'  %nonempty{n} = and i1 %nz{a}, %nz{b}',
            f'  %left{n} = icmp ult i64 %a{a}, %e{b}',
            f'  %right{n} = icmp ult i64 %a{b}, %e{a}',
            f'  %intersect{n} = and i1 %left{n}, %right{n}',
            f'  %overlap{n} = and i1 %nonempty{n}, %intersect{n}']
        bad.append(f'%overlap{n}')
    acc = bad[0]
    for i, value in enumerate(bad[1:]):
        lines += [f'  %refuse{i} = or i1 {acc}, {value}']
        acc = f'%refuse{i}'
    lines += [f'  br i1 {acc}, label %invalid, label %accepted', 'invalid:',
        '  ret i32 4294967295', 'accepted:']
    for i in range(3):
        lines += [f'  %bufptr{i} = insertvalue %hia.buffer poison, ptr %p{i}, 0',
            f'  %buf{i} = insertvalue %hia.buffer %bufptr{i}, i64 %n{i}, 1']
    lines += [f'  %result = call i32 @__hia_fn_{number}(%hia.buffer %buf0, %hia.buffer %buf1, %hia.buffer %buf2)',
        '  ret i32 %result', '}']
    return '\n'.join(lines)


def emit(source, compiler):
    sys.path.insert(0, str(compiler))
    from hepta.hia_agent_assembly import assemble_program
    from hepta import hia_program_llvm as original
    require(SHA((compiler / 'hepta/hia_program_llvm.py').read_bytes()) == LLVM_SOURCE,
        'original LLVM implementation differs')
    before = original._implementation_hash()
    verified = original._verified(assemble_program(source))
    document = verified.as_dict()
    functions = {fn['name']: fn for fn in document['functions']}
    require('f0' in functions and [p['type'] for p in functions['f0']['params']] ==
        ['readbuf', 'mutbuf', 'mutbuf'] and functions['f0']['returns'] == ['u32'],
        'borrowed profile requires exactly f0(readbuf,mutbuf,mutbuf)->u32')
    require(set(document.get('exports', ['f0'])) == {'f0'}, 'borrowed profile exports must be exactly f0')

    class AppleBorrowedEmitter(original._Emitter):
        def wrapper(self, fn, number):
            if fn['name'] != 'f0':
                return ''
            self.exports.append('f0')
            return wrapper(number)

    emitter = AppleBorrowedEmitter(document, TARGET, {'f0'}, layout='canonical')
    text = emitter.render()
    require(text.isascii() and len(text.encode()) <= original.MAX_LLVM_BYTES, 'original LLVM text bound exceeded')
    require(emitter.exports == ['f0'] and 'llvm.x86.' not in text, 'unexpected target/export')
    require(original._implementation_hash() == before, 'original implementation changed during emission')
    # The existing public target gate must still refuse Apple, irrespective of
    # whether the separate borrowed profile above can emit this program.
    try:
        original.emit_program_llvm(verified, target=TARGET)
    except original.HIAProgramLLVMRejected as error:
        require(str(error) == 'E_HIA_PROGRAM_LLVM: unsupported 64-bit native target',
            'old target refusal changed')
    else:
        raise ValueError('old Linux/scalar admission was unexpectedly widened')
    return text.encode(), {'schema': 'hepta.hia.apple-borrowed-ir.v1', 'profile': PROFILE,
        'abi': ABI, 'target': TARGET, 'source_sha256': SHA(source),
        'verified_program_sha256': verified.sha256,
        'verified_input_sha256': verified.input_sha256,
        'original_implementation_sha256': before, 'old_target_gate_unchanged': True,
        'wrapper_sha256': SHA(wrapper(emitter.indices['f0']).encode()),
        'exports': ['f0'], 'original_verifier_reexecuted': True,
        'native_execution_qualified': False, 'compiler_refinement_proved': False,
        'full_selfhost_darwin_qualified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hepta', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('sources', nargs='+', type=Path)
    args = parser.parse_args()
    compiler = args.hepta.resolve(strict=True)
    git = lambda *a: subprocess.check_output(['git', '-C', str(compiler), *a])
    require(git('rev-parse', 'HEAD').decode().strip() == COMPILER, 'compiler commit differs')
    require(git('status', '--porcelain=v1', '--untracked-files=no') == b'', 'compiler tracked source is dirty')
    compiler_tree = git('rev-parse', 'HEAD^{tree}').decode().strip()
    args.output.mkdir(parents=True, exist_ok=False)
    rows = []
    for path in args.sources:
        source = path.read_bytes()
        ir, receipt = emit(source, compiler)
        name = path.stem
        require(name.replace('_', '').isalnum(), 'unsafe source basename')
        (args.output / (name + '.hepta')).write_bytes(source)
        (args.output / (name + '.ll')).write_bytes(ir)
        receipt.update(source_name=name + '.hepta', llvm_name=name + '.ll',
            llvm_bytes=len(ir), llvm_sha256=SHA(ir), compiler_commit=COMPILER,
            compiler_tree=compiler_tree, emitter_sha256=SHA(Path(__file__).read_bytes()))
        (args.output / (name + '.emission.json')).write_bytes(ENC(receipt))
        require(path.read_bytes() == source, 'source changed during emission')
        rows.append(receipt)
    require(git('status', '--porcelain=v1', '--untracked-files=no') == b'', 'compiler tracked source changed')
    report = {'schema': 'hepta.hia.apple-borrowed-ir-batch.v1', 'status': 'VERIFIED_IR_EMITTED',
        'native_execution_qualified': False, 'components': rows}
    (args.output / 'EMISSION.json').write_bytes(ENC(report))
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
