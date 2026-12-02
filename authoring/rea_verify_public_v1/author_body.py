"""Reproduce the closed native REA mechanical byte transport as HIA source.

GNU tools produce only an independently inspectable encoding reference. The
runtime image is obtained later by compiling and executing this emitted HIA.
No reference image is executed or copied into the native build product.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROLES = ('create', 'step', 'result', 'state', 'destroy', 'start', 'poll', 'cancel',
         'edit_begin', 'edit_commit', 'value_destroy')
PREFIX = 'rea_verify_body_'
SOURCE = 'scripts/rea_verify_body_engine.S'
SUPPORT = 'authoring/public_publication_v1/source_support.py'
CODEC = 'native/binary_codec.hepta'
CODEC_META = 'native/binary_codec_composition.json'
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
IDENTITY = lambda raw: dict(bytes=len(raw), sha256=SHA(raw))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def reference(source: Path, folder: Path):
    commands = [
        ['as', '--64', str(source), '-o', str(folder / 'reference.o')],
        ['ld', '-nostdlib', '-Ttext=0', '--entry=' + PREFIX + 'create',
         '-o', str(folder / 'reference.elf'), str(folder / 'reference.o')],
        ['objcopy', '-O', 'binary', '--only-section=.text', str(folder / 'reference.elf'), str(folder / 'reference.bin')],
        ['nm', '-n', '--defined-only', str(folder / 'reference.elf')],
    ]
    records = []
    for index, command in enumerate(commands):
        process = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (folder / (str(index) + '.stdout')).write_bytes(process.stdout)
        (folder / (str(index) + '.stderr')).write_bytes(process.stderr)
        require(process.returncode == 0 and not process.stderr, 'encoding reference command failed: ' + command[0])
        records.append(dict(tool=command[0], returncode=process.returncode,
                            stdout=IDENTITY(process.stdout), stderr=IDENTITY(process.stderr)))
    elf = (folder / 'reference.elf').read_bytes()
    require(elf[:6] == b'\x7fELF\x02\x01', 'reference is not a little-endian ELF64')
    header = struct.unpack_from('<16sHHIQQQIHHHHHH', elf)
    shoff, shentsize, shnum = header[6], header[11], header[12]
    require(shentsize == 64 and shoff + shnum * shentsize <= len(elf), 'reference ELF section table differs')
    relocations = []
    for index in range(shnum):
        section = struct.unpack_from('<IIQQQQIIQQ', elf, shoff + index * shentsize)
        if section[1] in (4, 9) and section[5]:
            relocations.append(index)
    require(not relocations, 'reference contains unresolved relocations')
    symbols = {}
    for line in (folder / '3.stdout').read_text().splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2].startswith(PREFIX):
            symbols[fields[2]] = int(fields[0], 16)
    require(set(symbols) == {PREFIX + role for role in ROLES}, 'mechanical export roster differs')
    flat = (folder / 'reference.bin').read_bytes()
    entries = [symbols[PREFIX + role] for role in ROLES]
    require(entries == sorted(set(entries)) and entries[0] == 0
            and all(0 <= value < len(flat) for value in entries), 'mechanical export offsets differ')
    return flat, dict(source=SOURCE, source_sha256=SHA(source.read_bytes()),
                      source_bytes=source.stat().st_size, flat_bytes=len(flat), flat_sha256=SHA(flat),
                      exports=symbols, elf_relocation_sections=[], reference_executed=False)


def author(root: Path, hepta: Path, output: Path):
    captured = {name: (root / name).read_bytes() for name in
                (SOURCE, SUPPORT, CODEC, CODEC_META, 'authoring/rea_verify_public_v1/author_body.py')}
    with tempfile.TemporaryDirectory(prefix='rea-body-encoding-') as temporary:
        flat, mechanical = reference(root / SOURCE, Path(temporary))
    sys.path.insert(0, str(root / 'authoring/public_publication_v1'))
    from source_support import tools, compile_new, WORD, ENCODE
    api = tools(hepta)
    codec_meta = json.loads(captured[CODEC_META])
    require(codec_meta['composed_source_sha256'] == SHA(captured[CODEC]), 'fixed codec source differs')
    entries = [mechanical['exports'][PREFIX + role] for role in ROLES]
    header = 128
    total = header + len(flat)
    lines = [
        'def entry(s: readbuf, o: mutbuf, w: mutbuf) -> u32:',
        '    if length(s) != 24:', '        return INVALID',
        '    if load(s, 0) != REQUEST or load(s, 8) != 1 or load(s, 16) != 0:',
        '        return INVALID',
        '    if length(o) < TOTAL:', '        return CAPACITY',
        '    put(o, 0, RESPONSE)', '    put(o, 8, 1)',
        '    put(o, 16, HEADER)', '    put(o, 24, FLAT)',
    ]
    for index, entry in enumerate(entries):
        lines.append('    put(o, ' + str(32 + index * 8) + ', ' + str(entry) + ')')
    lines.append('    put(o, 120, 0)')
    cells = [(offset, int.from_bytes(flat[offset:offset + 8], 'little'), min(8, len(flat) - offset))
             for offset in range(0, len(flat), 8)]
    groups = [cells[offset:offset + 48] for offset in range(0, len(cells), 48)]
    lines += ['    emit_' + str(index) + '(o)' for index in range(len(groups))]
    lines.append('    return TOTAL')
    for index, group in enumerate(groups):
        lines += ['', 'def emit_' + str(index) + '(o: mutbuf) -> u64:']
        for offset, value, width in group:
            if width == 8:
                lines.append('    put(o, ' + str(header + offset) + ', ' + str(value) + ')')
            else:
                for byte in range(width):
                    lines.append('    store(o, ' + str(header + offset + byte) + ', ' + str((value >> (byte * 8)) & 255) + ')')
        lines.append('    return 0')
    pseudo = '\n'.join(lines) + '\n'
    constants = dict(INVALID=0xffffffff, CAPACITY=0xfffffffe, REQUEST=WORD('HRVBPQ01'),
                     RESPONSE=WORD('HRVBPK01'), HEADER=header, FLAT=len(flat), TOTAL=total)
    hia, aliases, proof = compile_new(api, captured[CODEC], {'load': 'f13', 'put': 'f22'},
                                      pseudo, constants, 'rea_verify_body_packer')
    proof.update(schema='hepta.runtime.rea-verify-body-emitter-recovery.v1',
                 owner='rea_verify_body_packer', aliases=aliases, constants=constants,
                 mechanical=mechanical, roles=list(ROLES), entries=entries,
                 source_before={name: IDENTITY(raw) for name, raw in captured.items()},
                 generated_pseudo=IDENTITY(pseudo.encode()), header_bytes=header,
                 native_executed=False, reference_executed=False,
                 runtime_hia_semantic_entries=True, mechanical_only=True,
                 runtime_python_required=False, runtime_libc_required=False,
                 original_public_qualified=False, public_async_qualified=False)
    for name, raw in captured.items():
        require((root / name).read_bytes() == raw, 'source changed during authoring: ' + name)
    products = {'native/rea_verify_body_packer.hepta': hia,
                'native/rea_verify_body_packer_composition.json': ENCODE(proof)}
    for name, content in products.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    return dict(schema='hepta.runtime.rea-verify-body-author-result.v1',
                products={name: IDENTITY(raw) for name, raw in products.items()},
                mechanical=mechanical, functions=proof['functions'], blocks=proof['blocks'],
                operations=proof['operations'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--source-root', required=True, type=Path)
    parser.add_argument('--hepta', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(author(args.source_root.resolve(), args.hepta.resolve(), args.output.resolve()), sort_keys=True))
