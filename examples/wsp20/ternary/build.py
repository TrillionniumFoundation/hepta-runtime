"""Pin the R20 compiler and emit direct HIA machine code; no runtime interpreter."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
COMPILER = '4eb5d1242f49745f5bceb2134e2db5f189952478'
SOURCE = '26429033f6506fb12ccd3838e4821577bc3e7950a2c2b02084ba3d71cf1da986'
OBJECT = '394b9cd7cb18ce85638b2703e300ee0a715f430536ff2160134190f66c087be2'
MACHINE = '445e28e0920df4d2b9ee0840d7c97762cee87848382ed674a377c4ddd162cd5a'
NAMES = ('w20_ternary_eval', 'w20_ternary_select', 'w20_ternary_path', 'w20_ternary_swap')


def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def build(toolchain):
    toolchain = Path(toolchain).resolve(strict=True)
    actual = subprocess.check_output(['git', '-C', str(toolchain), 'rev-parse', 'HEAD'], text=True).strip()
    if actual != COMPILER:
        raise ValueError('compiler checkout identity mismatch')
    subprocess.run(['git', '-C', str(toolchain), 'diff', '--quiet', COMPILER, '--',
                    'hepta', 'tools', 'docs'], check=True)
    sys.path.insert(0, str(toolchain))
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    from hepta.hia_program_native import build_program_machine
    from author import document
    source = (ROOT / 'w20_ternary.hepta').read_bytes()
    if sha256(source).hexdigest() != SOURCE:
        raise ValueError('frozen HIA source identity mismatch')
    if render_assembly(document(toolchain)).encode() != source:
        raise ValueError('checked-in HIA does not match authoring source')
    target = ROOT / 'target'
    target.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target) as tmp:
        obj = Path(tmp) / 'ternary.o'
        meta = build_program_machine(assemble_program(source), obj, kind='object',
                                     foreign_buffer_exports=tuple((n, 1 << 20) for n in NAMES))
        if (not meta['claims']['direct_machine_code'] or meta['claims']['fallback_used']
                or digest(obj) != meta['artifact_sha256'] or digest(obj) != OBJECT
                or meta['machine_text_sha256'] != MACHINE):
            raise RuntimeError('not verified direct HIA emission')
        shared = Path(tmp) / 'ternary.so'
        subprocess.run(['cc', '-shared', '-Wl,-z,relro,-z,now', '-o', str(shared), str(obj)], check=True)
        record = {'schema': 'hepta.wsp20.ternary.build.v1', 'compiler_commit': COMPILER,
                  'source_sha256': sha256(source).hexdigest(), 'object_sha256': digest(obj),
                  'machine_text_sha256': meta['machine_text_sha256'], 'shared_sha256': digest(shared),
                  'claims': meta['claims'], 'exports': list(NAMES),
                  'shared_link': {'external_linker_used': True,
                                  'command': 'cc -shared -Wl,-z,relro,-z,now -o ternary.so ternary.o'},
                  'protocol_sha256': digest(ROOT / 'PROTOCOL.json'),
                  'author_sha256': digest(ROOT / 'author.py'),
                  'kernel_author_sha256': digest(ROOT / 'kernel.author')}
        obj.replace(target / 'ternary.o')
        shared.replace(target / 'ternary.so')
    (target / 'build.json').write_text(json.dumps(record, indent=2) + '\n')
    print(json.dumps(record, indent=2))


if __name__ == '__main__':
    build(sys.argv[1])
