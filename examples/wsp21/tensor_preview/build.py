"""Direct Core-v8 object emission plus an explicit linker, rebuilt twice."""

from hashlib import sha256
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

from .author import document

ROOT = Path(__file__).resolve().parent
COMPILER = '4eb5d1242f49745f5bceb2134e2db5f189952478'
NAME = 'w21_f32_swap'
PAGE = 1 << 20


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
    source = render_assembly(document(toolchain)).encode()
    path = ROOT / 'w21_f32.hepta'
    if path.exists() and path.read_bytes() != source:
        raise ValueError('checked-in HIA differs from its authoring regeneration')
    path.write_bytes(source)
    target = ROOT / 'target'
    target.mkdir(exist_ok=True)
    repetitions = []
    with tempfile.TemporaryDirectory(prefix='f32-build-', dir=target) as temporary:
        for index in range(2):
            folder = Path(temporary) / str(index)
            folder.mkdir()
            obj, shared = folder / 'f32.o', folder / 'f32.so'
            meta = build_program_machine(assemble_program(source), obj, kind='object',
                                         foreign_buffer_exports=((NAME, PAGE),))
            if (not meta['claims']['direct_machine_code'] or meta['claims']['fallback_used']
                    or digest(obj) != meta['artifact_sha256']):
                raise RuntimeError('not verified direct HIA machine-code emission')
            subprocess.run(['cc', '-shared', '-Wl,-z,relro,-z,now', '-o', str(shared), str(obj)], check=True)
            repetitions.append({'object_sha256': digest(obj), 'shared_sha256': digest(shared),
                                'machine_text_sha256': meta['machine_text_sha256']})
        if repetitions[0] != repetitions[1]:
            raise RuntimeError('two independent native rebuilds differ')
        record = {'schema': 'hepta.wsp21.f32.build.v1', 'compiler_commit': COMPILER,
                  'source_sha256': sha256(source).hexdigest(), **repetitions[0],
                  'claims': meta['claims'], 'exports': [NAME], 'maximum_borrowed_extent': PAGE,
                  'independent_builds': repetitions, 'rebuilds_bit_identical': True,
                  'shared_link': {'external_linker_used': True,
                                  'command': ['cc', '-shared', '-Wl,-z,relro,-z,now', '-o', 'f32.so', 'f32.o']},
                  'author_sha256': digest(ROOT / 'author.py'),
                  'kernel_author_sha256': digest(ROOT / 'kernel.author'),
                  'profile_sha256': digest(ROOT / 'PROFILE.json'),
                  'machine': platform.machine(), 'python': platform.python_version()}
        obj.replace(target / 'f32.o')
        shared.replace(target / 'f32.so')
    (target / 'build.json').write_text(json.dumps(record, indent=2) + '\n')
    print(json.dumps(record, indent=2))


if __name__ == '__main__':
    build(sys.argv[1])
