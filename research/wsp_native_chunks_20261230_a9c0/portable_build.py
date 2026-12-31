"""Rebuild the two pinned HIA chunk ELFs without executing either artifact.

Requires the recorded Hepta compiler sources and Linux x86-64 GNU ld.  All paths
are explicit CLI arguments; existing build directories are never overwritten.
"""
import argparse
import hashlib
import importlib
import json
from pathlib import Path
import sys
import time

BACKEND_SHA = 'b657c65daaf6932af8847853e0952514b5ea973421d827917ef54504b2f52e98'
HELPER_SHA = '5272138b666396a22d839532ab8ca8315b490cecbb6c59920e29efd6e9687285'
COMPILER_PINS = {
    'hia_agent_assembly': '2c7c2a62ec3a118f7118bc586adc6dd53ce38c9a51f7997548a0f887c9b6f2a7',
    'hia_program_native': '6af8724c9127b1357ec1d3906f5d5e0a732736fb8f5361b0237c82612dfc592c',
}
SPECS = {
    'f64': ('build_v1', '560f34f4e4d82612c13eaa1ce72b9bc2508456cb0ae56c539e735b81f985c3bc',
            '2b49a6eea2d61cd31bd182970d267af12bdc0979641b51ac34f2a4e7e99a641a'),
    'f32': ('build_f32_v2', '9519550fd2a9b5a31f697a95c081a4a0fb5b9ac64c7f68dc890783db73231920',
            'dac003e48fabbb9baadf8b779c57036a0f430ba6870e5f8712c98867e016f435'),
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def save(path, value):
    raw = value if isinstance(value, bytes) else (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
    with path.open('xb') as target:
        target.write(raw)


def main(args):
    sys.dont_write_bytecode = True
    source = Path(args.source_root).resolve()
    compiler = Path(args.compiler_root).resolve()
    output = Path(args.output_root).resolve()
    output.mkdir(parents=True, exist_ok=True)
    if sha((source / 'runtime_identity.py').read_bytes()) != HELPER_SHA:
        raise ValueError('runtime identity helper differs from recorded source')
    sys.path.insert(0, str(source))
    identity = importlib.import_module('runtime_identity')
    if Path(identity.__file__).resolve() != source / 'runtime_identity.py':
        raise ValueError('runtime identity helper import came from another source root')
    _, runtime = identity.load_qualified_runtime(compiler)
    sys.path.insert(0, str(compiler))
    modules = {}
    for name, expected in COMPILER_PINS.items():
        path = compiler / 'hepta' / (name + '.py')
        if sha(path.read_bytes()) != expected:
            raise ValueError('compiler source differs: ' + name)
        module = importlib.import_module('hepta.' + name)
        if Path(module.__file__).resolve() != path or sha(path.read_bytes()) != expected:
            raise ValueError('actual compiler import identity differs: ' + name)
        modules[name] = module
    reports = []
    for kind in (['f64', 'f32'] if args.format == 'both' else [args.format]):
        directory, expected_source, expected_elf = SPECS[kind]
        entry = 'wsp_' + kind + '_replace_chunk_v1'
        target = output / directory
        target.mkdir(exist_ok=False)
        result = {'status': 'FAILED', 'artifact_native_calls': 0, 'model_calls': 0,
                  'compiler_root': str(compiler), 'source_root': str(source),
                  'runtime_identity': runtime, 'compiler_pins': COMPILER_PINS}
        begun = time.monotonic()
        try:
            raw = (source / (entry + '.hepta')).read_bytes()
            if sha(raw) != expected_source:
                raise ValueError('HIA source differs from recorded identity')
            save(target / (entry + '.hepta'), raw)
            core = modules['hia_agent_assembly'].assemble_program(raw)
            save(target / 'core.json', core.as_dict())
            backend = modules['hia_program_native']
            image = backend.emit_program_machine(core, foreign_buffer_exports=((entry, 65536),))
            if image.implementation_sha256 != BACKEND_SHA:
                raise ValueError('backend implementation differs from recorded identity')
            save(target / (entry + '.o'), image.object_bytes)
            elf = target / (entry + '.so')
            receipt = backend.compile_program_machine(image, program=core, output=elf,
                                                       linker=args.linker, timeout_seconds=30)
            save(target / 'build_receipt.json', receipt)
            if sha(elf.read_bytes()) != expected_elf or receipt['exports'] != [entry]:
                raise ValueError('compiled ELF or exported entry differs from recorded identity')
            result.update(status='BUILT_HASH_MATCH_NOT_EXECUTED', source_sha256=sha(raw),
                          elf_sha256=expected_elf, core_sha256=core.sha256,
                          object_sha256=sha(image.object_bytes), backend_sha256=image.implementation_sha256,
                          function_frames=receipt['function_frames'])
        except BaseException as error:
            result['error'] = {'type': type(error).__name__, 'message': str(error)}
            raise
        finally:
            result['wall_seconds'] = time.monotonic() - begun
            save(target / 'PORTABLE_BUILD_RESULT.json', result)
            reports.append(result)
    print(json.dumps(reports, sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--compiler-root', required=True)
    parser.add_argument('--source-root', default=str(Path(__file__).resolve().parent))
    parser.add_argument('--output-root', required=True)
    parser.add_argument('--format', choices=['f64', 'f32', 'both'], default='both')
    parser.add_argument('--linker', default='ld')
    main(parser.parse_args())
