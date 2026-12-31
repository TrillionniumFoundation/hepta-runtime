"""Newly numbered v2 regression after temporary filesystem loss.

The wrappers, helper manifest, HIA sources and rebuilt ELF hashes match the
earlier recorded identities. This run does not recreate missing old receipts.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import shutil
import struct
import sys
import time

sys.dont_write_bytecode = True
import native_chunks
import native_f32_chunks
import runtime_identity

ROOT = Path(__file__).resolve().parent
COMPILER = Path('/workspace/scratch/131612d1dcfb/language')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def save(path, value):
    raw = value if isinstance(value, bytes) else (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
    with path.open('xb') as target:
        target.write(raw)


def refuse(call, kind, fragment):
    try:
        call()
    except kind as error:
        assert fragment in str(error), str(error)
        return {'type': type(error).__name__, 'message': str(error), 'native_calls': 0}
    raise AssertionError('expected refusal: ' + fragment)


def fixture(root, manifest):
    for row in manifest['modules']:
        path = root / row['relative_path']
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(COMPILER / row['relative_path'], path)


def main():
    out = ROOT / 'regression_recovery_v2_r1'
    out.mkdir(exist_ok=False)
    fixtures = out / 'dependency_fixtures'
    fixtures.mkdir()
    manifest = json.loads((ROOT / runtime_identity.MANIFEST_NAME).read_bytes())
    prior_pins = {
        'native_chunks.py': 'a7014cc3576eb19865a8d779137a855da4ee7d0105df13e57dd254df7590c102',
        'native_f32_chunks.py': '2592f6b7be87bc57ee28985d52c26d4cc44eb7a366300a5c19e6b3693efc4b61',
        'runtime_identity.py': '5272138b666396a22d839532ab8ca8315b490cecbb6c59920e29efd6e9687285',
        'RUNTIME_DEPENDENCIES.v2.json': 'e036c6a863ba6a389b33412e18e8a9868619d7403686c34ec46091fbb7fc0586',
        'wsp_f64_replace_chunk_v1.hepta': '560f34f4e4d82612c13eaa1ce72b9bc2508456cb0ae56c539e735b81f985c3bc',
        'wsp_f32_replace_chunk_v1.hepta': '9519550fd2a9b5a31f697a95c081a4a0fb5b9ac64c7f68dc890783db73231920',
        'build_v1/wsp_f64_replace_chunk_v1.so': '2b49a6eea2d61cd31bd182970d267af12bdc0979641b51ac34f2a4e7e99a641a',
        'build_f32_v2/wsp_f32_replace_chunk_v1.so': 'dac003e48fabbb9baadf8b779c57036a0f430ba6870e5f8712c98867e016f435',
    }
    assert all(sha((ROOT / name).read_bytes()) == h for name, h in prior_pins.items())
    protocol = {'schema': 'hepta.wsp.native-v2-recovery-regression.protocol.v1',
                'run_id': 'regression_recovery_v2_r1', 'identities': prior_pins,
                'driver_sha256': sha(Path(__file__).read_bytes()),
                'native_calls_planned': 12, 'model_calls': 0, 'model_data': False,
                'core_168_case_qualification_rerun': False, 'production_publications': 0,
                'cases_per_format': ['unopened_empty_refuse', 'unopened_nonempty_refuse',
                                     'four_changed_dependencies_refuse_before_native',
                                     'open_empty_one_native_call', 'two_chunk_output_exact',
                                     'second_chunk_stale_old_word_refuse', 'post_refusal_recovery',
                                     'closed_empty_refuse', 'closed_nonempty_refuse',
                                     'cached_import_from_different_root_refuse'],
                'additional_case': 'changed_manifest_refuse',
                'nonempty_words': {'f64': 8201, 'f32': 16393},
                'data_formula': 'source = 0.25 repeated; replacement[i] = ((i % 29)-14)/16',
                'history': 'Original raw result files were lost at environment reset; this is a new execution.'}
    save(out / 'PROTOCOL.json', protocol)
    result = {'status': 'STARTED', 'run_id': protocol['run_id'], 'native_calls': 0,
              'protocol_sha256': sha((out / 'PROTOCOL.json').read_bytes()),
              'model_calls': 0, 'production_publications': 0,
              'core_168_case_qualification_rerun': False, 'formats': {}}
    started = time.monotonic()
    try:
        for name, module, cls, width, packing in [
                ('f64', native_chunks, native_chunks.NativeF64Chunks, 8, '<d'),
                ('f32', native_f32_chunks, native_f32_chunks.NativeF32Chunks, 4, '<f')]:
            row = {'before_open': [], 'dependency_changes': [], 'receipts': []}
            result['formats'][name] = row
            unopened = cls(compiler_root='/not/a/compiler', elf_path='/not/an/elf')
            for raw in [b'', bytes(width)]:
                row['before_open'].append(refuse(lambda: unopened.replace_tensor(raw, raw, raw),
                                                  RuntimeError, 'context is not open'))
            assert unopened.receipts == [] and unopened._loader is None
            for index, dep in enumerate(manifest['modules']):
                root = fixtures / (name + '_changed_' + str(index))
                fixture(root, manifest)
                path = root / dep['relative_path']
                path.write_bytes(path.read_bytes() + b'\n# changed identity for recovery regression\n')
                instance = cls(compiler_root=root)
                failure = refuse(instance.__enter__, runtime_identity.RuntimeIdentityError,
                                 'pre-import source differs from qualified identity: ' + dep['module'])
                assert instance._loader is None and instance.receipts == []
                row['dependency_changes'].append({'module': dep['module'], 'refusal': failure,
                                                   'changed_sha256': sha(path.read_bytes())})
            with cls() as native:
                row['receipts'] = native.receipts
                empty = native.replace_tensor(b'', b'', b'')
                assert empty == b'' and len(native.receipts) == 1
                receipt = native.receipts[0]
                assert receipt['native_call'] and receipt['word_count'] == 0
                assert receipt['abi_status'] == 0 and receipt['core_status'] == 1
                assert receipt['full_owner_checks_passed']
                row['open_empty'] = {'native_calls': 1, 'receipt_index': 0, 'returned_hex': empty.hex()}
                row['runtime_identity'] = native.runtime_identity
                count = 65536 // width + 9
                source = struct.pack(packing, 0.25) * count
                replacement = b''.join(struct.pack(packing, (i % 29 - 14) / 16) for i in range(count))
                source_sha = sha(source)
                actual = native.replace_tensor(source, source, replacement)
                assert actual == replacement and sha(source) == source_sha and len(native.receipts) == 3
                save(out / (name + '_multiblock_actual.bin'), actual)
                row['multiblock'] = {'words': count, 'bytes': len(actual), 'native_calls': 2,
                                     'source_sha256': source_sha, 'replacement_sha256': sha(replacement),
                                     'actual_sha256': sha(actual), 'exact_equal': True, 'source_unchanged': True}
                expected = source[:-width] + struct.pack(packing, 0.5)
                returned_complete = False
                try:
                    native.replace_tensor(source, expected, replacement)
                    returned_complete = True
                except module.NativeRefusal as error:
                    assert error.receipt['abi_status'] == 0 and error.receipt['core_status'] == 4
                    assert error.receipt['start_word'] == 65536 // width
                    row['late_refusal'] = {'native_calls': 2, 'returned_complete_tensor': False,
                                           'refused_receipt_index': len(native.receipts) - 1}
                assert not returned_complete and len(native.receipts) == 5 and sha(source) == source_sha
                recovered = native.replace_tensor(bytes(width), bytes(width), struct.pack(packing, 2.0))
                assert recovered == struct.pack(packing, 2.0) and len(native.receipts) == 6
                row['post_refusal_recovery'] = {'native_calls': 1, 'actual_sha256': sha(recovered)}
            row['after_close'] = []
            for raw in [b'', bytes(width)]:
                row['after_close'].append(refuse(lambda: native.replace_tensor(raw, raw, raw),
                                                 RuntimeError, 'context is not open'))
            root = fixtures / (name + '_same_bytes_other_root')
            fixture(root, manifest)
            wrong_origin = cls(compiler_root=root)
            row['cached_import_origin'] = refuse(wrong_origin.__enter__, runtime_identity.RuntimeIdentityError,
                                                 'imported source path differs from qualified compiler root')
            assert wrong_origin._loader is None and wrong_origin.receipts == []

        root = fixtures / 'changed_manifest'
        root.mkdir()
        shutil.copyfile(ROOT / 'runtime_identity.py', root / 'runtime_identity.py')
        (root / runtime_identity.MANIFEST_NAME).write_bytes((ROOT / runtime_identity.MANIFEST_NAME).read_bytes() + b'\n')
        spec = importlib.util.spec_from_file_location('recovery_changed_manifest_fixture', root / 'runtime_identity.py')
        altered = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(altered)
        result['changed_manifest'] = refuse(lambda: altered.load_qualified_runtime(COMPILER), altered.RuntimeIdentityError,
                                              'runtime dependency manifest differs from qualified identity')
        assert all(sha((ROOT / name).read_bytes()) == h for name, h in prior_pins.items())
        assert sum(len(row['receipts']) for row in result['formats'].values()) == protocol['native_calls_planned']
        result.update(status='PASS', identities_unchanged=True, original_source_and_elf_hashes_match=True)
    except BaseException as error:
        result.update(status='FAILED_RETAINED', error={'type': type(error).__name__, 'message': str(error)})
        raise
    finally:
        result['native_calls'] = sum(len(row['receipts']) for row in result['formats'].values())
        result['wall_seconds'] = time.monotonic() - started
        result['environment'] = {'python': sys.version, 'executable': sys.executable,
                                 'platform': platform.platform(), 'byteorder': sys.byteorder}
        save(out / 'RESULT.json', result)
        print(json.dumps({k: v for k, v in result.items() if k != 'formats'}, sort_keys=True))
if __name__ == '__main__':
    main()
