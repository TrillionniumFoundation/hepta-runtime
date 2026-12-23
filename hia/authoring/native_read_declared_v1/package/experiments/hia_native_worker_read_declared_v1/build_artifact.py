"""Source-bound current artifact role built with retained development B3.

The original HIA policy, packer, stream digest and fixed syscall adapter are
kept complete. This component grants no cold, installed Worker, provider or
recovery authority and does not fabricate the original cold build manifest.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
import ast
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import time
import traceback
import types
import unittest
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
from experiments.hia_native_worker_read_declared_v1 import current_profile as current
from experiments.hia_native_worker_read_declared_v1.artifact_host_build import author_template
from experiments.hia_native_worker_read_recovery_v1.build_store import NativeStages, save
from experiments.hia_native_worker_read_recovery_v1.compile_programs import B3_BYTES, B3_SHA256, B3_SOURCE, B3_SOURCE_PIN
ROOT = _package_context.current().core_root
HERE = Path(__file__).resolve().parent
PROFILE = 'declared-native-read-artifact-development-v1'
MAGIC = int.from_bytes(b'HIAPUB01', 'little')
OPERATIONS = ('publish', 'verify', 'withdraw', 'store-put', 'store-get', 'store-hash')
HIA = tuple(('examples/hia_bootstrap/' + name + '.hepta' for name in ('artifact_publication_policy', 'artifact_publication_packer', 'sha256_stream')))
GENERATOR = 'tools/generate_hia_artifact_publication.py'
ADAPTER = 'tools/hia_artifact_publication_syscalls.S'
CONTROL = 'tests/test_hia_artifact_publication_native.py'
STORE_CONTROL = 'tests/test_hia_agent_artifact_store_native.py'
KERNEL_TESTS = ('test_copied_empty_PATH_link_verify_withdraw_and_kernel_object', 'test_post_link_actual_open_IO_failure_withdraws_own_link', 'test_post_link_competitor_replacement_is_never_withdrawn', 'test_post_link_in_place_corruption_withdraws_only_own_link', 'test_real_syscall_EINTR_retry_and_no_child_or_dynamic_runtime', 'test_receipt_write_failure_keeps_verified_link_without_success_claim', 'test_refuses_missing_extra_changed_bytes_same_path_and_existing_entries', 'test_regular_to_FIFO_race_is_nonblocking_and_refused', 'test_streaming_exceeds_fixed_chunk_and_old_one_shot_limit', 'test_symlink_fifo_and_independent_equal_byte_inode_are_not_identity')
STORE_KERNEL_TESTS = ('test_actual_directory_fsync_failure_leaves_no_success_and_preserves_possible_content', 'test_actual_empty_binary_and_multichunk_put_get_dedup_private_file', 'test_actual_file_fsync_failure_no_content_or_success_receipt', 'test_corrupt_existing_file_and_different_digest_refuse_without_replacing', 'test_quota_is_original_64MiB_and_never_applied_to_generic_publisher', 'test_real_file_and_directory_fsync_and_post_fsync_receipt_boundary', 'test_real_post_link_competitor_inode_is_never_deleted', 'test_real_post_link_corruption_withdraws_only_own_content_inode', 'test_symlink_FIFO_root_permissions_and_path_traversal_refuse')
FAMILIES = {'publication': (CONTROL, 'ArtifactPublicationKernelTests', KERNEL_TESTS), 'store': (STORE_CONTROL, 'AgentArtifactStoreKernelTests', STORE_KERNEL_TESTS)}
DRIVERS = (*('experiments/hia_native_worker_read_declared_v1/' + name for name in ('__init__.py', 'build_artifact.py', 'artifact_host_build.py', 'current_profile.py', 'CURRENT_CORE_PINS.json')), *('experiments/hia_native_worker_read_recovery_v1/' + name for name in ('__init__.py', 'build_store.py', 'compile_programs.py', 'current_author.py')), 'experiments/hia_native_worker_release_recovery_v1/__init__.py', 'experiments/hia_native_worker_release_recovery_v1/source_admission.py')
require, canonical = (current.require, current.canonical)

def packed_relation(prefix, holes, policy, stream_digest):
    require(type(prefix) is bytes and 176 < len(prefix) < 1 << 20 and (prefix[:7] == b'\x7fELF\x02\x01\x01') and (struct.unpack_from('<HHI', prefix, 16) == (2, 62, 1)) and (type(holes) is dict) and (set(holes) == {'policy_initial_hole', 'policy_hole', 'sha_hole'}) and (len(set(holes.values())) == 3) and all((type(at) is int and 177 <= at <= len(prefix) - 4 and (prefix[at - 1:at] == b'\xe8') and (prefix[at:at + 4] == bytes(4)) for at in holes.values())), 'original artifact adapter layout differs')
    require(all((type(raw) is bytes and 0 < len(raw) <= 1 << 20 for raw in (policy, stream_digest))), 'complete artifact components required')
    frame = struct.pack('<3Q', MAGIC, len(policy), len(stream_digest)) + policy + stream_digest
    total = len(prefix) + len(policy) + len(stream_digest)
    require(len(frame) <= 1 << 20 and total <= 1 << 20, 'original artifact packer capacity exceeded')
    image = bytearray(prefix)
    struct.pack_into('<2Q', image, 96, total, total)
    for name, at in holes.items():
        target = len(prefix) + (len(policy) if name == 'sha_hole' else 0)
        struct.pack_into('<i', image, at, target - at - 4)
    image.extend(policy)
    image.extend(stream_digest)
    return (frame, bytes(image))

def kernel_inventory(raw, family='publication'):
    require(type(family) is str and family in FAMILIES, 'closed artifact control family required')
    _path, class_name, tests = FAMILIES[family]
    tree = ast.parse(raw)
    classes = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == class_name]
    require(len(classes) == 1, 'original artifact kernel controls are absent or ambiguous')
    methods = {node.name: node for node in classes[0].body if isinstance(node, ast.FunctionDef)}
    require(tuple(sorted((name for name in methods if name.startswith('test_')))) == tests, 'original artifact kernel test inventory differs')
    return {name: admission.pin(ast.dump(methods[name], include_attributes=False).encode()) for name in sorted(methods) if name not in ('setUpClass', 'tearDownClass')}

def kernel_controls(executable, raw, output, family='publication'):
    """Keep every original method; change only the explicit development image fixture."""
    output.mkdir(mode=448)
    identities = kernel_inventory(raw, family)
    path, class_name, tests = FAMILIES[family]
    module = types.ModuleType('_current_original_artifact_kernel_controls')
    module.__file__ = str(_package_context.mapped_input(ROOT, path))
    exec(compile(raw, module.__file__, 'exec'), module.__dict__)
    original = getattr(module, class_name)

    class DevelopmentArtifactKernel(original):

        @classmethod
        def setUpClass(cls):
            cls.temporary = tempfile.TemporaryDirectory(prefix='hia-current-artifact-kernel-')
            cls.folder = Path(cls.temporary.name)
            cls.app = executable
            cls.serial = 0

        @classmethod
        def tearDownClass(cls):
            cls.temporary.cleanup()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(DevelopmentArtifactKernel)
    require(suite.countTestCases() == len(tests), 'original artifact suite is incomplete')
    stream = io.StringIO()
    result = unittest.TextTestRunner(verbosity=2, stream=stream).run(suite)
    save(output / 'tests.stderr', stream.getvalue().encode())
    report = {'source': admission.pin(raw), 'original_methods': identities, 'family': family, 'original_tests': list(tests), 'tests_run': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped), 'expected_failures': len(result.expectedFailures), 'unexpected_successes': len(result.unexpectedSuccesses), 'fixture': 'source-built-retained-development-artifact', 'original_cold_builder_called': False, 'passed': False}
    report['passed'] = result.wasSuccessful() and result.testsRun == len(tests) and (not result.skipped) and (not result.expectedFailures) and (not result.unexpectedSuccesses)
    save(output / 'REPORT.json', canonical(report))
    require(report['passed'], 'original artifact kernel controls failed')
    return report

def retain_report(output, report, primary, errors):
    """Keep the primary build failure when final evidence retention also fails."""
    failures = list(errors)
    try:
        save(output / 'BUILD.json', canonical(report))
    except BaseException as exc:
        failures.append(('report-retention', exc))
    if failures:
        detail = '; '.join((stage + ': ' + repr(exc) for stage, exc in failures))
        if primary is not None:
            primary.add_note('Artifact component cleanup/source observations: ' + detail)
        else:
            raise admission.SourceRefused(detail) from failures[0][1]

def build(core_root, compiler, output):
    core_root, compiler, output = (Path(p).absolute() for p in (core_root, compiler, output))
    require(core_root == ROOT, 'artifact component requires its own current source tree')
    baseline, baseline_raw = current.load_manifest()
    before = current.capture_core(core_root, baseline)
    compiler_raw = admission.read_regular(compiler, max_bytes=B3_BYTES)
    require(admission.pin(compiler_raw) == {'bytes': B3_BYTES, 'sha256': B3_SHA256} and before[B3_SOURCE] == B3_SOURCE_PIN, 'retained B3 or current source differs')
    selected = {name: admission.capture(core_root, name, baseline['core_files'][name]) for name in (*HIA, GENERATOR, ADAPTER, CONTROL, STORE_CONTROL)}
    drivers = {name: admission.read_regular(_package_context.mapped_input(ROOT, name)) for name in DRIVERS}
    reader = admission.read_regular(Path(admission.__file__))
    output.mkdir(mode=448)
    directory = output / 'native-stages'
    directory.mkdir(mode=448)
    stages = NativeStages(compiler, compiler_raw, before['tools/hia_selfhost_child.py']['sha256'])
    report = {'schema': 'hepta.hia.declared-native-artifact-development-build.v1', 'profile': PROFILE, 'core': current.CORE, 'catalog': current.CATALOG, 'retained_B3': admission.pin(compiler_raw), 'fresh_cold_campaign': None, 'source_inputs': {n: admission.pin(b) for n, b in selected.items()}, 'driver_sources': {n: admission.pin(b) for n, b in drivers.items()}, 'passed': False, 'phase': 'source-relation', **{key: False for key in current.FALSE_BOUNDARIES}}
    started, primary = (time.monotonic(), None)
    retained = {}
    try:
        from tools.qualify_hia_selfhost_cli import inspect_executable
        prefix, holes, authored, author_report = author_template(output / 'host-author')
        require(authored['policy.hepta'] == selected[HIA[0]] and authored['packer.hepta'] == selected[HIA[1]], 'original artifact author no longer reproduces current HIA')
        report['host_build_owner'] = author_report
        report['adapter_template'] = {**admission.pin(prefix), 'holes': holes}
        report['phase'] = 'native-build'
        images = {}
        for name, source_name in zip(('policy', 'packer', 'stream-digest'), HIA):
            images[name], _ = stages.compile(directory, 'artifact-' + name, compiler, selected[source_name])
        packet, expected = packed_relation(prefix, holes, stages.images[images['policy']], stages.images[images['stream-digest']])
        packed, _ = stages.compile(directory, 'artifact-pack', images['packer'], packet, output_extension='.elf')
        require(stages.images[packed] == expected, 'full native artifact ELF relation differs')
        inspection = inspect_executable(expected)
        executable = output / 'hia-artifact'
        save(executable, expected, 320)
        retained[executable] = expected
        report.update(executable={'path': str(executable), **admission.pin(expected)}, inspection=inspection, operations=list(OPERATIONS), runtime_python_required=False, hosted_build_and_custody=True, original_cold_builder_called=False, original_method_asts={family: kernel_inventory(selected[path], family) for family, (path, _cls, _tests) in FAMILIES.items()})
        report['phase'] = 'original-kernel-controls'
        report['kernel_controls'] = {}
        for family, (path, _cls, _tests) in FAMILIES.items():
            report['kernel_controls'][family] = kernel_controls(executable, selected[path], output / ('original-kernel-' + family), family)
        report.update(passed=True, phase='completed')
    except BaseException as exc:
        primary = exc
        report['error'] = traceback.format_exc()
        raise
    finally:
        failures = []
        try:
            stages.recheck()
            require(current.capture_core(core_root, baseline) == before and current.load_manifest()[1] == baseline_raw, 'complete current artifact source domain changed')
            for path, raw in retained.items():
                require(admission.read_regular(path) == raw, 'artifact executable changed')
            require(all((admission.read_regular(_package_context.mapped_input(ROOT, n)) == raw for n, raw in drivers.items())) and admission.read_regular(Path(admission.__file__)) == reader, 'artifact component author changed')
            report['source_after'] = True
        except BaseException as exc:
            report['source_after'] = False
            failures.append(('source-recheck', exc))
        try:
            stages.close()
            report['mappings_closed'] = True
        except BaseException as exc:
            report['mappings_closed'] = False
            failures.append(('mapping-close', exc))
        report.update(native_calls=stages.calls, native_stage_attempts=stages.attempts, native_compile_or_pack_calls=len(stages.calls), complete_core_source_files=len(before), complete_core_snapshot=admission.pin(canonical(before)), elapsed_seconds=time.monotonic() - started, cleanup_errors=[{'stage': name, 'error': repr(exc)} for name, exc in failures])
        if failures:
            report['passed'] = False
        retain_report(output, report, primary, failures)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-source-root', required=True, type=Path)
    parser.add_argument('--compiler', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    report = build(args.core_source_root, args.compiler, args.output)
    print(json.dumps({'passed': report['passed'], 'native_calls': len(report['native_calls']), 'whole_worker_release_qualified': False}, sort_keys=True))
if __name__ == '__main__':
    main()
