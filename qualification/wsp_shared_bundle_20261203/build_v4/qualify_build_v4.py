"""One bounded offline implementation build; no actual checkpoint/graph request.

Synthetic unit tests do execute small native arithmetic/NN/DP/QR fixtures.
They are not described as zero computation or new model-quality evidence.
"""
from pathlib import Path
import ctypes
import hashlib
import json
import math
import os
import re
import resource
import signal
import subprocess
import sys
import time
import tomllib
import tarfile


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def cpu(kind):
    usage = resource.getrusage(kind)
    return usage.ru_utime + usage.ru_stime


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def children():
    result = set()
    for path in Path('/proc/self/task').glob('*/children'):
        result.update(int(value) for value in path.read_text().split())
    return sorted(result)


def reap_owned(timeout):
    """Used only after this fresh process established an initially empty child set."""
    deadline = time.monotonic() + timeout
    adopted = []
    while True:
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                pid = 0
            if not pid:
                break
            adopted.append({'pid': pid, 'wait_status': status})
        remaining = children()
        if not remaining or time.monotonic() >= deadline:
            return adopted, remaining
        for pid in remaining:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        time.sleep(0.01)



def admit_locked_registry(plan, result, source):
    """Copy only the checksum-verified immutable registry into a fresh private home."""
    dependency = plan['verified_dependency_recovery']
    dependency_root = Path(dependency['root'])
    raw = (dependency_root/'RESULT.json').read_bytes()
    assert sha(raw) == dependency['result_sha256']
    recovery = json.loads(raw)
    assert recovery['status'] == 'PASS_COMPLETE_LOCKED_ARCHIVES_AND_INDEX'
    assert recovery['cost']['within_fixed_budget'] is True
    assert recovery['cost']['whole_process_CPU_seconds'] == dependency['combined_cpu_seconds']
    assert recovery['cost']['main_wall_seconds'] == dependency['main_wall_seconds']
    assert recovery['Cargo_invocations'] == recovery['compile_or_test_invocations'] == recovery['model_NN_DP_QR_calls'] == 0
    assert not recovery['shared_registry_written'] and not recovery['network_retry']
    locked = tomllib.loads((source/'crates/weight-program-native/Cargo.lock').read_text())
    locked = {(p['name'], p['version']): p['checksum'] for p in locked['package'] if p.get('source')}
    packages = recovery['packages']
    assert len(packages) == len(locked) == 22
    assert {(p['name'], p['version']): p['checksum'] for p in packages} == locked
    assert all(p['status'] == 'VERIFIED' and p['sha256'] == p['checksum'] for p in packages)
    manifest_raw = (dependency_root/'BULK_MANIFEST.json').read_bytes()
    assert sha(manifest_raw) == dependency['bulk_manifest_sha256']
    snapshot = dependency_root/'registry_snapshot'
    files = {k.removeprefix('registry_snapshot/'): v for k, v in json.loads(manifest_raw).items() if k.startswith('registry_snapshot/')}
    assert len(files) == 45
    assert {str(p.relative_to(snapshot)) for p in snapshot.rglob('*') if p.is_file()} == set(files)
    home = Path(plan['environment']['CARGO_HOME'])
    assert str(home) == plan['owned_completed_prior_CARGO_HOME']
    assert home.is_dir() and not home.is_symlink()
    copied = 0
    for relative, pin in sorted(files.items()):
        original = snapshot/relative
        current = home/'registry'/relative
        assert not original.is_symlink() and not current.is_symlink()
        data = current.read_bytes()
        assert data == original.read_bytes()
        assert len(data) == pin['bytes'] and sha(data) == pin['sha256']
        copied += len(data)
    # Verify extracted compiler inputs against every regular tar member of each
    # already checksum-qualified official archive. Cargo's own generated
    # checksum/ok files are not fabricated, replaced or treated as source.
    member_count = member_bytes = 0
    verified_archives_not_extracted = []
    for package in packages:
        name = package['name']+'-'+package['version']
        matches = list((home/'registry/cache').glob('*/'+name+'.crate'))
        assert len(matches) == 1 and sha(matches[0].read_bytes()) == package['checksum']
        registry_id = matches[0].parent.name
        extracted = home/'registry/src'/registry_id/name
        # Target-conditional locked packages can legitimately remain archived.
        # Only a wholly absent directory is allowed; a present but incomplete
        # package still fails the exact member check below.
        assert not extracted.is_symlink()
        if not extracted.exists():
            verified_archives_not_extracted.append(name)
            continue
        assert extracted.is_dir()
        expected = set()
        with tarfile.open(matches[0], 'r:gz') as archive:
            for member in archive:
                parts = Path(member.name).parts
                assert parts and parts[0] == name and all(p not in ('.','..','') for p in parts)
                if member.isdir():
                    continue
                assert member.isfile(), 'unsupported archive source member'
                relative = Path(*parts[1:])
                path = extracted/relative
                assert not path.is_symlink()
                raw = archive.extractfile(member).read()
                assert path.read_bytes() == raw, 'extracted source differs from qualified archive'
                expected.add(str(relative))
                member_count += 1
                member_bytes += len(raw)
        actual = {str(p.relative_to(extracted)) for p in extracted.rglob('*') if p.is_file()}
        assert expected <= actual <= expected | {'.cargo-ok','.cargo-checksum.json'}
        checksum = extracted/'.cargo-checksum.json'
        if checksum.exists():
            assert json.loads(checksum.read_bytes())['package'] == package['checksum']
    result['dependency_recovery_result_sha256'] = dependency['result_sha256']
    result['reused_private_registry'] = dict(files=len(files), bytes=copied, path=str(home/'registry'),
        source_snapshot_written=False, reused_only_owned_terminal_build_home=True,
        extracted_archive_members_checked=member_count, extracted_archive_bytes_checked=member_bytes,
        all_present_extracted_package_members_match_their_official_archives=True,
        checksum_verified_archives_not_yet_extracted=verified_archives_not_extracted, registry_downloads=0)


def main():
    assert len(sys.argv) == 3, "root and same-process launch monotonic start required"
    wall_start = float(sys.argv[2])
    assert math.isfinite(wall_start) and 0 <= time.monotonic()-wall_start < 330
    root = Path(sys.argv[1]).resolve(strict=True)
    raw_plan = (root / 'BUILD_PLAN_v4.json').read_bytes()
    plan = json.loads(raw_plan)
    assert plan['schema'] == 'hepta.wsp.shared-bundle-offline-build-plan.v4'
    assert sha(Path(__file__).read_bytes()) == plan['runner_sha256']
    assert plan['status'] == 'FROZEN_AFTER_INDEPENDENT_REVIEW'
    output = root / plan['output_directory']
    output.mkdir(exist_ok=False)
    result = dict(schema='hepta.wsp.shared-bundle-offline-build-result.v4', status='RUNNING',
                  plan_sha256=sha(raw_plan), commands=[], actual_checkpoint_calls=0,
                  actual_graph_qualification_calls=0, full_runtime_build_claimed=False,
                  synthetic_unit_arithmetic_is_nonzero=True, cost_partial=False,
                  cleanup_incomplete=False, automatic_retry=False)
    write(output / 'RESULT.json', result)
    reserve = output / "evidence.reserve"
    isolated = False
    launched = False
    child_origin = cpu(resource.RUSAGE_CHILDREN)
    try:
        result['volumes'] = []
        for label, path in [('source_and_output', root), ('cargo_target', Path(plan['environment']['CARGO_TARGET_DIR']))]:
            info = os.statvfs(path)
            free = info.f_bavail * info.f_frsize
            result['volumes'].append(dict(role=label, path=str(path), device=path.stat().st_dev, free_bytes=free))
            assert free >= plan['minimum_volume_free_bytes'], 'insufficient owned build volume headroom'
        with reserve.open('xb') as file:
            os.posix_fallocate(file.fileno(), 0, plan['receipt_reserve_bytes'])
            reserve_bytes = hashlib.shake_256(b'hepta.strict-build.receipt-reserve.v1').digest(plan['receipt_reserve_bytes'])
            assert sha(reserve_bytes) == plan['receipt_reserve_sha256']
            assert file.write(reserve_bytes) == len(reserve_bytes)
            file.flush()
            os.fsync(file.fileno())
        assert reserve.read_bytes() == reserve_bytes, 'receipt reserve readback failed'
        allocated = reserve.stat().st_blocks * 512
        assert allocated >= plan['receipt_reserve_bytes'], 'receipt reserve not physically allocated'
        result['receipt_reserve_bytes'] = plan['receipt_reserve_bytes']
        result['receipt_reserve_sha256'] = plan['receipt_reserve_sha256']
        result['receipt_reserve_allocated_bytes'] = allocated
        result['receipt_reserve_fsync_and_complete_readback_verified'] = True
        rustc = plan['rustc_executable']
        assert rustc['path'] == '/home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc'
        assert rustc['bytes'] == 644784 and rustc['sha256'] == 'bff349e72704ff70bc08a234a3847338e797065bbedde5e556808bc87b7bf7c6'
        rustc_raw = Path(rustc['path']).read_bytes()
        assert len(rustc_raw) == rustc['bytes'] and sha(rustc_raw) == rustc['sha256'], 'qualified rustc executable changed'
        result['rustc_executable'] = rustc
        for identity in plan['additional_executable_identities']:
            data = Path(identity['path']).read_bytes()
            assert len(data) == identity['bytes'] and sha(data) == identity['sha256'], 'qualified Cargo/rustup changed'
        result['additional_executable_identities'] = plan['additional_executable_identities']
        result['python'] = dict(executable=sys.executable, realpath=os.path.realpath(sys.executable),
                              version=sys.version, executable_sha256=sha(Path(sys.executable).read_bytes()))
        assert result['python'] == plan['python_identity'], 'qualified Python executable/version changed'
        assert children() == [], 'initial child isolation failed; do not clean unrelated children'
        libc = ctypes.CDLL(None, use_errno=True)
        assert libc.prctl(36, 1, 0, 0, 0) == 0, 'cannot establish child subreaper'
        isolated = True
        source = root / 'source'
        manifest_raw = (source / 'SOURCE_FILES.json').read_bytes()
        assert sha(manifest_raw) == plan['source_manifest_sha256']
        manifest = json.loads(manifest_raw)
        for relative, pin in manifest['files'].items():
            raw = (source / relative).read_bytes()
            assert len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], relative
        result['source_manifest_sha256'] = sha(manifest_raw)
        result['native_named_manifest_sha256'] = plan['native_named_manifest_sha256']
        assert sha((source/'crates/weight-program-native/SOURCE_BINDING.json').read_bytes()) == plan['native_named_manifest_sha256']
        native_manifest = json.loads((source/'crates/weight-program-native/SOURCE_BINDING.json').read_bytes())
        for relative, pin in native_manifest['files'].items():
            data = (source/'crates/weight-program-native'/relative).read_bytes()
            assert len(data) == pin['bytes'] and sha(data) == pin['sha256'], 'native named source mismatch: '+relative
        expected_files = set(manifest['files']) | {'SOURCE_FILES.json'}
        assert {str(p.relative_to(source)) for p in source.rglob('*') if p.is_file()} == expected_files, 'unexpected initial source file'
        # Only the owner request-view construction and pure extraction changed.
        # Reuse the original successful native gates under identical named bytes.
        prior_pin = plan['prior_failed_build']
        prior_raw = Path(prior_pin['path']).read_bytes()
        assert sha(prior_raw) == prior_pin['sha256']
        prior = json.loads(prior_raw)
        assert prior['status'] == 'FAILED_PRESERVED_NO_RETRY'
        assert prior['cost_partial'] is False and prior['cleanup_incomplete'] is False
        assert prior['cumulative_round_cpu_seconds'] == plan['native_success_evidence_cumulative_cpu']
        assert prior['native_named_manifest_sha256'] == plan['native_named_manifest_sha256']
        prior_root = Path(prior_pin['source_root'])
        prior_manifest = json.loads((prior_root/'SOURCE_FILES.json').read_bytes())
        changed = [relative for relative, pin in manifest['files'].items()
                   if pin != prior_manifest['files'][relative]]
        assert sorted(changed) == plan['only_changed_source_files']
        for relative, pin in native_manifest['files'].items():
            assert (prior_root/'crates/weight-program-native'/relative).read_bytes() == (source/'crates/weight-program-native'/relative).read_bytes()
        for index, count in [(0, None), (2, 172)]:
            row = prior['commands'][index]
            assert row['exit_code'] == 0 and row['child_reaped'] is True
            assert not row['timed_out'] and not row['cost_partial'] and not row['cleanup_incomplete']
            assert not row['adopted_children_reaped'] and not row['live_children_after_cleanup']
            assert row['argv'] == prior_pin['reused_argv'][str(index)]
            if count is not None:
                assert row['exact_test_count_verified'] == count and row['exact_filtered_test_count_verified'] == 0
            for stream in ('stdout', 'stderr'):
                data = (Path(prior_pin['path']).parent/row[stream]['path']).read_bytes()
                assert len(data) == row[stream]['bytes'] and sha(data) == row[stream]['sha256']
        result['reused_native_gates'] = {'source_binding': plan['native_named_manifest_sha256'],
            'original_result_sha256': prior_pin['sha256'], 'native_tests': 172,
            'native_format_passed': True, 'owner_tests_reused': False,
            'complete_new_source_all_tests_rerun_claimed': False}
        extraction_raw = (source/'qualification/owner_bundle/EXTRACTION.json').read_bytes()
        assert sha(extraction_raw) == plan['source_only_extraction']['extraction_sha256']
        extraction = json.loads(extraction_raw)
        assert extraction['native_source_manifest_sha256'] == plan['native_named_manifest_sha256']
        assert extraction['async_store_auth_and_worker_isolation_extracted'] is False
        assert extraction['full_runtime_compiled_here'] is False
        for relative, pin in extraction['files'].items():
            data = (source/relative).read_bytes()
            assert len(data) == pin['bytes'] and sha(data) == pin['sha256'], relative
        for segment in extraction['post_format_source_fragments']:
            whole = (source/segment['source']).read_bytes()
            assert sha(whole) == segment['source_sha256']
            fragment = whole[segment['start_byte']:segment['end_byte']]
            assert sha(fragment) == segment['segment_sha256']
            target = (source/segment['target']).read_bytes()
            if segment['full_segment_byte_identical']:
                assert not segment['only_trailing_blank_space_removed'] and fragment in target
            else:
                assert segment['only_trailing_blank_space_removed'] and fragment.endswith(b'\n\n')
                assert fragment[:-1] in target
        prior_owner_pin = plan['prior_owner_failed_build']
        prior_owner_raw = Path(prior_owner_pin['path']).read_bytes()
        assert sha(prior_owner_raw) == prior_owner_pin['sha256']
        prior_owner = json.loads(prior_owner_raw)
        assert prior_owner['status'] == 'FAILED_PRESERVED_NO_RETRY'
        assert not prior_owner['cost_partial'] and not prior_owner['cleanup_incomplete']
        assert prior_owner['cumulative_round_cpu_seconds'] == plan['prior_owner_evidence_cumulative_cpu']
        environment_pin = plan['prior_environment_failure']
        environment_raw = Path(environment_pin['path']).read_bytes()
        assert sha(environment_raw) == environment_pin['sha256']
        previous_environment = json.loads(environment_raw)
        assert previous_environment['status'] == 'FAILED_PRESERVED_NO_RETRY'
        assert previous_environment['commands'] == [] and previous_environment['aggregate_child_cpu_seconds'] == 0
        assert not previous_environment['cost_partial'] and not previous_environment['cleanup_incomplete']
        assert previous_environment['cumulative_round_cpu_seconds'] == plan['previous_round_cpu_seconds']
        assert previous_environment['error'].startswith('FileNotFoundError:') and 'libc-0.2.191/.cargo_vcs_info.json' in previous_environment['error']
        result['original_pre_Cargo_cache_failure_retained'] = environment_pin
        old_source = Path(prior_owner_pin['source_root'])
        old_manifest = json.loads((old_source/'SOURCE_FILES.json').read_bytes())
        changed_from_v2 = [r for r,p in manifest['files'].items() if p != old_manifest['files'][r]]
        assert changed_from_v2 == ['src/mcp/weight_program_bundle_tests.rs']
        row = prior_owner['commands'][1]
        assert row['exit_code'] == 101 and row['child_reaped'] and not row['cost_partial'] and not row['cleanup_incomplete']
        assert not row['timed_out'] and not row['adopted_children_reaped'] and not row['live_children_after_cleanup']
        streams = {}
        for stream in ('stdout','stderr'):
            data = (Path(prior_owner_pin['path']).parent/row[stream]['path']).read_bytes()
            assert len(data) == row[stream]['bytes'] and sha(data) == row[stream]['sha256']
            streams[stream] = data.decode()
        passed = re.findall(r'^test ([^ ]+) \.\.\. ok$', streams['stdout'], re.M)
        failed = re.findall(r'^test ([^ ]+) \.\.\. FAILED$', streams['stdout'], re.M)
        assert len(passed) == len(set(passed)) == 34
        assert failed == [prior_owner_pin['failed_test_name']]
        assert 'test result: FAILED. 34 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out;' in streams['stdout']
        result['reused_owner_tests'] = {'original_failed_result_sha256': prior_owner_pin['sha256'],
            'unchanged_passed_tests':passed, 'reused_test_count':34,
            'one_affected_test_rerun_under_current_source':True,
            'full_35_current_manifest_rerun_claimed':False}
        result['source_only_extraction'] = plan['source_only_extraction']
        result['test_evidence_reused_from_other_native_source_bindings'] = False
        admit_locked_registry(plan, result, source)
        environment = os.environ.copy()
        environment.update(plan['environment'])
        assert environment['RUSTC'] == plan['rustc_executable']['path']
        assert environment['PATH'] == '/home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin:/home/qq/.cargo/bin:/usr/bin:/bin'
        result['toolchain_environment'] = dict(RUSTC=environment['RUSTC'], PATH=environment['PATH'])
        for index, item in enumerate(plan['commands']):
            children_used = cpu(resource.RUSAGE_CHILDREN) - child_origin
            remaining_cpu = min(plan['aggregate_child_cpu_limit']-children_used,
                                plan['combined_cpu_limit']-children_used-cpu(resource.RUSAGE_SELF))
            remaining_wall = plan['aggregate_wall_limit'] - (time.monotonic() - wall_start)
            assert remaining_cpu > 0 and remaining_wall > 0, 'build budget exhausted'
            command = item['argv']
            stdout_path = output / f'{index:02d}.stdout'
            stderr_path = output / f'{index:02d}.stderr'
            before_cpu, before_wall = cpu(resource.RUSAGE_CHILDREN), time.monotonic()
            row = dict(index=index, argv=command, cwd=item['cwd'], child_reaped=False,
                       timed_out=False, cleanup_incomplete=False, cost_partial=False)
            result['commands'].append(row)

            def limits():
                resource.setrlimit(resource.RLIMIT_CPU, (max(1, math.ceil(remaining_cpu)), max(2, math.ceil(remaining_cpu)+1)))
                resource.setrlimit(resource.RLIMIT_AS, (plan['child_address_space_limit'],) * 2)
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                resource.setrlimit(resource.RLIMIT_FSIZE, (256*1024*1024,) * 2)

            with stdout_path.open('xb') as stdout, stderr_path.open('xb') as stderr:
                process = subprocess.Popen(command, cwd=source/item['cwd'], env=environment,
                                           stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                           start_new_session=True, preexec_fn=limits)
                launched = True
                try:
                    row['exit_code'] = process.wait(timeout=remaining_wall)
                    row['child_reaped'] = True
                except BaseException:
                    row['timed_out'] = True
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    try:
                        row['exit_code'] = process.wait(timeout=5)
                        row['child_reaped'] = True
                    except subprocess.TimeoutExpired:
                        row.update(cleanup_incomplete=True, cost_partial=True)
                    raise
                finally:
                    # Cargo normally waits for rustc descendants. Any remaining
                    # adopted child is a failed ownership gate, never a pass.
                    extra, alive = reap_owned(5)
                    row['adopted_children_reaped'] = extra
                    row['live_children_after_cleanup'] = alive
                    if extra or alive:
                        row.update(cleanup_incomplete=bool(alive), cost_partial=True)
                    row.update(child_cpu_seconds=cpu(resource.RUSAGE_CHILDREN)-before_cpu,
                               wall_seconds=time.monotonic()-before_wall)
                    for key, path in [('stdout', stdout_path), ('stderr', stderr_path)]:
                        raw = path.read_bytes()
                        row[key] = dict(path=path.name, bytes=len(raw), sha256=sha(raw))
                    write(output/'RESULT.json', result)
            assert row['exit_code'] == 0 and not row['timed_out'], 'failed gate; preserve output'
            assert not row['adopted_children_reaped'] and not row['live_children_after_cleanup'], 'compiler child ownership failure'
            expected = item.get('expected_tests')
            if expected is not None:
                summaries = re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;', stdout_path.read_text())
                assert summaries and sum(int(values[0]) for values in summaries) == expected, summaries
                assert all(values[1:4] == ('0', '0', '0') for values in summaries), summaries
                assert sum(int(values[4]) for values in summaries) == item.get('expected_filtered_tests', 0), summaries
                row['exact_filtered_test_count_verified'] = item.get('expected_filtered_tests', 0)
                row['exact_test_count_verified'] = expected
            print(json.dumps(row), flush=True)
        result['binaries'] = []
        for binary_name, retained_name in plan['binaries']:
            raw = (Path(environment['CARGO_TARGET_DIR'])/'release'/binary_name).read_bytes()
            retained = root/retained_name
            with retained.open('xb') as file:
                assert file.write(raw) == len(raw)
                file.flush()
                os.fsync(file.fileno())
            assert retained.read_bytes() == raw
            retained.chmod(0o500)
            result['binaries'].append(dict(path=str(retained), bytes=len(raw), sha256=sha(raw)))
        for relative, pin in manifest['files'].items():
            raw = (source/relative).read_bytes()
            assert len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], 'source changed during build'
        assert (source/'SOURCE_FILES.json').read_bytes() == manifest_raw, 'manifest changed during build'
        assert {str(p.relative_to(source)) for p in source.rglob('*') if p.is_file()} == expected_files, 'source file-set changed during build'
        admit_locked_registry(plan, result, source)
        result['owned_registry_45_and_all_extracted_archive_sources_reverified_after_build'] = True
        result['status'] = 'PASS_OFFLINE_BUILD_AND_MANUFACTURED_UNIT_GATES'
    except BaseException as error:
        result.update(status='FAILED_PRESERVED_NO_RETRY', error=f'{type(error).__name__}: {error}')
        raise
    finally:
        if isolated and launched:
            extra, alive = reap_owned(5)
            result['final_adopted_children'] = extra
            result['live_children_after_final_cleanup'] = alive
            if extra or alive:
                result.update(status='FAILED_CHILD_OWNERSHIP', cost_partial=True, cleanup_incomplete=bool(alive))
        rows = result['commands']
        result['cost_partial'] |= any(row['cost_partial'] or not row['child_reaped'] for row in rows)
        result['cleanup_incomplete'] |= any(row['cleanup_incomplete'] for row in rows)
        reserve.unlink(missing_ok=True)
        result['receipt_reserve_released_before_final_cost_snapshot'] = True
        result['aggregate_child_cpu_seconds'] = cpu(resource.RUSAGE_CHILDREN)-child_origin
        result['full_owner_cpu_seconds'] = cpu(resource.RUSAGE_SELF)
        result['combined_cpu_seconds'] = result['aggregate_child_cpu_seconds']+result['full_owner_cpu_seconds']
        result['aggregate_wall_seconds'] = time.monotonic()-wall_start
        result['previous_round_cpu_seconds'] = plan['previous_round_cpu_seconds']
        result['cumulative_round_cpu_seconds'] = plan['previous_round_cpu_seconds']+result['combined_cpu_seconds']
        finite_cost = all(math.isfinite(result[k]) and result[k] >= 0 for k in ('aggregate_child_cpu_seconds', 'full_owner_cpu_seconds', 'combined_cpu_seconds', 'aggregate_wall_seconds'))
        within = (finite_cost and result['aggregate_child_cpu_seconds'] <= plan['aggregate_child_cpu_limit']
                  and result['combined_cpu_seconds'] <= plan['combined_cpu_limit']
                  and result['cumulative_round_cpu_seconds'] <= plan['round_combined_cpu_limit']
                  and result['full_owner_cpu_seconds'] <= plan['owner_cpu_limit']
                  and result['aggregate_wall_seconds'] <= plan['aggregate_wall_limit']
                  and not result['cost_partial'] and not result['cleanup_incomplete'])
        result['final_aggregate_budget_gate_passed'] = within
        if result['status'].startswith('PASS_') and not within:
            result['status'] = 'FAILED_FINAL_AGGREGATE_BUDGET'
        result['measurement_scope'] = 'Full waited children and whole owner process CPU including imports; wall begins at the same-process launcher first statement after imports. Source extraction, registry copy/verification, commands, logs, binary fsync/readback and reserve release included. All three prior failed builds and the two formatter costs are added once; older scientific/build failures retain their separate original ledger. Startup before the launcher first statement and final small receipt serialization/output excluded from wall. Per-process CPU rlimit is not a process-tree meter; complete aggregate acceptance is separate.'
        write(output/'RESULT.json', result)
        print(json.dumps({key:value for key,value in result.items() if key!='commands'}), flush=True)
        if not result['status'].startswith('PASS_'):
            sys.exit(1)


if __name__ == '__main__':
    main()
