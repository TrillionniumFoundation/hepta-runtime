"""Prepare/durably retain each stage before its unique local dispatch."""
import argparse
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time
import zipfile

sys.dont_write_bytecode = True
from common import ROOT, build_artifacts, check_sources, disk_preflight, output_root, pin, put, read_json, sync_dir


def prepare(label, protocol):
    freeze = check_sources(require_solver=label.startswith('proof_'))
    work = output_root(protocol)
    disk_preflight(work.parent, 256 * 1024 * 1024)
    if not work.exists():
        if label != 'build':
            raise ValueError('build output root is absent')
        work.mkdir(mode=0o700)
        sync_dir(work.parent)
    if work.resolve(strict=True) != work or work.stat().st_mode & 0o077:
        raise ValueError('isolated work directory identity/mode mismatch')
    state = ROOT / 'state' / label
    state.mkdir(mode=0o700)
    sync_dir(state.parent)
    identities = {'freeze': pin((ROOT / 'SOURCE_FREEZE.json').read_bytes()),
                  'protocol': pin((ROOT / 'PROTOCOL.json').read_bytes())}
    if label != 'build':
        directory, _result, artifacts = build_artifacts(protocol)
        identities.update(build_result=pin((directory / 'RESULT.json').read_bytes()),
                          object=pin(artifacts['program.o']), ELF=pin(artifacts['program.so']))
    planned = ({'explicit_emit_calls': [0, 1], 'compile_entrypoints': [0, 1]} if label == 'build' else
               {'native_batches': [0, 1], 'native_calls': [0, 2601]} if label == 'native' else
               {'proof_entrypoints': [0, 1], 'solver_checks': [0, 5]})
    intent = {'schema': 'hepta-closed59-stage-intent-v1', 'stage': label,
        'request_id': protocol['request_id'] + ':' + label, 'identities': identities,
        'resources': protocol['stages'][label], 'planned_unobserved_bounds': planned,
        'actual_dispatch_already_performed': False, 'automatic_retry': False,
        'expected_result_directory': str(work / label),
        'require_external_durability_ack_before_dispatch': True}
    put(state / 'INTENT.json', intent)
    archive = state / 'STAGE_SOURCE.private.zip'
    with archive.open('xb') as stream:
        with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for name in sorted(freeze['files']) + ['SOURCE_FREEZE.json']:
                z.writestr('source/' + name, (ROOT / name).read_bytes())
            z.writestr('stage/INTENT.json', (state / 'INTENT.json').read_bytes())
            if label != 'build':
                for name, raw in artifacts.items():
                    z.writestr('build/' + name, raw)
                z.writestr('build/RESULT.json', (directory / 'RESULT.json').read_bytes())
        stream.flush(); os.fsync(stream.fileno())
    sync_dir(state)
    receipt = {'stage': label, 'archive': {'path': str(archive), **pin(archive.read_bytes())},
               'intent': pin((state / 'INTENT.json').read_bytes()), 'science_dispatched': False,
               'next': 'Retain exact archive in Library; write confirmed archive pin and Library file id to DURABILITY.json; execute once.'}
    put(state / 'PREPARATION.json', receipt)
    return receipt


def execute(label, protocol):
    # Child stages lower these hard limits. The launcher keeps the default
    # terminating SIGXCPU action at its own five-second soft limit.
    resource.setrlimit(resource.RLIMIT_CPU, (5, 40))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    check_sources(require_solver=label.startswith('proof_'))
    state = ROOT / 'state' / label
    intent_raw = (state / 'INTENT.json').read_bytes()
    intent = json.loads(intent_raw)
    prepared = read_json(state / 'PREPARATION.json')
    ack = read_json(state / 'DURABILITY.json')
    archive = state / 'STAGE_SOURCE.private.zip'
    if (ack.get('archive') != pin(archive.read_bytes()) or ack.get('intent') != pin(intent_raw) or
            not str(ack.get('library_file_id', '')).startswith('libfile_')):
        raise ValueError('confirmed external source/intent retention is required')
    if prepared['archive']['sha256'] != ack['archive']['sha256']:
        raise ValueError('source archive identity changed')
    if intent['identities']['freeze'] != pin((ROOT / 'SOURCE_FREEZE.json').read_bytes()):
        raise ValueError('stage intent source freeze changed')
    if label != 'build':
        directory, _result, artifacts = build_artifacts(protocol)
        if (intent['identities']['build_result'] != pin((directory / 'RESULT.json').read_bytes()) or
                intent['identities']['object'] != pin(artifacts['program.o']) or
                intent['identities']['ELF'] != pin(artifacts['program.so'])):
            raise ValueError('dependent build identity changed')
    work = output_root(protocol)
    if work.resolve(strict=True) != work or work.stat().st_mode & 0o077:
        raise ValueError('isolated output root changed')
    disk_preflight(work, 256 * 1024 * 1024)
    if (work / label).exists():
        raise ValueError('existing stage output is not restartable')
    args = [sys.executable, '-B', str(ROOT / 'stage.py'), label, '--parent-pid', str(os.getpid())]
    put(state / 'DISPATCH.json', {'stage': label, 'intent': pin(intent_raw),
        'source_archive': ack['archive'], 'command': args, 'dispatch_attempt_bound': [0, 1], 'automatic_retry': False})
    return wait_once(label, protocol, state, work, intent, args)


def wait_once(label, protocol, state, work, intent, args):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu, clock = time.process_time(), time.monotonic()
    child = None
    outcome = {'schema': 'hepta-closed59-stage-execution-v1', 'stage': label,
        'stage_completion_observed': False, 'stage_qualified': False, 'automatic_retry': False,
        'native_or_solver_zero_must_not_be_inferred_from_missing_result': True}
    out_path, err_path = work / (label + '.stdout.log'), work / (label + '.stderr.log')
    try:
        with out_path.open('xb') as out, err_path.open('xb') as err:
            try:
                child = subprocess.Popen(args, cwd=ROOT, stdout=out, stderr=err, start_new_session=True)
                put(state / 'PROCESS_STARTED.json', {'pid': child.pid, 'stage': label})
                try:
                    outcome['returncode'] = child.wait(timeout=protocol['stages'][label]['outer_wall_seconds'])
                except subprocess.TimeoutExpired:
                    outcome['outer_timeout'] = True
                    os.killpg(child.pid, signal.SIGKILL)
                    outcome['returncode'] = child.wait(timeout=5)
            finally:
                if child is not None and child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=5)
                out.flush(); os.fsync(out.fileno()); err.flush(); os.fsync(err.fileno())
    except BaseException as error:
        outcome['launcher_failure_type'] = type(error).__name__
    finally:
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        outcome.update(launcher_CPU_seconds=time.process_time() - cpu,
            waited_stage_and_descendant_CPU_seconds=after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime,
            wall_seconds=time.monotonic() - clock)
        for key, path in [('stdout', out_path), ('stderr', err_path)]:
            outcome[key] = pin(path.read_bytes()) if path.is_file() else None
        try:
            target = work / label
            summary, result = read_json(target / 'SUMMARY.json'), read_json(target / 'RESULT.json')
            outcome['result'] = pin((target / 'RESULT.json').read_bytes())
            outcome['stage_completion_observed'] = (outcome.get('returncode') == 0 and summary == result and
                                                    result.get('attempt_completed') is True)
            outcome['stage_qualified'] = outcome['stage_completion_observed'] and result.get('qualified') is True
            outcome['active_bounds'] = result.get('active_bounds')
        except BaseException as error:
            outcome['collection_failure_type'] = type(error).__name__
            outcome['active_bounds'] = intent['planned_unobserved_bounds']
        put(state / 'EXECUTION.json', outcome)
    return outcome


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['prepare', 'execute'])
    parser.add_argument('stage')
    args = parser.parse_args()
    protocol = read_json(ROOT / 'PROTOCOL.json')
    if args.stage not in protocol['stages']:
        raise ValueError('unknown frozen stage')
    value = prepare(args.stage, protocol) if args.action == 'prepare' else execute(args.stage, protocol)
    print(json.dumps(value, sort_keys=True))


if __name__ == '__main__':
    main()
