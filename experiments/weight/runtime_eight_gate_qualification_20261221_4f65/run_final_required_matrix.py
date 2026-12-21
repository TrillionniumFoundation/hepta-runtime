#!/usr/bin/env python3
"""One source-bound Rust matrix after the preceding cache owner terminates.

Adapted from run_full_repaired_matrix.py. The predecessor source and receipts
remain immutable; its Cargo target is reused serially only after admission.
"""
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import time
import traceback


def need(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(chunk)
    return value.hexdigest()


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save(path, value):
    with Path(path).open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write('\n'); stream.flush(); os.fsync(stream.fileno())
    sync_dir(Path(path).parent)


def checked(item):
    path = Path(item['path'])
    need(path.is_file() and not path.is_symlink(), 'regular file: ' + str(path))
    need(path.stat().st_size == item['bytes'] and digest(path) == item['sha256'],
         'frozen bytes: ' + str(path))
    return path


def verify_source(source, manifest):
    need(len(manifest['source_files']) == 1078, 'complete build/test/fixture closure')
    seen = set()
    for item in manifest['source_files']:
        rel = Path(item['path'])
        need(not rel.is_absolute() and '..' not in rel.parts and str(rel) not in seen,
             'unique confined source path')
        seen.add(str(rel)); checked(dict(item, path=str(source / rel)))


def interrupted(signum, frame):
    raise InterruptedError('external signal ' + str(signum))


def run_step(run, source, env, step):
    name = step['name']
    intent = dict(step= name, command=step['command'], timeout_seconds=step['timeout_seconds'],
                  automatic_retries=0, started_unix=time.time())
    save(run / (name + '.intent.json'), intent)
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic(); log = run / (name + '.private.log')
    record = dict(intent, exit_code=None, process_started=False, process_reaped=False,
                  timed_out=False, cleanup_errors=[])
    process = None; failure = None; output = None
    try:
        output = log.open('xb')
        process = subprocess.Popen(step['command'], cwd=source, env=env, stdout=output,
            stderr=subprocess.STDOUT, start_new_session=True)
        record.update(process_started=True, pid=process.pid)
        save(run / (name + '.child.json'), dict(pid=process.pid, process_group=process.pid))
        try:
            process.wait(timeout=step['timeout_seconds'])
        except subprocess.TimeoutExpired:
            record['timed_out'] = True
            raise
    except BaseException as error:
        failure = error
        record['error'] = type(error).__name__ + ': ' + str(error)
    finally:
        if process is not None:
            try:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL); process.wait(timeout=5)
                else:
                    process.wait()
                record.update(process_reaped=True, exit_code=process.returncode)
            except BaseException as error:
                record['cleanup_errors'].append(repr(error))
        if output is not None:
            try:
                output.flush(); os.fsync(output.fileno()); output.close()
            except BaseException as error:
                record['cleanup_errors'].append(repr(error))
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        record.update(wall_seconds=time.monotonic()-start,
            child_cpu_seconds=after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
            cumulative_child_peak_rss_kib=after.ru_maxrss,
            log_bytes=log.stat().st_size if log.exists() else None,
            log_sha256=digest(log) if log.exists() else None,
            work_accounting='complete_observed_process' if record['process_reaped'] and failure is None
                and not record['cleanup_errors'] else 'unknown_partial_preserved')
        save(run / (name + '.json'), record)
        print(json.dumps(record, sort_keys=True), flush=True)
    return record


def audit_lints(path, spec):
    entries = []; non_json = 0
    wanted = {'clippy::large_enum_variant', 'clippy::type_complexity'}
    for line in Path(path).read_text().splitlines():
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            non_json += 1; continue
        if message.get('reason') != 'compiler-message':
            continue
        diagnostic = message['message']; code = diagnostic.get('code') or {}
        code = code.get('code')
        if diagnostic.get('level') not in ('warning', 'error'):
            continue
        primaries = [s for s in diagnostic.get('spans', []) if s.get('is_primary')]
        entries.append(dict(code=code, level=diagnostic['level'], message=diagnostic['message'],
            target=message.get('target'), primary_spans=[{k: s[k] for k in
                ('file_name', 'line_start', 'line_end', 'column_start', 'column_end')} for s in primaries]))
    actual = set()
    for entry in entries:
        if entry['code'] in wanted:
            for span in entry['primary_spans']:
                name = span['file_name']
                prefix = spec['source_directory'].rstrip('/') + '/'
                if name.startswith(prefix): name = name[len(prefix):]
                actual.add((name, entry['code'], span['line_start'], span['line_end'],
                            span['column_start'], span['column_end']))
    expected = {(v['path'], v['code'], v['line_start'], v['line_end'],
                 v['column_start'], v['column_end'])
                for v in spec['forced_lint_audit']['expected_unique_locations']}
    return dict(passed=actual == expected,
        semantics='One explicit force-warn audit; retained style diagnostics are not structural fixes.',
        expected_unique_locations=sorted(expected), observed_unique_locations=sorted(actual),
        raw_targeted_diagnostic_emissions=sum(x['code'] in wanted for x in entries),
        all_warning_error_entries=entries, non_json_log_lines=non_json,
        duplicate_target_emissions_preserved=True,
        unfulfilled_expectation_diagnostics_are_separately_retained=True)


def group_absent(spec):
    proof = json.loads(checked(spec['cancelled_group_proof']).read_bytes())
    need(proof['all_group_members_terminated'] is True, 'previous group termination')
    rel = proof['cgroup_relative']
    need(rel.endswith('/hepta-runtime-job-1a29810a4e8-d253-31de.service')
         and '..' not in Path(rel).parts, 'specific cancelled job')
    cg = Path('/sys/fs/cgroup') / rel.lstrip('/')
    if cg.exists():
        need('populated 0' in (cg/'cgroup.events').read_text()
             and not (cg/'cgroup.procs').read_text().strip(), 'cancelled group remains empty')


def admit_successful_preflight(spec):
    pre = spec['successful_preflight']
    evidence = json.loads(checked(pre['terminal_evidence']).read_bytes())
    status = evidence['original_MCP_terminal_status']
    need(status['job_id'] == pre['job_id'] == evidence['job_id'] and evidence['host'] == 'desktop', 'exact preceding job')
    need(status['state'] == 'succeeded' and type(status['exit_code']) is int and status['exit_code'] == 0
         and status['cancelled'] is False and status['timed_out'] is False
         and all(status[k] is True for k in ('output_complete','output_durable','terminal_publication_confirmed')),
         'natural complete durable preflight terminal')
    p = json.loads(checked(pre['protocol']).read_bytes())
    result = json.loads(checked(pre['result']).read_bytes())
    need(p['run_key'] == pre['run_key'] == result['run_key']
         and result['protocol_sha256'] == pre['protocol']['sha256'], 'preflight protocol/result binding')
    need(result['passed'] is True and result['required_diagnostics_passed'] is True
         and result['forced_lint_audit_passed'] is True and result['source_changes'] == 0
         and result['previous_source_unchanged'] is True and result['legacy_core8_unchanged'] is True
         and result['work_accounting'] == 'complete_observed_steps' and 'error' not in result,
         'both strict configurations and style audit succeeded without source changes')
    need(p['source_directory'] == spec['source_directory'] and p['source_manifest'] == spec['source_manifest']
         and p['build_env'] == spec['build_env'] and p['legacy_core8'] == spec['legacy_core8']
         and p['legacy_owner_implementation_sha256'] == spec['legacy_owner_implementation_sha256'],
         'identical source/build environment/core8')
    expected = p['required_steps'] + [p['forced_lint_audit']['step']]
    observed = result['required_steps'] + result['additional_audit_steps']
    need(len(expected) == len(observed) == 3, 'exact preceding three commands')
    root = Path(pre['result']['path']).parent
    for command, rec in zip(expected, observed):
        need(rec['step'] == command['name'] and rec['command'] == command['command']
             and rec['timeout_seconds'] == command['timeout_seconds'], 'exact preflight name/argv/timeout')
        need(type(rec['exit_code']) is int and rec['exit_code'] == 0
             and rec['process_started'] is True and rec['process_reaped'] is True
             and rec['timed_out'] is False and rec['cleanup_errors'] == [] and 'error' not in rec
             and rec['work_accounting'] == 'complete_observed_process', 'complete normally reaped prior commands')
        checked(dict(path=str(root/(rec['step']+'.private.log')),bytes=rec['log_bytes'],sha256=rec['log_sha256']))
    saved = json.loads(checked(pre['forced_lint_audit']).read_bytes())
    recomputed = audit_lints(root/(expected[-1]['name']+'.private.log'), p)
    need(json.loads(json.dumps(recomputed)) == saved and saved['passed'] is True
         and len(saved['observed_unique_locations']) == 3
         and len(saved['all_warning_error_entries']) == saved['raw_targeted_diagnostic_emissions'] == 6,
         'exact retained three spans and six raw duplicated emissions, no other warning/error')
    need(p['forced_lint_audit']['expected_unique_locations'] == spec['retained_style_locations'], 'same three retained styles')
    rel = pre['cgroup_relative']
    need(rel.endswith('/hepta-runtime-job-'+pre['job_id']+'.service') and '..' not in Path(rel).parts,'specific preceding cgroup')
    cg = Path('/sys/fs/cgroup')/rel.lstrip('/')
    state = {'exists': cg.exists()}
    if cg.exists():
        state.update(events=(cg/'cgroup.events').read_text(),procs=(cg/'cgroup.procs').read_text())
        need('populated 0' in state['events'] and not state['procs'].strip(), 'preceding entire cgroup empty')
    return dict(job_id=pre['job_id'], protocol_sha256=pre['protocol']['sha256'],
        result_sha256=pre['result']['sha256'], preflight_all_three_passed=True,
        complete_durable_terminal=True, same_source_build_env_core8=True, cgroup=state,
        prior_style_audit_reparsed_only=True, new_force_warn_commands=0,
        retained_style_diagnostics_structurally_eliminated=False)


def main(spec_path):
    entered_wall, entered_cpu = time.monotonic(), time.process_time()
    before_all = resource.getrusage(resource.RUSAGE_CHILDREN)
    os.umask(0o022)
    raw_spec = Path(spec_path).read_bytes(); spec = json.loads(raw_spec)
    need(spec['review_complete'] is True and spec['automatic_retry'] is False, 'reviewed unique phase')
    need(digest(__file__) == spec['driver_sha256'], 'driver pin')
    need(spec['mode'] == 'required_eight_gates' and len(spec['required_steps']) == 8, 'complete required plan')
    source, run = Path(spec['source_directory']), Path(spec['output_directory'])
    manifest = json.loads(checked(spec['source_manifest']).read_bytes()); verify_source(source,manifest)
    previous = json.loads(checked(spec['previous_source_manifest']).read_bytes())
    verify_source(Path(spec['previous_source_directory']),previous)
    for item in spec['fixed_input_pins']: checked(item)
    group_absent(spec)
    preflight = admit_successful_preflight(spec)
    checked(spec['historical_retained_binary'])
    run.mkdir(mode=0o700,exist_ok=False);sync_dir(run.parent)
    save(run/'CLAIM.json',dict(key=spec['run_key'],protocol_sha256=hashlib.sha256(raw_spec).hexdigest(),
        driver_sha256=spec['driver_sha256'],automatic_retry=False))
    save(run/'PREFLIGHT_ADMISSION.json',preflight)
    result=dict(schema='hepta.wsp.final-required-eight-result.v1',passed=False,
        mode=spec['mode'],run_key=spec['run_key'],protocol_sha256=hashlib.sha256(raw_spec).hexdigest(),
        required_steps=[],additional_audit_steps=[],work_accounting='unknown_partial_preserved',
        new_scientific_model_calls=0,new_training_calls=0,new_owner_patch_restore_calls=0,
        live_service_changes=0,production_installation=False,legacy_style_lints_structurally_eliminated=False,
        complete_eight_gate_matrix=False,planned_required_gate_count=8,new_force_warn_commands=0)
    records=[]
    for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGHUP):signal.signal(sig,interrupted)
    try:
        env=os.environ.copy();env.update(spec['build_env'])
        need(not any(env.get(k) for k in ('RUST_MIN_STACK','RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS')),
             'no stack override or undeclared compiler flags')
        env['PATH']=spec['toolchain_directory']+os.pathsep+str(Path(spec['nextest']).parent)+os.pathsep+env.get('PATH','')
        env['CARGO_TERM_COLOR']='never'
        cgname=next(x[3:] for x in Path('/proc/self/cgroup').read_text().splitlines() if x.startswith('0::'))
        cg=Path('/sys/fs/cgroup')/cgname.lstrip('/')
        limits={n:(cg/n).read_text().strip() for n in ('cpu.max','memory.max')}
        quota,period=limits['cpu.max'].split()
        need(limits['memory.max']==str(spec['resource']['memory_max_bytes']) and quota!='max'
             and 0<int(quota)<=2*int(period),'frozen cgroup resources')
        versions={}
        for name,exe in [('rustc',str(Path(spec['toolchain_directory'])/'rustc')),
                         ('cargo',str(Path(spec['toolchain_directory'])/'cargo')),('nextest',spec['nextest'])]:
            v=subprocess.run([exe,'--version'],env=env,capture_output=True,text=True,timeout=30,check=False)
            versions[name]=dict(exit_code=v.returncode,stdout=v.stdout.strip(),stderr=v.stderr.strip())
        need(all(v['exit_code']==0 for v in versions.values())
             and versions['rustc']['stdout'].startswith('rustc 1.95.0 ')
             and versions['cargo']['stdout'].startswith('cargo 1.95.0 ')
             and versions['nextest']['stdout'].startswith('cargo-nextest 0.9.137'),'fixed tool versions')
        save(run/'OBSERVED_ENVIRONMENT.json',dict(versions=versions,cgroup=limits,
             build_env=spec['build_env'],stack_limit=resource.getrlimit(resource.RLIMIT_STACK),RUST_MIN_STACK_override=False))
        for step in spec['required_steps']:
            rec=run_step(run,source,env,step);records.append(rec)
            need(rec['work_accounting']=='complete_observed_process','interrupted or incomplete cleanup')
            if rec['exit_code']!=0:
                result['stopped_on_required_gate_failure']=rec['step'];break
        complete=len(records)==8
        ordinary_pass=complete and all(r['exit_code']==0 for r in records)
        verify_source(source,manifest)
        acc=hashlib.sha256()
        for item in spec['legacy_core8']:
            q=checked(dict(item,path=str(source/item['path'])));acc.update(q.read_bytes())
        need(acc.hexdigest()==spec['legacy_owner_implementation_sha256'],'legacy core8 unchanged')
        verify_source(Path(spec['previous_source_directory']),previous)
        checked(spec['historical_retained_binary'])
        result.update(previous_source_unchanged=True,legacy_core8_unchanged=True,historical_retained_binary_unchanged=True,
            source_changes=0,required_gates_passed=ordinary_pass,complete_eight_gate_matrix=complete,
            work_accounting='complete_observed_steps' if complete else 'observed_prefix_remaining_not_run')
        if ordinary_pass:
            binaries=[]
            for name in spec['release_binary_names']:
                q=Path(spec['build_env']['CARGO_TARGET_DIR'])/'release'/name
                need(q.is_file() and not q.is_symlink(),'release binary present')
                binaries.append(dict(path=str(q),bytes=q.stat().st_size,sha256=digest(q)))
            save(run/'RELEASE_BINARY_IDENTITIES.json',binaries)
        result['passed']=ordinary_pass
    except BaseException as error:
        result['error']=repr(error);result['traceback']=traceback.format_exc()
    finally:
        usage=resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(required_steps=records,
            not_run_required_steps=[{'name':s['name'],'command':s['command'],'reason':'preceding failure or interruption; never imply complete matrix'} for s in spec['required_steps'][len(records):]],
            wall_entry_to_receipt_seconds=time.monotonic()-entered_wall,parent_cpu_seconds=time.process_time()-entered_cpu,
            observed_all_child_cpu_seconds=usage.ru_utime+usage.ru_stime-before_all.ru_utime-before_all.ru_stime,
            step_child_cpu_seconds=sum(x.get('child_cpu_seconds',0.0) for x in records),
            cumulative_child_peak_rss_kib=usage.ru_maxrss,own_final_receipt_fsync_and_print_cost_not_included=True)
        save(run/'RESULT.json',result);print(json.dumps(result,sort_keys=True),flush=True)
    return 0 if result['passed'] else 1


if __name__=='__main__':sys.exit(main(Path(sys.argv[1])))
