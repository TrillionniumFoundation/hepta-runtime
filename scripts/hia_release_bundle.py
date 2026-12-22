#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind a private Core/Runtime bundle to complete sources and its actual binary.

The original cold and MCP drivers remain the execution authorities. This tool
retains their results without inferring service deployment or whole-HIA scope.
"""
from __future__ import annotations
import argparse
from contextlib import ExitStack
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import types

CONTRACT = 'deploy/contracts/hia-release-pair.json'
SCHEMA = 'hepta.core-runtime.private-release.v3'
BINARIES = ('hepta-runtime', 'hepta-runtime-jobctl')
# The complete admitted cold report retains every original observer result and
# source pin.  Give this one format a fixed bound; ordinary/other JSON inputs
# retain their existing limits.  This is retention, never a qualification gate.
COLD_NESTED_REPORT_LIMIT = 64 << 20
MCP_REQUIRED = frozenset({
    'common_catalog_and_native_installation', 'actual_identity_image_accept_and_reject',
    'actual_tools_list_and_frozen_family_contract_match', 'eleven_tool_scripted_loop',
    'native_lease_survives_rollback_and_release_refuses', 'restart_exact_replay_without_new_job',
    'wrong_pin_unknown_keeps_original_job_across_restart', 'fixed_candidate_source_preserved',
    'selfhost_cold_B3_installed_through_actual_MCP_and_SSH',
    'selfhost_MCP_object_matches_public_CLI_object', 'selfhost_MCP_object_executed_all_256_u8_inputs',
    'selfhost_scalar_shared_five_queries_bind_actual_object_and_final',
    'selfhost_execution_pair_actual_MCP_evaluated_all_256_inputs',
    'selfhost_execution_fresh_proof_full_RX_and_full_RAX_observed',
    'selfhost_execution_MCP_adoption_replay_keeps_original_owner',
    'selfhost_execution_held_and_future_leases_survive_rollback', 'selfhost_execution_released_lease_refused',
    'native_leaf_explicit_plans_and_HIA_object_final_bytes_bound',
    'native_leaf_execution_pair_actual_MCP_evaluated_all_256_inputs',
    'native_leaf_execution_fresh_proof_full_RX_and_full_RAX_observed',
    'native_leaf_execution_MCP_adoption_replay_keeps_original_owner',
    'native_leaf_execution_held_and_future_leases_survive_rollback', 'native_leaf_execution_released_lease_refused',
})


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+'\n').encode()


def unique_object(pairs):
    result = {}
    for key,value in pairs:
        require(key not in result, 'duplicate JSON member')
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def identity(value):
    return tuple(getattr(value,k) for k in ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns'))


def opened_regular(path, limit=256 << 20):
    """Return an owned descriptor and the bytes observed through that descriptor."""
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, 'canonical explicit file path required')
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 <= before.st_size <= limit,
            'bounded ordinary input file required: '+str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(identity(os.fstat(fd)) == identity(before), 'input changed before open')
        parts, size = [], 0
        while True:
            part = os.read(fd, min(1 << 20, before.st_size + 1 - size))
            if not part:
                break
            size += len(part); parts.append(part)
            require(size <= before.st_size, 'input grew during capture')
        require(size == before.st_size and identity(before) == identity(os.fstat(fd)) == identity(path.lstat()),
                'input changed during capture')
        return fd, b''.join(parts), before
    except BaseException:
        os.close(fd)
        raise


def regular(path, limit=256 << 20):
    fd, raw, _ = opened_regular(path, limit)
    try:
        return raw
    finally:
        os.close(fd)


def retain_cold_nested_report(evidence, cold, binding):
    """Capture only the original nested bytes already admitted by the inspector."""
    require(type(cold) is dict and type(binding) is dict, 'original cold admission required')
    expected = cold.get('nested_report_sha256')
    require(type(expected) is str and re.fullmatch('[0-9a-f]{64}', expected) is not None
            and binding.get('nested_report_sha256') == expected,
            'original cold nested admission pin required')
    name = cold.get('nested_report')
    require(type(name) is str and name, 'original cold nested path required')
    evidence = Path(evidence); path = Path(name)
    require(evidence.is_absolute() and evidence.resolve(strict=True) == evidence
            and path.is_absolute() and path.is_relative_to((evidence/'cold.json').with_suffix('.cold')),
            'original cold nested report must remain in its cold directory')
    raw = regular(path, COLD_NESTED_REPORT_LIMIT)
    require(pin(raw)['sha256'] == expected, 'original cold nested report bytes changed')
    return raw


def opened_cargo_binary(runtime,name):
    """Read only the fixed original Cargo output; copied release inputs stay nlink1."""
    require(name in BINARIES,'fixed Cargo binary name required')
    path=Path(runtime)/'target/release'/name
    require(path.is_absolute() and path.resolve(strict=True)==path,'canonical original Cargo output required')
    before=path.lstat()
    observed={'bytes':before.st_size,'links':before.st_nlink,'mode':format(stat.S_IMODE(before.st_mode),'04o')}
    require(stat.S_ISREG(before.st_mode) and before.st_nlink>=1 and 0<=before.st_size<=256<<20
            and stat.S_IMODE(before.st_mode)==0o755,'bounded original Cargo regular binary required: '+repr(observed))
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        require(identity(os.fstat(fd))==identity(before),'Cargo output changed before open')
        parts=[];size=0
        while True:
            part=os.read(fd,min(1<<20,before.st_size+1-size))
            if not part:break
            size+=len(part);parts.append(part)
            require(size<=before.st_size,'Cargo output grew during capture')
        require(size==before.st_size and identity(before)==identity(os.fstat(fd))==identity(path.lstat()),
                'original Cargo output changed during capture')
        raw=b''.join(parts);check_elf(raw)
        return fd,raw,before
    except BaseException:
        os.close(fd);raise


def write_new(path, raw, mode=0o600):
    path = Path(path)
    require(path.is_absolute() and path.parent.resolve(strict=True) == path.parent, 'canonical output parent required')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw); stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.fsync(stream.fileno())


def git(root, *args):
    return subprocess.check_output(['git','--no-replace-objects','-C',str(root),*args], timeout=30)


def capture_tree(root, expected):
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root, 'canonical source root required')
    require(re.fullmatch('[0-9a-f]{40}', expected) is not None, 'complete immutable source commit required')
    actual = git(root,'rev-parse','HEAD').decode().strip()
    require(actual == expected, 'source HEAD differs from selected commit')
    tree = git(root,'rev-parse','HEAD^{tree}').decode().strip()
    rows = []
    for entry in git(root,'ls-tree','--full-tree','-r','-z','HEAD').split(b'\0'):
        if not entry:
            continue
        metadata,name = entry.split(b'\t',1); mode,kind,blob = metadata.split(b' ')
        name = name.decode('utf-8')
        require(mode in (b'100644',b'100755') and kind == b'blob' and not name.startswith('/')
                and all(p not in ('','.','..','.git') for p in name.split('/')), 'tracked ordinary source required')
        path = root/name; raw = regular(path)
        actual_blob = hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
        require(actual_blob == blob.decode() and stat.S_IMODE(path.stat().st_mode)
                == (0o755 if mode == b'100755' else 0o644), 'actual source bytes or mode differ: '+name)
        rows.append({'path':name,'mode':mode.decode(),'git_blob':actual_blob,**pin(raw)})
    require(rows and git(root,'rev-parse','HEAD').decode().strip() == expected
            and git(root,'rev-parse','HEAD^{tree}').decode().strip() == tree, 'source selection changed')
    require(not git(root,'status','--porcelain','--untracked-files=no'), 'tracked source is dirty')
    return {'commit':actual,'tree':tree,'files':rows}


def contract(runtime):
    raw = regular(Path(runtime)/CONTRACT, 16384); value = decode(raw)
    require(set(value) == {'schema','profile','core','runtime','build','qualification'}
            and value['schema'] == 'hepta.runtime.release-pair.v1'
            and value['profile'] == 'linux-x86_64-core-runtime.v1', 'closed release profile required')
    core = value['core']
    require(set(core) == {'repository','commit','tree'} and core['repository'] == 'TrillionniumFoundation/Hepta'
            and all(re.fullmatch('[0-9a-f]{40}',core[k]) for k in ('commit','tree')),
            'complete immutable Core selection required')
    require(value['runtime'] == {'repository':'TrillionniumFoundation/hepta-runtime','revision':'workflow-source'}
            and value['build'] == {'command':['cargo','+1.95.0','build','--locked','--release'],
                'features':'default','pending_view_profile':'reference','build_contract_profile':'default',
                'binaries':list(BINARIES)}
            and value['qualification'] == {'cold_seconds':180,'cold_cleanup_seconds':3,
                'language_native_assertions':10,'mcp_provider_flags':['--selfhost-object-producer',
                '--selfhost-scalar-shared-producer','--selfhost-scalar-shared-execution','--selfhost-scalar-leaf-execution']},
            'unsupported release build or execution profile')
    return value,raw


def snapshot(runtime, core, expected_runtime):
    selected,raw = contract(runtime)
    sources = {'runtime':capture_tree(runtime,expected_runtime),
               'hepta':capture_tree(core,selected['core']['commit'])}
    require(sources['hepta']['tree'] == selected['core']['tree'], 'Core tree differs from frozen release profile')
    catalog = regular(Path(core)/'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json', 4 << 20)
    require(catalog == regular(Path(runtime)/'src/mcp/hia_tool_catalog.json', 4 << 20), 'Core/Runtime catalog bytes differ')
    return {'schema':SCHEMA+'.source','profile':selected['profile'],'contract':pin(raw),
            'sources':sources,'catalog':pin(catalog)}


def check_elf(raw):
    require(len(raw) >= 64 and raw[:6] == b'\x7fELF\x02\x01' and int.from_bytes(raw[18:20],'little') == 62,
            'complete Linux x86-64 ELF64 runtime binary required')


def workflow_context(expected_runtime):
    value={name:os.environ.get(key) for name,key in (
        ('repository','GITHUB_REPOSITORY'),('runtime_commit','GITHUB_SHA'),
        ('run_id','GITHUB_RUN_ID'),('run_attempt','GITHUB_RUN_ATTEMPT'))}
    require(os.environ.get('GITHUB_ACTIONS')=='true'
            and value['repository']=='TrillionniumFoundation/hepta-runtime'
            and value['runtime_commit']==expected_runtime
            and all(type(value[k]) is str and re.fullmatch('[1-9][0-9]*',value[k])
                    for k in ('run_id','run_attempt')), 'original GitHub release invocation required')
    return value


def record_build(runtime, core, expected_runtime, before_path, output):
    before_raw = regular(before_path, 16 << 20); before = decode(before_raw)
    require(snapshot(runtime,core,expected_runtime) == before, 'complete source changed during release build')
    require(os.environ.get('HEPTA_HIA_PENDING_VIEW_PROFILE') == 'reference'
            and os.environ.get('HEPTA_HIA_BUILD_CONTRACT_PROFILE') == 'default', 'explicit release build selectors required')
    require(not any(os.environ.get(k) for k in ('CARGO_TARGET_DIR','RUSTC','RUSTC_WRAPPER',
            'RUSTC_WORKSPACE_WRAPPER','RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS')), 'undeclared build substitution')
    output = Path(output); output.mkdir(mode=0o700)
    files,jobctl_refusal,observations = {},None,{}
    captured=[]
    with ExitStack() as opened:
        for name in BINARIES:
            fd,raw,info=opened_cargo_binary(runtime,name);opened.callback(os.close,fd)
            captured.append((name,fd,raw,info))
        def original_outputs_unchanged():
            for name,fd,raw,info in captured:
                require(identity(os.fstat(fd))==identity(info)==identity((Path(runtime)/'target/release'/name).lstat()),
                        'original Cargo object changed while retaining private release copies')
        original_outputs_unchanged()
        for name,fd,raw,info in captured:
            write_new(output/name,raw,0o755);files[name]={**pin(raw),'mode':'0755'}
            require(regular(output/name)==raw,'new private release copy differs')
            observations[name]={'path':'target/release/'+name,**pin(raw),'mode':'0755',
                                'observed_links':info.st_nlink,'device':info.st_dev,'inode':info.st_ino,
                                'capture':'stable-readonly-descriptor','private_copy_links':1}
        original_outputs_unchanged()
        path=output/'hepta-runtime-jobctl';raw=next(v[2] for v in captured if v[0]=='hepta-runtime-jobctl')
        probe=subprocess.run([str(path),'--help'],input=b'',capture_output=True,timeout=5,check=False)
        require(probe.returncode==1 and probe.stdout==b''
                and probe.stderr==b'jobctl: control requires exact no-argument sudo capability\n'
                and regular(path)==raw,'original closed jobctl argument refusal differs')
        jobctl_refusal={'scope':'extra argument refused before privileged control','timeout_seconds':5,
            'binary':pin(raw),'returncode':probe.returncode,'stdout':pin(probe.stdout),'stderr':pin(probe.stderr)}
        original_outputs_unchanged()
    selected,_ = contract(runtime)
    report = {'schema':SCHEMA+'.build','source_before':pin(before_raw),'source':before,
        'workflow':workflow_context(expected_runtime),
        'jobctl_argument_refusal':jobctl_refusal,
        'cargo_output_observations':observations,
        'build':selected['build'],'files':files,
        'rustc_version':subprocess.check_output(['rustc','+1.95.0','-vV'],text=True,timeout=30).strip(),
        'cargo_version':subprocess.check_output(['cargo','+1.95.0','--version'],text=True,timeout=30).strip(),
        'cargo_lock':pin(regular(Path(runtime)/'Cargo.lock')),'whole_release_qualified':False}
    require(snapshot(runtime,core,expected_runtime) == before, 'source changed while preserving release binaries')
    write_new(output/'source-before.json',before_raw)
    write_new(output/'build.json',canonical(report))
    return report


def admit_build(runtime, core, expected_runtime, directory, restore_mode=False):
    directory = Path(directory); raw = regular(directory/'build.json', 16 << 20); build = decode(raw)
    source_raw = regular(directory/'source-before.json', 16 << 20); source = decode(source_raw)
    selected,_ = contract(runtime)
    require(build['schema'] == SCHEMA+'.build' and build['source_before'] == pin(source_raw)
            and build.get('workflow')==workflow_context(expected_runtime)
            and build['source'] == source == snapshot(runtime,core,expected_runtime)
            and build['build'] == selected['build'] and set(build['files']) == set(BINARIES)
            and build['whole_release_qualified'] is False, 'source-bound original build required')
    require(build['cargo_lock'] == pin(regular(Path(runtime)/'Cargo.lock')), 'Cargo lock differs')
    observations=build.get('cargo_output_observations')
    require(type(observations) is dict and set(observations)==set(BINARIES),'both original Cargo capture observations required')
    for name,row in observations.items():
        require(type(row) is dict and set(row)=={'path','bytes','sha256','mode','observed_links','device','inode','capture','private_copy_links'}
                and row['path']=='target/release/'+name and row['capture']=='stable-readonly-descriptor'
                and row['private_copy_links']==1 and row['mode']=='0755'
                and type(row['observed_links']) is int and row['observed_links']>=1
                and type(row['device']) is int and row['device']>=0 and type(row['inode']) is int and row['inode']>0
                and {k:row[k] for k in ('bytes','sha256','mode')}==build['files'][name],
                'source-bound original Cargo bytes and private copy required')
    require(build.get('jobctl_argument_refusal')=={
        'scope':'extra argument refused before privileged control','timeout_seconds':5,
        'binary':{k:build['files']['hepta-runtime-jobctl'][k] for k in ('bytes','sha256')},
        'returncode':1,'stdout':pin(b''),
        'stderr':pin(b'jobctl: control requires exact no-argument sudo capability\n')},
        'original root-helper argument refusal required')
    captured=[]
    with ExitStack() as opened:
        for name in BINARIES:
            path = directory/name
            fd,data,observed = opened_regular(path)
            opened.callback(os.close,fd)
            check_elf(data)
            require(pin(data) == {k:build['files'][name][k] for k in ('bytes','sha256')}
                    and build['files'][name]['mode'] == '0755', 'transferred release binary differs')
            captured.append((path,fd,data,observed))
        for path,fd,data,observed in captured:
            require(identity(path.lstat())==identity(os.fstat(fd))==identity(observed)
                    and path.resolve(strict=True)==path, 'transferred binary object changed')
        for path,fd,data,observed in captured:
            if restore_mode:
                os.fchmod(fd,0o755)
            require(identity(path.lstat())==identity(os.fstat(fd))
                    and stat.S_IMODE(os.fstat(fd).st_mode)==0o755 and regular(path)==data,
                    'restore original executable mode on the admitted object')
    return build,raw


def validate_mcp(report, sources, binary_sha, catalog_sha, cold_sha, binding):
    require(report.get('schema') == 'hepta.runtime.hia-native-helper-integration.v1' and report.get('status') == 'PASS'
            and report.get('sources') == report.get('sources_after') == sources
            and report.get('runtime_binary_sha256') == binary_sha and report.get('cold_report_sha256') == cold_sha
            and report.get('cold_source_binding') == binding and report.get('cleanup_errors') == [],
            'actual release binary/current pair/original cold MCP result required')
    checks = report.get('checks')
    require(type(checks) is dict and MCP_REQUIRED <= set(checks) and all(v is True for v in checks.values()),
            'complete original CLI/MCP/selfhost/consumer/replay/lease checks required')
    require(report.get('installation',{}).get('catalog_sha256') == catalog_sha
            and report.get('scope',{}).get('worker_json_and_journal') == 'hosted_python'
            and report.get('scope',{}).get('whole_worker_native') is False
            and report.get('scope',{}).get('production_deployed') is False, 'original hosted adapter scope required')


def package(runtime, core, expected_runtime, build_dir, evidence, output, formal_dir):
    # Keep the admitted compiler object alive through staging and the final
    # fresh capture.  No archive is sealed before every retained FD is closed.
    with ExitStack() as opened:
        bundle,report = _stage_package(runtime,core,expected_runtime,build_dir,evidence,output,formal_dir,opened)
    return seal_bundle(Path(output),bundle,report)


def _stage_package(runtime, core, expected_runtime, build_dir, evidence, output, formal_dir, opened):
    runtime,core,evidence,output,formal_dir = map(Path,(runtime,core,evidence,output,formal_dir))
    require(evidence.is_absolute() and evidence.resolve(strict=True)==evidence, 'canonical original evidence root required')
    require(output.is_absolute() and not output.exists() and output.parent.resolve(strict=True)==output.parent
            and all(not output.is_relative_to(root) for root in (runtime,core,evidence,Path(build_dir),formal_dir)), 'fresh external bundle output required')
    build,build_raw = admit_build(runtime,core,expected_runtime,build_dir)
    source = build['source']; selected,_ = contract(runtime)
    formal_path=runtime/'scripts/hia_release_formal.py';formal_raw=regular(formal_path)
    formal_row=next(row for row in source['sources']['runtime']['files']
                    if row['path']=='scripts/hia_release_formal.py')
    require(pin(formal_raw)=={k:formal_row[k] for k in ('bytes','sha256')}, 'formal admission source differs')
    formal=types.ModuleType('_hia_original_release_formal');formal.__file__=str(formal_path)
    exec(compile(formal_raw,str(formal_path),'exec',dont_inherit=True),formal.__dict__)
    formal_report=formal.admit_all(runtime,core,expected_runtime,formal_dir,source)
    inspector_path = runtime/'tests/hia_native_helper_mcp_integration.py'
    inspector_raw=regular(inspector_path)
    inspector_row=next(row for row in source['sources']['runtime']['files']
                       if row['path']=='tests/hia_native_helper_mcp_integration.py')
    require(pin(inspector_raw)=={k:inspector_row[k] for k in ('bytes','sha256')}, 'original inspector source differs')
    inspector=types.ModuleType('_hia_original_release_inspector')
    inspector.__file__=str(inspector_path)
    exec(compile(inspector_raw,str(inspector_path),'exec',dont_inherit=True),inspector.__dict__)
    compiler,cold_raw,binding = inspector.admit_cold_compiler(core,evidence/'cold.json')
    require(compiler.is_relative_to(evidence) and compiler.resolve(strict=True)==compiler, 'original cold compiler in evidence root required')
    compiler_sha = binding.get('compiler_sha256') if type(binding) is dict else None
    require(type(compiler_sha) is str and re.fullmatch('[0-9a-f]{64}',compiler_sha) is not None,
            'original cold compiler admission pin required')
    compiler_fd,compiler_raw,compiler_object = opened_regular(compiler)
    opened.callback(os.close,compiler_fd)
    compiler_pin = pin(compiler_raw)
    require(compiler_pin['sha256']==compiler_sha, 'original cold compiler bytes differ from admission')
    cold = decode(cold_raw)
    language_raw = regular(evidence/'language.json', 32 << 20); language = decode(language_raw)
    assertions_raw = regular(evidence/'language.assertions.json', 1 << 20); assertions = decode(assertions_raw)
    language_sources = language.get('source_manifest')
    core_hashes = {row['path']:row['sha256'] for row in source['sources']['hepta']['files']}
    require(language.get('schema')=='hepta.hia.selfhost-language-qualification.v1'
            and language.get('status')=='SELFHOST_LANGUAGE_COVERAGE_PASS'
            and type(language_sources) is dict and language_sources
            and language_sources==cold['source_manifest'] and language.get('profile')==cold['profile']
            and all(core_hashes.get(name)==digest for name,digest in language_sources.items())
            and language.get('checks') and all(v is True for v in language['checks'].values())
            and language.get('inventory_sha256')==core_hashes['docs/HIA_SELFHOST_LANGUAGE_COVERAGE.json'],
            'original language witness result from current complete Core required')
    require(assertions.get('schema')=='hepta.hia.selfhost-language-native-assertions.v1'
            and assertions.get('report_sha256')==pin(language_raw)['sha256'] and assertions.get('passed') is True
            and assertions.get('tests_run')==10 and assertions.get('failures')==assertions.get('errors')==assertions.get('skipped')==[],
            'original language assertions must pass without skips')
    mcp_raw = regular(evidence/'mcp/report.json', 128 << 20); mcp = decode(mcp_raw)
    sources = {name:{k:value[k] for k in ('commit','tree')} for name,value in source['sources'].items()}
    validate_mcp(mcp,sources,build['files']['hepta-runtime']['sha256'],source['catalog']['sha256'],pin(cold_raw)['sha256'],binding)
    require(mcp.get('client_sha256')==pin(regular(inspector_path))['sha256'], 'original integration driver source binding')
    cold_nested_raw = retain_cold_nested_report(evidence,cold,binding)
    output.mkdir(mode=0o700); bundle=output/'bundle'; bundle.mkdir(mode=0o700)
    files={}
    def stage(name,raw,mode,expected=None):
        require(not name.startswith('/') and all(p not in ('','.','..') for p in name.split('/')) and name not in files,
                'unique contained bundle member required')
        if expected is not None:
            require(pin(raw)=={k:expected[k] for k in ('bytes','sha256')}, 'staged input differs from complete source/build')
        target=bundle/name; target.parent.mkdir(parents=True,exist_ok=True)
        write_new(target,raw,mode); files[name]={**pin(raw),'mode':format(mode,'04o')}
    for name in BINARIES:
        stage('bin/'+name,regular(Path(build_dir)/name),0o755,build['files'][name])
    for row in source['sources']['runtime']['files']:
        if row['path'].startswith('deploy/'):
            stage(row['path'],regular(runtime/row['path']),int(row['mode'],8)&0o777,row)
    for row in source['sources']['hepta']['files']:
        stage('core/source/'+row['path'],regular(core/row['path']),int(row['mode'],8)&0o777,row)
    retained={'build.json':build_raw,'source-before.json':canonical(source),'cold.json':cold_raw,
              'cold-nested.json':cold_nested_raw,
              'language.json':language_raw,'language.assertions.json':assertions_raw,
              'mcp.json':mcp_raw,'mcp-calls.jsonl':regular(evidence/'mcp/calls.jsonl',128 << 20)}
    for name,raw in retained.items():
        stage('qualification/'+name,raw,0o600)
    for profile,admitted in formal_report['profiles'].items():
        directory=formal_dir/admitted['artifact']
        for name,row in admitted['files'].items():
            stage('qualification/formal/'+profile+'/'+name,regular(directory/name),int(row['mode'],8),row)
    formal_report_raw=canonical(formal_report)
    stage('qualification/formal-admission.json',formal_report_raw,0o600)
    stage('core/cold-B3.bin',compiler_raw,0o400,compiler_pin)
    require(snapshot(runtime,core,expected_runtime)==source, 'complete source changed while staging release')
    require(admit_build(runtime,core,expected_runtime,build_dir)[1]==build_raw, 'original build changed while staging release')
    require(formal.admit_all(runtime,core,expected_runtime,formal_dir,source)==formal_report,
            'original six formal profiles changed while staging release')
    require(regular(evidence/'cold.json')==cold_raw and regular(evidence/'language.json',32 << 20)==language_raw
            and retain_cold_nested_report(evidence,cold,binding)==cold_nested_raw
            and regular(evidence/'language.assertions.json')==assertions_raw
            and regular(evidence/'mcp/report.json',128 << 20)==mcp_raw, 'original qualification changed while staging release')
    fresh_fd,fresh_raw,fresh_object = opened_regular(compiler)
    opened.callback(os.close,fresh_fd)
    require(compiler.resolve(strict=True)==compiler
            and identity(compiler.lstat())==identity(os.fstat(compiler_fd))
                ==identity(compiler_object)==identity(os.fstat(fresh_fd))==identity(fresh_object)
            and fresh_raw==compiler_raw and pin(fresh_raw)['sha256']==compiler_sha,
            'original cold compiler object or bytes changed while staging release')
    report={'schema':SCHEMA,'profile':selected['profile'],'sources':sources,
        'source_manifest':pin(canonical(source)),'catalog':source['catalog'],'build':build,
        'qualification':{'cold':pin(cold_raw),'cold_B3':compiler_pin,
            'language':pin(language_raw),'language_assertions':pin(assertions_raw),
            'mcp':pin(mcp_raw),'required_mcp_checks':sorted(MCP_REQUIRED),
            'formal':pin(formal_report_raw),'original_formal_profiles':sorted(formal_report['profiles'])},
        'scope':{'platform':'linux-x86_64-lp64','worker_json_and_journal':'hosted_python',
            'actual_release_binary_qualified':True,'native_hia_scalar_consumers_qualified':True,
            'whole_worker_native':False,'full_language_formally_proved':False,
            'mac_or_android_release_qualified':False,'service_installed':False,'cross_boot_recovery_qualified':False},
        'files':files}
    return bundle,report


def seal_bundle(output, bundle, report):
    files=report['files']
    manifest_raw=canonical(report); write_new(bundle/'manifest.json',manifest_raw)
    write_new(output/'manifest.json',manifest_raw)
    archive_path=output/'hepta-core-runtime-release.tar.gz'
    with archive_path.open('xb') as destination:
        with gzip.GzipFile(filename='',fileobj=destination,mode='wb',mtime=0) as compressed:
            with tarfile.open(fileobj=compressed,mode='w|') as archive:
                for name in sorted([*files,'manifest.json']):
                    raw=regular(bundle/name)
                    if name in files:
                        require(pin(raw)=={k:files[name][k] for k in ('bytes','sha256')}
                                and stat.S_IMODE((bundle/name).stat().st_mode)==int(files[name]['mode'],8),
                                'staged member bytes or mode changed')
                    else:
                        require(raw==manifest_raw and stat.S_IMODE((bundle/name).stat().st_mode)==0o600,
                                'staged manifest bytes or mode changed')
                    info=tarfile.TarInfo('hepta-core-runtime/'+name);info.size=len(raw)
                    info.mode=int(files[name]['mode'],8) if name in files else 0o600
                    info.uid=info.gid=info.mtime=0;archive.addfile(info,io.BytesIO(raw))
    archive_raw=regular(archive_path,1 << 30)
    with tarfile.open(fileobj=io.BytesIO(archive_raw),mode='r:gz') as archive:
        members=archive.getmembers()
        expected_names={'hepta-core-runtime/'+name for name in (*files,'manifest.json')}
        require(len(members)==len(expected_names) and {m.name for m in members}==expected_names,
                'closed release archive membership')
        for member in members:
            require(member.isfile() and member.name.startswith('hepta-core-runtime/'), 'ordinary archive member required')
            name=member.name.removeprefix('hepta-core-runtime/');raw=archive.extractfile(member).read()
            if name=='manifest.json':
                require(raw==manifest_raw, 'archived manifest differs from original manifest')
            else:
                require(pin(raw)=={k:files[name][k] for k in ('bytes','sha256')},
                        'archived member differs from original selected bytes')
            require(raw==regular(bundle/name), 'complete archived bytes differ')
            require(member.mode==(int(files[name]['mode'],8) if name in files else 0o600), 'archived mode differs')
            require(member.uid==member.gid==member.mtime==0, 'archived ownership or time differs')
    require(regular(bundle/'manifest.json')==regular(output/'manifest.json')==manifest_raw
            and stat.S_IMODE((bundle/'manifest.json').stat().st_mode)==0o600
            and stat.S_IMODE((output/'manifest.json').stat().st_mode)==0o600,
            'original release manifest changed before receipt')
    require(regular(archive_path,1 << 30)==archive_raw, 'release archive changed before receipt')
    receipt={'schema':SCHEMA+'.archive','archive':pin(archive_raw),
             'manifest':pin(manifest_raw),'members':len(files)+1,'status':'PACKAGED','scope':report['scope']}
    write_new(output/'archive.json',canonical(receipt)); return receipt


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('select','snapshot','record-build','admit-build','package'))
    parser.add_argument('--runtime',type=Path,required=True);parser.add_argument('--expected-runtime',required=True)
    parser.add_argument('--core',type=Path);parser.add_argument('--output',type=Path)
    parser.add_argument('--source-before',type=Path);parser.add_argument('--build-dir',type=Path)
    parser.add_argument('--evidence',type=Path);parser.add_argument('--restore-executable-modes',action='store_true')
    parser.add_argument('--formal-dir',type=Path)
    args=parser.parse_args()
    require(args.runtime.is_absolute(), 'explicit Runtime root required')
    if args.action=='select':
        selected,raw=contract(args.runtime);source=capture_tree(args.runtime,args.expected_runtime)
        value={'core':selected['core'],'runtime':{k:source[k] for k in ('commit','tree')},'contract':pin(raw)}
    else:
        require(args.core is not None and args.core.is_absolute(), 'explicit Core root required')
        if args.action=='snapshot':
            value=snapshot(args.runtime,args.core,args.expected_runtime);write_new(args.output,canonical(value))
            value={'source_snapshot':pin(canonical(value))}
        elif args.action=='record-build':
            value=record_build(args.runtime,args.core,args.expected_runtime,args.source_before,args.output)
            value={'build_manifest':pin(canonical(value)),'binaries':value['files']}
        elif args.action=='admit-build':
            value,raw=admit_build(args.runtime,args.core,args.expected_runtime,args.build_dir,args.restore_executable_modes)
            value={'build_manifest':pin(raw),'source_unchanged':True}
        else:
            require(args.formal_dir is not None,'all six same-run original formal profiles required')
            value=package(args.runtime,args.core,args.expected_runtime,args.build_dir,args.evidence,args.output,args.formal_dir)
    print(json.dumps(value,sort_keys=True))


if __name__=='__main__':
    main()
