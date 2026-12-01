# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe the entire REA public wire corpus and live native ownership on one build."""
from pathlib import Path
import argparse,json,os,platform,re,subprocess,sys,time,traceback,types
SUPPORT='scripts/qualify_hia_rea_verify_business.py'
SUPPORT_PIN=dict(bytes=17128,sha256='4f5b25bfd94a60ad814cb99a21588da773c290517f329697d00a7f1ee9ad32ad')
INPUT_AUTHOR='authoring/rea_verify_public_inputs_v1/author.py'
STDIO_GATE='tests/hia_native/public_rea_verify/qualify_stdio.py'
FILE_GATE='tests/hia_native/public_rea_verify/qualify_file_boundaries.py'
def require(ok,message):
    if not ok:raise ValueError(message)

def admit_stdio(value,elf):
    require(value['schema']=='hepta.runtime.rea-verify-public-stdio-qualification.v1'
            and value['status']=='PASS' and value['phase']=='all'
            and value['complete_public_gate'] is True,
            'complete actual public stdio gate did not pass')
    require(value['qualified_protocol']=='2025-03-26'
            and value['private_descriptor_calls']==value['emulated_product_results']==0
            and value['original_corpus_rewritten'] is False
            and value['entire_sdk_qualified'] is False and value['all_136_routes_qualified'] is False,
            'original public domain or qualification scope differs')
    require({k:value['public_elf'][k] for k in ('bytes','sha256')}==elf,
            'stdio gate executed a different public executable')
    corpus=value['corpus'];owned=value['ownership']
    require(corpus['record_count']==1583 and corpus['typed_count']==58
            and corpus['business_bytes_equal_original'] is True
            and corpus['resources_equal_baseline'] is True,
            'complete original 1641-record public corpus differs')
    require(owned['concurrent_requests']==owned['actual_threads_observed']==16
            and owned['cancelled_response_discarded'] is True
            and owned['notification_cancellation_preserves_original_handler'] is True
            and owned['eof_transport_closed_while_owned_thread_retained'] is True
            and owned['actual_join_before_natural_exit'] is True,
            'actual native task ownership or original cancellation/EOF behavior differs')
    for process in (corpus['process'],owned['process']):
        require(process['exit_code']==0 and process['unconsumed_response_ids']==[]
                and process['streams']['stderr.bin']['bytes']==0,
                'public process failed, leaked a response, or emitted diagnostics')
def admit_files(value,elf):
    require(value['schema']=='hia.rea-public-file-boundaries.portable.v1'
            and value['status']=='PASS' and value['cases']==32
            and value['public_business_cases']==30 and value['original_config_refused_cases']==2,
            'complete original 32-file public domain differs')
    require({k:value['public_elf'][k] for k in ('bytes','sha256')}==elf
            and value['capture_sha256']=='e5dd5935039b33372ec202c58e93c160a32133879c154686881a43de690dfedc'
            and value['admitted_capture_entries']==547,
            'file gate executable or complete original capture differs')
    require(value['public_text_relocations']==[18,19,20]
            and value['private_anyhow_chain_only_position_relocation']==[21]
            and value['fixture_bytes_modes_and_physical_identities_unchanged'] is True
            and value['all_reachable_public_result_or_error_equal_original'] is True
            and value['all_actual_processes_reaped'] is True
            and value['private_descriptor_calls']==0 and value['product_sources_modified'] is False,
            'actual file outcomes, physical identities, or original prefix proof differs')
    rows=value['rows']
    require(len(rows)==32 and [row['ordinal'] for row in rows]==list(range(32))
            and all(row['passed'] is True for row in rows),
            'complete ordered file gate rows did not pass')
    for row in rows:
        if row['stage']=='configuration-refusal':
            require(row['actual_exit_code']==78 and row['original_config_refusal'] is True
                    and row['public_business_invoked'] is False,
                    'original configuration refusal was bypassed')
        else:
            require(row['stage']=='public-business' and row['public_business_invoked'] is True
                    and row['resources_restored'] is True and row['process']['exit_code']==0,
                    'reachable public file request or resource restoration failed')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('source','build','output','reference-python'):
        parser.add_argument('--'+name,type=Path,required=True)
    for name in ('subject-sha','observer-sha','event-sha','invocation'):
        parser.add_argument('--'+name,required=True)
    args=parser.parse_args()
    require(all(re.fullmatch('[0-9a-f]{40}',value) for value in
                (args.subject_sha,args.observer_sha,args.event_sha))
            and re.fullmatch(r'[0-9]+-[0-9]+',args.invocation),
            'exact actual source/invocation identities required')
    require(sys.flags.isolated==1 and sys.flags.dont_write_bytecode==1 and sys.flags.optimize==0,
            'isolated original interpreter with assertions required')
    require(sys.implementation.name=='cpython' and tuple(sys.version_info)==(3,14,4,'final',0)
            and platform.system()=='Linux' and platform.machine()=='x86_64' and os.geteuid()!=0,
            'original CPython 3.14.4 and unprivileged Linux x86-64 required')
    source,build=args.source.resolve(strict=True),args.build.resolve(strict=True)
    # Do not import a variable support implementation before fixing its entire
    # actual byte identity. The final pin is filled in dependency order.
    import hashlib
    support_raw=(source/SUPPORT).read_bytes()
    require(dict(bytes=len(support_raw),sha256=hashlib.sha256(support_raw).hexdigest())==SUPPORT_PIN,
            'complete admitted business observation support differs')
    support=types.ModuleType('_rea_public_observation_support')
    support.__file__=str(source/SUPPORT)
    exec(compile(support_raw,support.__file__,'exec'),support.__dict__)
    require(support.read(source/SUPPORT)==support_raw,'public support source changed during loading')
    reference=args.reference_python.absolute()
    require(reference==support.CANONICAL_PYTHON and Path(sys.executable).absolute()==reference
            and reference.resolve(strict=True)==reference,'canonical original interpreter required')
    output=args.output.absolute()
    require(not os.path.lexists(output) and not any(p.is_symlink() for p in output.parents)
            and not any(a.is_relative_to(b) or b.is_relative_to(a)
                        for a,b in ((output,source),(output,build))),
            'fresh public output must be independent of both immutable inputs')
    output.mkdir(parents=True,exist_ok=False)
    started=time.monotonic()
    report=dict(schema='hepta.runtime.rea-verify.public-wire-observation.v1',
        status='RUNNING',phase='source_identity',subject_commit=args.subject_sha,
        observer_commit=args.observer_sha,event_commit=args.event_sha,invocation=args.invocation,
        whole_runtime_replaced=False,old_path_removed=False,historical_pass_transferred=False,
        all_136_routes_qualified=False,entire_sdk_qualified=False,
        original_inner_deadlines_changed=False,aggregate_process_timeout_added=False,processes=[])
    def save():
        report['elapsed_seconds']=time.monotonic()-started
        support.write(output/'RESULT.json',report)
    save()
    try:
        require(support.git(source,'HEAD')==args.subject_sha,'actual public checkout head differs')
        report['subject_tree']=support.git(source,'HEAD^{tree}')
        names=[support.BINDING_PATH,support.ADMISSION_PATH,SUPPORT,INPUT_AUTHOR,STDIO_GATE,FILE_GATE]
        source_before={name:support.read(source/name) for name in names}
        producer_raw=support.read(build/'RESULT.json');producer=json.loads(producer_raw)
        support.require_build_identity(producer,args.subject_sha,args.observer_sha,args.event_sha,args.invocation)
        require(producer['subject_tree']==report['subject_tree']
                and producer['source_binding']==support.pin(source_before[support.BINDING_PATH]),
                'complete public producer source identity differs')
        normal_raw=support.read(build/'native-build/BUILD.json')
        admission_raw=support.read(build/'ADMISSION.json')
        require(support.pin(normal_raw)==producer['normal_build_report']
                and support.pin(admission_raw)==producer['actual_build_admission'],
                'complete public producer reports differ')
        normal=json.loads(normal_raw);manifest=Path(normal['manifest']).absolute()
        require(manifest.is_relative_to(build) and manifest.resolve(strict=True)==manifest,
                'actual public manifest escaped its admitted construction')
        manifest_raw=support.read(manifest);interpreter_raw=support.read(reference)
        require(support.pin(manifest_raw)['sha256']==normal['manifest_sha256'],
                'complete actual public manifest differs')
        require(support.pin(source_before[support.ADMISSION_PATH])==
                dict(bytes=support.ADMISSION_BYTES,sha256=support.ADMISSION_SHA256),
                'complete admitted graph reader differs')
        sys.path.insert(0,str(source/'scripts'))
        admission=support.module('_rea_public_admission',source/support.ADMISSION_PATH)
        before=admission.admit_build(source,manifest)
        require(before['elf']==producer['actual_public_binary_pin']
                and before['elf_path']==producer['actual_public_binary']
                and before['source_binding_sha256']==producer['source_binding']['sha256'],
                'public executable differs from this invocation fresh construction')
        report.update(source_binding=producer['source_binding'],producer=support.pin(producer_raw),
            producer_invocation=producer['invocation'],manifest=support.pin(manifest_raw),
            exact_public_binary=before['elf'],qualified_protocol='2025-03-26',
            interpreter=dict(path=str(reference),version=sys.version,**support.pin(interpreter_raw)))
        report['admission_before']=support.write(output/'ADMISSION_BEFORE.json',before)
        (output/'PRODUCER.json').write_bytes(producer_raw)
        (output/'driver.py').write_bytes(support.read(Path(__file__)))
        report['phase']='original_public_inputs'
        save()
        inputs=output/'original-inputs'
        command=[str(reference),'-I','-B',str(source/INPUT_AUTHOR),'--output',str(inputs)]
        def execute(label,argv):
            row=dict(name=label,argv=argv,status='RUNNING',process_timeout_added=False)
            report['processes'].append(row);save();began=time.monotonic()
            stdout=output/(label+'.stdout');stderr=output/(label+'.stderr')
            with stdout.open('xb') as so,stderr.open('xb') as se:
                done=subprocess.run(argv,cwd=source,stdin=subprocess.DEVNULL,stdout=so,stderr=se,check=False)
            row.update(returncode=done.returncode,elapsed_seconds=time.monotonic()-began,
                       stdout=support.pin(support.read(stdout)),stderr=support.pin(support.read(stderr)))
            save()
            require(done.returncode==0,'complete '+label+' process failed; full streams retained')
            row['status']='PASS';save()
            return row
        restore_process=execute('restore-original-inputs',command)
        restore_raw=support.read(inputs/'RESTORED.json');restored=json.loads(restore_raw)
        require(restored['schema']=='hia.rea-public-original-inputs.restored.v1'
                and restored['passed'] is True and restored['files']==547
                and restored['bytes']==57243351
                and restored['capture_sha256']=='e5dd5935039b33372ec202c58e93c160a32133879c154686881a43de690dfedc'
                and restored['complete_original_bytes'] is True
                and restored['original_modes_preserved'] is True,
                'complete original captured bytes or modes were not restored')
        report['original_input_restoration']=support.pin(restore_raw)
        restore_process['restored_manifest']=support.pin(restore_raw)
        elf=Path(before['elf_path'])
        stdio=[str(reference),'-I','-B',str(source/STDIO_GATE),'--elf',str(elf),
            '--original-cases',str(inputs/'public-records/original-cases.jsonl'),
            '--original-public-oracle',str(inputs/'public-records/oracle.stdout'),
            '--original-requests',str(inputs/'public-records/requests.jsonl'),
            '--sdk-public-expected',str(inputs/'sdk58-public-file-oracle/expected.jsonl'),
            '--scheduling-oracle',str(inputs/'scheduling/report.json'),
            '--format-oracles',str(inputs/'format-oracle'),
            '--output',str(output/'stdio'),'--phase','all']
        files=[str(reference),'-I','-B',str(source/FILE_GATE),'--elf',str(elf),
            '--expected-elf-sha256',before['elf']['sha256'],'--inputs',str(inputs),
            '--output',str(output/'files')]
        for label,argv,validator,folder in [('complete-stdio',stdio,admit_stdio,'stdio'),
                                            ('complete-files',files,admit_files,'files')]:
            report['phase']=label;save()
            row=execute(label,argv)
            raw=support.read(output/folder/'report.json');value=json.loads(raw)
            validator(value,before['elf'])
            row['evidence']=support.pin(raw);save()
        report['phase']='source_and_actual_binary_bookends';save()
        after=admission.admit_build(source,manifest)
        require(after==before,'complete original source or actual public graph changed during execution')
        require(all(support.read(source/n)==raw for n,raw in source_before.items())
                and support.read(source/SUPPORT)==support_raw
                and support.read(build/'RESULT.json')==producer_raw
                and support.read(build/'native-build/BUILD.json')==normal_raw
                and support.read(build/'ADMISSION.json')==admission_raw
                and support.read(manifest)==manifest_raw
                and support.read(reference)==interpreter_raw
                and support.read(inputs/'RESTORED.json')==restore_raw
                and support.git(source,'HEAD')==args.subject_sha,
                'complete public observation source, executable, or original evidence changed')
        report['admission_after']=support.write(output/'ADMISSION_AFTER.json',after)
        report.update(status='REA_VERIFY_PUBLIC_WIRE_PASS',phase='complete',
            original_records=1583,original_typed_cases=58,original_file_cases=32,
            original_configuration_refusals=2,actual_concurrent_threads=16,
            complete_original_public_wire_equal=True,actual_native_ownership_qualified=True,
            exact_public_binary=before['elf'])
        save()
    except BaseException as error:
        report.update(status='FAIL',error=repr(error))
        support.write(output/'FAILURE.json',dict(error=repr(error),traceback=traceback.format_exc()))
        save()
        raise
    print(json.dumps({k:report[k] for k in ('status','subject_commit','producer_invocation','original_records','original_typed_cases','original_file_cases','whole_runtime_replaced')},sort_keys=True))
if __name__=='__main__':main()
