#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare original request checks/SHA, independent HIA VM and guarded native execution."""
import argparse,hashlib,importlib.util,json,re,subprocess,sys,tarfile
from pathlib import Path

def require(ok,message):
    if not ok:
        raise AssertionError(message)
def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

def verify_oracle(args, read, oracle_id):
    if args.oracle_build_manifest is None:
        require(oracle_id['sha256'] ==
                'e45865979897d2b05e8586a29d14f592b03633ba12d5fac66e67ef11395e304e',
                'non-reference oracle requires its verified original-source build manifest')
        return {'kind': 'frozen-original-reference', 'binary': oracle_id}
    manifest = args.oracle_build_manifest.resolve(strict=True)
    report = json.loads(read(manifest))
    package = args.oracle_package.resolve(strict=True)
    source_pins_raw = read(package/'source-pins.json')
    require(pin(source_pins_raw)['sha256'] ==
            '19558fcde1d486cf09703792138be48062571fcb74619526fa62040f4e518d72',
            'original runtime source pins differ')
    source_pins = json.loads(source_pins_raw)
    publication = json.loads(read(package/'publication-manifest.json'))
    require(report['schema'] == 'hepta.runtime.source-map-oracle.build.v1'
            and report['status'] == 'PASS' and report['binary'] == oracle_id
            and report['runtime_source_commit'] == source_pins['runtime_commit']
            and report['source_files'] == source_pins['files']
            and report['toolchain'] == '1.95.0'
            and report['original_parser_prefix'] and report['original_parent_prefix']
            and report['original_tests_unchanged'] and report['original_tests_passed'] == 23,
            'original oracle build claim differs')
    lock = report['dependency_lock']
    require(lock['resolved_dependencies'] == 110
            and lock['every_dependency_exact_original_name_version_source_checksum']
            and lock['original_lock'] == source_pins['files']['Cargo.lock']
            and lock['resolved_lock']['sha256'] ==
                '2410fc6a0353288a81a914e8b54e0e13cdbaddd9cd505a4c8725b8c142a3b297',
            'oracle dependency closure differs')
    package_inputs = {}
    for relative, expected in publication['files'].items():
        path = (package/relative).resolve(strict=True)
        require(path.is_relative_to(package), 'oracle package path leaves its directory')
        raw = read(path)
        require(pin(raw) == expected, 'oracle package input changed: '+relative)
        package_inputs[relative] = raw
    require(report['package_inputs'] == {p: pin(v) for p, v in package_inputs.items()},
            'oracle recipe inputs differ')
    for relative, expected in source_pins['files'].items():
        path = (manifest.parent/'original'/relative).resolve(strict=True)
        require(path.is_relative_to(manifest.parent), 'oracle original path leaves build')
        require(pin(read(path)) == expected, 'frozen original source differs: '+relative)
    test_stdout = read(manifest.parent/'receipts/test-original-source-map.stdout')
    test_stderr = read(manifest.parent/'receipts/test-original-source-map.stderr')
    test_receipt = json.loads(read(manifest.parent/'receipts/test-original-source-map.json'))
    require(test_receipt['returncode'] == 0
            and test_receipt['stdout'] == pin(test_stdout)
            and test_receipt['stderr'] == pin(test_stderr), 'original test receipt differs')
    test_names = lambda raw: sorted(re.findall(
        r'^test (mcp::rea_source_map[^ ]+) \.\.\. ok$', raw.decode(), re.MULTILINE))
    names = test_names(test_stdout)
    require(len(names) == 23 and names == report['test_names']
            and names == test_names(package_inputs['reference/test-original-source-map.stdout'])
            and b'23 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out' in test_stdout,
            'complete original test set differs')
    return {'kind': 'reproduced-original-source', 'manifest': pin(read(manifest)),
            'binary': oracle_id, 'original_tests_passed': 23, 'locked_dependencies': 110}


def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,
            'isolated -I -B without optimization required')
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('hepta','source','build','oracle','oracle-build-manifest','oracle-package','probe','output'):
        p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args()
    for n in ('hepta','source','build','oracle','oracle_build_manifest','oracle_package','probe'):
        setattr(a,n,getattr(a,n).resolve(strict=True))
    a.output.mkdir(parents=True,exist_ok=False)
    captured={}
    def read(path):
        raw=path.read_bytes()
        require(path not in captured or captured[path]==raw,'input changed')
        captured[path]=raw
        return raw
    here=Path(__file__).resolve().parent
    read(Path(__file__).resolve())
    read(here/'request_vectors.py')
    spec=importlib.util.spec_from_file_location('request_vectors',here/'request_vectors.py')
    vectors=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vectors)
    source=read(a.source)
    build=json.loads(read(a.build))
    require(build['status']=='PASS' and build['compiler_development_only']
            and build['source']==pin(source),'build/source mismatch')
    image=Path(build['image_path']).resolve(strict=True)
    require(pin(read(image))==build['image'],'image differs')
    oracle_id,probe_id=pin(read(a.oracle)),pin(read(a.probe))
    oracle_evidence=verify_oracle(a,read,oracle_id)
    # The source closure includes the guarded compiler child, which is loaded as a subprocess.
    child=read(a.hepta/'tools/hia_selfhost_child.py')
    require(pin(child)['sha256']=='da86d7cb653761cc308feee8581e9e9536db8beb990bab32ecf3e51ce92f3b10',
            'original guarded compiler child differs')
    sys.path.insert(0,str(a.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View
    program=assemble_program(source)
    entry=program.as_dict()['functions'][0]
    vm_inputs={}
    for m in tuple(sys.modules.values()):
        filename=getattr(m,'__file__',None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                vm_inputs[str(path.relative_to(a.hepta))]=pin(read(path))
    cases,requests=vectors.vectors()
    raw_requests=''.join(json.dumps(x,ensure_ascii=False)+'\n' for x in requests).encode()
    original=subprocess.run([str(a.oracle)],input=raw_requests,capture_output=True,timeout=120)
    (a.output/'oracle.stderr.log').write_bytes(original.stderr)
    require(original.returncode==0,original.stderr.decode(errors='replace'))
    references=[json.loads(line) for line in original.stdout.splitlines()]
    require(len(references)==len(requests),'original request count differs')
    (a.output/'original-results.json').write_text(json.dumps(references,sort_keys=True,indent=2)+'\n')
    results=[]
    for index,case in enumerate(cases):
        data,capacity,workspace=case['input'],case['capacity'],case['workspace']
        initial,work_initial=bytes([0xa5])*capacity,bytes([0x5a])*workspace
        expected=bytearray(initial)
        reference=None
        if case['reference_index'] is not None:
            reference=references[case['reference_index']]
            if reference['ok']:
                case['code']=0
                require(reference['map_bytes']==len(case['request']['text'].encode()),'Rust byte count differs')
                if case['mode']==1:
                    d,h=vectors.identities(case['request']['text'])
                    require(reference['map_sha256']==d and reference['analysis_sha256']==h,
                            ('independent hashlib differs from Rust',case['label']))
            else:
                require(reference['error'] in vectors.ERRORS,('unclassified original error',case['label'],reference))
                case['code']=vectors.ERRORS[reference['error']]
        if case['code']==0:
            r=case['request']
            expected[:64]=b'HSRO0001'+vectors.q(1,case['mode'],len(r['text'].encode()),
                vectors.COLLECTIONS.index(r['collection']),r['offset'],r['limit'],
                int(r['generated_position'] is not None))
            if case['mode']==1:
                expected[64:192]=(reference['map_sha256']+reference['analysis_sha256']).encode()
        owners=None
        if case['vm']:
            owners=[_Owner(1,bytearray(data)),_Owner(2,bytearray(initial)),_Owner(3,bytearray(work_initial))]
            vm=_Machine(program,12000000,24<<20,None,128)
            code=vm.invoke(entry,[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])[0]
            require(code==case['code'],('VM status',case['label'],code,case['code']))
            require(bytes(owners[0].data)==data and bytes(owners[1].data)==bytes(expected),
                    ('VM digest/output/error atomicity',case['label']))
            require(not vm.owners and not vm.chains and vm.loans_started==vm.loans_ended,
                    ('VM ownership leak',case['label']))
        directory=a.output/('%04d'%index)
        directory.mkdir()
        (directory/'input.bin').write_bytes(data)
        request={'format':'flat-x86-64-application-v1','source':str(directory/'input.bin'),
            'source_sha256':pin(data)['sha256'],'image':str(image),'image_sha256':build['image']['sha256'],
            'capacity':capacity,'workspace_size':workspace,'output':str(directory/'output.bin'),
            'workspace':str(directory/'workspace.bin')}
        (directory/'request.json').write_text(json.dumps(request,sort_keys=True,indent=2)+'\n')
        child_result=subprocess.run([sys.executable,'-I','-B',str(a.probe),str(directory/'request.json')],
                                    capture_output=True,timeout=30)
        (directory/'stdout.log').write_bytes(child_result.stdout)
        (directory/'stderr.log').write_bytes(child_result.stderr)
        require(child_result.returncode==0,('native process',case['label'],child_result.returncode,
                                           child_result.stderr.decode(errors='replace')))
        receipt=json.loads(child_result.stdout)
        output=(directory/'output.bin').read_bytes()
        work=(directory/'workspace.bin').read_bytes()
        require(receipt['abi_status']==0 and receipt['core_u32']==case['code']
                and receipt['result_u64']==case['code'],('native status',case['label'],receipt))
        require(output==bytes(expected),('native digest/output/error atomicity',case['label']))
        if owners is not None:
            require(work==bytes(owners[2].data),('native/VM complete workspace',case['label']))
        require(receipt['source_unchanged'] and receipt['readonly_source']
                and receipt['sealed_read_execute_image'] and receipt['inaccessible_buffer_boundary_pages'],
                ('native observation guards',case['label']))
        require(receipt['runner_sha256']==probe_id['sha256']
                and receipt['artifact_sha256']==build['image']['sha256'],'observer/image drift')
        results.append({'label':case['label'],'code':case['code'],'input':pin(data),'output':pin(output),
            'workspace':pin(work),'native_receipt':pin(child_result.stdout),'native_elapsed_ns':receipt['native_elapsed_ns'],
            'original_reference_index':case['reference_index'],'independent_vm':case['vm'],
            'output_complete_exact':True,'error_output_unchanged':case['code']!=0})
        if len(results)%25==0:
            print(json.dumps({'completed_calls':len(results)},sort_keys=True),flush=True)
    for path,raw in captured.items():
        require(path.read_bytes()==raw,'qualification input drift: '+str(path))
    require(set(x['code'] for x in results if x['original_reference_index'] is not None)==set(range(16,23))|{0},
            'not every original prelude error observed')
    archive=a.output/'native-cases.tar.gz'
    with tarfile.open(archive,'w:gz',compresslevel=6) as tar:
        for directory in sorted(a.output.iterdir()):
            if directory.is_dir() and directory.name.isdigit():
                tar.add(directory,arcname=directory.name)
    report={'schema':'hepta.runtime.source-map-request.qualification.v1','status':'PASS',
        'source':pin(source),'image':build['image'],'oracle':oracle_id,'observer':probe_id,
        'oracle_evidence':oracle_evidence,'independent_vm':{'implementation':'Hepta official hia_program_runtime._Machine',
            'inputs':vm_inputs},'original_reference_cases':len(references),'native_calls':len(results),
        'native_vm_complete_buffers':sum(x['independent_vm'] for x in results),
        'private_boundary_controls':sum(x['original_reference_index'] is None for x in results),
        'original_error_kinds':7,'exact_8_mib_identity_native_and_rust':True,
        'cases_archive':pin(archive.read_bytes()),'original_requests':pin(raw_requests),'rows':results,
        'terminal_inputs_rechecked':True,'public_route_registered':False,'production_qualified':False,
        'whole_runtime_replaced':False,'old_stack_removal_qualified':False}
    (a.output/'RESULT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('status','source','image','original_reference_cases','native_calls',
        'native_vm_complete_buffers','private_boundary_controls','cases_archive')},sort_keys=True),flush=True)

if __name__=='__main__':
    main()
