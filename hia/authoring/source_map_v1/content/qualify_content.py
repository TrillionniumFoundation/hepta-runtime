#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare unchanged Rust, independent HIA VM and guarded native line indexes."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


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
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta','source','build','oracle','probe','output'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--oracle-build-manifest', type=Path)
    parser.add_argument('--oracle-package', type=Path,
                        default=Path(__file__).resolve().parent.parent/'oracle')
    args = parser.parse_args()
    for name in ('hepta','source','build','oracle','probe'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    captured = {}
    def read(path):
        raw = path.read_bytes()
        require(path not in captured or captured[path] == raw, 'input changed')
        captured[path] = raw
        return raw
    here = Path(__file__).resolve().parent
    read(Path(__file__).resolve())
    read(here/'content_vectors.py')
    spec = importlib.util.spec_from_file_location('content_vectors', here/'content_vectors.py')
    vectors = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vectors)
    source = read(args.source)
    build = json.loads(read(args.build))
    require(build['status']=='PASS' and build['compiler_development_only']
            and build['source']==pin(source), 'build/source mismatch')
    image = Path(build['image_path']).resolve(strict=True)
    require(pin(read(image))==build['image'], 'image differs')
    oracle_id, probe_id = pin(read(args.oracle)), pin(read(args.probe))
    oracle_evidence = verify_oracle(args, read, oracle_id)
    sys.path.insert(0, str(args.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine, _Owner, _View
    program = assemble_program(source)
    entry = program.as_dict()['functions'][0]
    vm_inputs = {}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(args.hepta) and path.is_file():
                vm_inputs[str(path.relative_to(args.hepta))] = pin(read(path))
    cases, requests = vectors.vectors()
    original = subprocess.run([str(args.oracle)],
        input=''.join(json.dumps(x,ensure_ascii=False)+'\n' for x in requests).encode(),
        capture_output=True, timeout=120)
    (args.output/'oracle.stderr.log').write_bytes(original.stderr)
    require(original.returncode==0, original.stderr.decode(errors='replace'))
    references = [json.loads(line) for line in original.stdout.splitlines()]
    require(len(references)==len(requests), 'oracle count differs')
    (args.output/'original-results.json').write_text(
        json.dumps(references,sort_keys=True,ensure_ascii=False,indent=2)+'\n')
    for case, reference in zip(cases, references):
        if reference['ok']:
            require(reference['used_lines']==case['used']+len(case['rows'])
                    and reference['line_count']==len(case['rows'])
                    and reference['utf16_units']==case['units'],
                    ('original metadata',case['label'],reference))
            offsets = [case['rows'][line][0]+column
                if line<len(case['rows']) and column<=case['rows'][line][1] else None
                for line,column in case['reference_positions']]
            require(reference['offsets']==offsets, ('original rows',case['label'],reference))
            case['code'] = 0
            case['offset'] = reference['offsets'][0] if case['enabled'] else None
        else:
            error = reference['error']
            case['code'] = 16 if 'budget is invalid' in error else 17
            require(case['code']==16 or '1000000 indexed lines' in error,
                    ('unclassified original error',error))
            require(reference['used_lines']==case['used'], 'original mutated failed budget')
    results = []
    for index, case in enumerate(cases):
        data, capacity, workspace = case['input'], case['capacity'], case['workspace']
        initial, work_initial = bytes([0xa5])*capacity, bytes([0x5a])*workspace
        expected = bytearray(initial)
        if case['code']==0:
            offset = case['offset']
            expected[:64] = b'HSMI0001'+vectors.q(1,len(case['rows']),case['units'],
                case['used']+len(case['rows']),case['enabled'],int(offset is not None),
                offset if offset is not None else 18446744073709551615)
            for row,(start,length) in enumerate(case['rows']):
                expected[64+row*16:80+row*16] = vectors.q(start,length)
        owners = None
        if case['vm']:
            owners = [_Owner(1,bytearray(data)),_Owner(2,bytearray(initial)),
                      _Owner(3,bytearray(work_initial))]
            vm = _Machine(program,12000000,24<<20,None,128)
            code = vm.invoke(entry,[_View(owners[0],False),
                _View(owners[1],True),_View(owners[2],True)])[0]
            require(code==case['code'], ('VM status',case['label'],code,case['code']))
            require(bytes(owners[0].data)==data and bytes(owners[1].data)==bytes(expected),
                    ('VM input/table/error atomicity',case['label']))
            require(not vm.owners and not vm.chains and vm.loans_started == vm.loans_ended,
                    ('VM leaked owned storage or loans', case['label']))
        directory = args.output/('%04d'%index)
        directory.mkdir()
        (directory/'input.bin').write_bytes(data)
        request = {'format':'flat-x86-64-application-v1',
            'source':str(directory/'input.bin'),'source_sha256':pin(data)['sha256'],
            'image':str(image),'image_sha256':build['image']['sha256'],
            'capacity':capacity,'workspace_size':workspace,
            'output':str(directory/'output.bin'),'workspace':str(directory/'workspace.bin')}
        (directory/'request.json').write_text(json.dumps(request,sort_keys=True,indent=2)+'\n')
        child = subprocess.run([sys.executable,'-I','-B',str(args.probe),
                                str(directory/'request.json')],capture_output=True,timeout=30)
        (directory/'stdout.log').write_bytes(child.stdout)
        (directory/'stderr.log').write_bytes(child.stderr)
        require(child.returncode==0, ('native process',case['label'],child.returncode,
                                     child.stderr.decode(errors='replace')))
        receipt = json.loads(child.stdout)
        output = (directory/'output.bin').read_bytes()
        work = (directory/'workspace.bin').read_bytes()
        require(receipt['abi_status']==0 and receipt['core_u32']==case['code']
                and receipt['result_u64']==case['code'], ('native status',case['label'],receipt))
        require(output==bytes(expected), ('native table/query/error atomicity',case['label']))
        if owners is not None:
            require(work==bytes(owners[2].data), ('native/VM full workspace',case['label']))
        require(receipt['source_unchanged'] and receipt['readonly_source']
                and receipt['sealed_read_execute_image'] and receipt['inaccessible_buffer_boundary_pages'],
                ('guarded native observation',case['label']))
        require(receipt['runner_sha256']==probe_id['sha256']
                and receipt['artifact_sha256']==build['image']['sha256'], 'observer/image drift')
        results.append({'label':case['label'],'code':case['code'],'input':pin(data),
            'output':pin(output),'workspace':pin(work),'native_receipt':pin(child.stdout),
            'original_reference_index':case['reference_index'],'independent_vm':case['vm'],
            'output_complete_exact':True,'error_output_unchanged':case['code']!=0})
        if len(results)%50==0:
            print(json.dumps({'completed_calls':len(results)},sort_keys=True),flush=True)
    for path,raw in captured.items():
        require(path.read_bytes()==raw, 'qualification input drift: '+str(path))
    report = {'schema':'hepta.runtime.source-map-content.qualification.v1','status':'PASS',
        'source':pin(source),'image':build['image'],'oracle':oracle_id,'observer':probe_id,
        'oracle_evidence':oracle_evidence,
        'independent_vm':{'implementation':'Hepta official hia_program_runtime._Machine',
                          'inputs':vm_inputs},
        'original_reference_cases':len(references),'native_calls':len(results),
        'native_vm_complete_buffers':sum(x['independent_vm'] for x in results),
        'maximum_8_mib_text_native_and_rust_only':True,
        'private_boundary_controls':len(results)-len(references),'rows':results,
        'terminal_inputs_rechecked':True,'public_route_registered':False,
        'production_qualified':False,'old_stack_removal_qualified':False}
    (args.output/'RESULT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('status','source','image','original_reference_cases',
        'native_calls','native_vm_complete_buffers','private_boundary_controls')},sort_keys=True),flush=True)


if __name__=='__main__':
    main()
