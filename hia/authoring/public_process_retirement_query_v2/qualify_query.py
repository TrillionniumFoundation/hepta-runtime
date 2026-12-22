#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare current query semantics with unchanged, pinned reference ASTs."""
if not __debug__:
    raise SystemExit('optimized Python disables development checks; run without -O/-OO')
import argparse, ast, hashlib, json, re, struct, subprocess, sys
from pathlib import Path
PIN=lambda b: {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
Q=lambda *v:struct.pack('<'+'Q'*len(v),*v)
REFERENCE_BLOB='cac6226d7b883c1092eea5f595e304f5880d03a5'
PROBE_SHA='e73687ae27043645847082b2141e77c9b314f5de4be98c7cf0dc80be7d125c78'
ERRORS={'RETIREMENT_QUERY_NOT_OBJECT':16,'RETIREMENT_ORIGINAL_BINDING_INVALID':17,'RETIREMENT_EXPLICIT_SCOPE_REQUIRED':18,
        'RETIREMENT_CURRENT_QUALIFICATION_REQUIRED':19,'RETIREMENT_QUALIFIED_HELPER_REQUIRED':20}
FRAME,CAPACITY,JSON_ERROR,LIMIT,DUPLICATE=range(0xffffffe0,0xffffffe5)
SIZE=131072
def require(ok,message):
    if not ok:raise AssertionError(message)
def encoded(value):
    return json.dumps(value,sort_keys=True,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode()
def request(raw,mode):
    return b'HRLTQ002'+Q(2,mode,len(raw))+raw
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('hepta','build','probe','output'):p.add_argument('--'+n,type=Path,required=True)
    args=p.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode,'isolated -I -B required')
    args.hepta=args.hepta.resolve(strict=True);args.build=args.build.resolve(strict=True);args.probe=args.probe.resolve(strict=True)
    args.output.mkdir(parents=True,exist_ok=False);args.output=args.output.resolve(strict=True)
    captured={}
    def read(path):
        path=path.resolve(strict=True);raw=path.read_bytes()
        require(path not in captured or captured[path]==raw,'input changed')
        captured[path]=raw;return raw
    read(Path(__file__));probe_raw=read(args.probe)
    require(PIN(probe_raw)['sha256']==PROBE_SHA,'original observer differs')
    build=json.loads(read(args.build));base=args.build.parent
    require(build['status']=='PASS' and not build['production_qualified'],'build domain differs')
    original=read(base/'authoring/original-reference.py')
    require(hashlib.sha1(b'blob '+str(len(original)).encode()+b'\0'+original).hexdigest()==REFERENCE_BLOB,'current reference differs')
    for n,identity in build['inputs'].items():require(PIN(read(base/'authoring'/n))==identity,'author input changed')
    source=read(base/'generated/retirement_query_v2.hepta');image=Path(build['image_path']).resolve(strict=True)
    require(PIN(source)==build['source'] and PIN(read(image))==build['image'],'component differs')
    require(build['receipt']['status']=='returned' and build['receipt']['abi_status']==0 and build['receipt']['source_unchanged']
            and build['receipt']['forbidden_compiler_modules_loaded']==[],'compiler receipt refused')
    tree=ast.parse(original)
    functions=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in
               ('_retirement_fail','_retirement_validate_query','_retirement_qualification')]
    require(len(functions)==3,'current pure functions changed')
    constant_names={'RETIREMENT_HELPER_SHA256','RETIREMENT_CURRENT_PROFILE',
        'RETIREMENT_CURRENT_HELPER_SHA256','RETIREMENT_CURRENT_CLOSURE_SHA256',
        '_RETIREMENT_BINDING_KEYS','_RETIREMENT_CURRENT_QUALIFICATION',
        '_RETIREMENT_PREVIOUS_QUALIFICATION','_RETIREMENT_RETAINED_QUALIFICATION',
        '_RETIREMENT_PRE_DIAGNOSTIC_QUALIFICATION'}
    assignments=[n for n in tree.body if isinstance(n,ast.Assign)
        and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id in constant_names]
    require({n.targets[0].id for n in assignments}==constant_names,'current constants changed')
    namespace={'re':re}
    exec(compile(ast.Module(body=assignments+functions,type_ignores=[]),'<pinned-current-query>','exec'),namespace)
    constants={name:namespace[name] for name in constant_names}
    def expected(value,mode):
        try:namespace['_retirement_validate_query'](value,management=bool(mode))
        except RuntimeError as error:
            require(str(error) in ERRORS,'unknown original failure');return ERRORS[str(error)]
        return 0
    sys.path.insert(0,str(args.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Owner,_View
    from tests.hia_independent_vm import IndependentMachine
    program=assemble_program(source);read(args.hepta/'tests/hia_independent_vm.py');rows=[]
    def execute(label,wire,wanted,mode=None,output=None,workspace=None,reference_case=False):
        output=bytes([0xa5])*SIZE if output is None else output
        workspace=bytes([0x5a])*SIZE if workspace is None else workspace
        owners=[_Owner(1,bytearray(wire)),_Owner(2,bytearray(output)),_Owner(3,bytearray(workspace))]
        machine=IndependentMachine(program,8_000_000,8<<20,None,128)
        code=machine.invoke(machine.functions['f0'],[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])[0]
        require(code==wanted,('reference/VM mismatch',label,code,wanted))
        require(bytes(owners[0].data)==wire,'VM changed readonly input')
        directory=args.output/f'{len(rows):04d}';directory.mkdir()
        for n,b in (('input.bin',wire),('output-initial.bin',output),('workspace-initial.bin',workspace)):(directory/n).write_bytes(b)
        call={'format':'flat-x86-64-continuation-v1','source':str(directory/'input.bin'),'source_sha256':PIN(wire)['sha256'],
            'image':str(image),'image_sha256':build['image']['sha256'],'capacity':len(output),'workspace_size':len(workspace),
            'output_initial':str(directory/'output-initial.bin'),'output_initial_sha256':PIN(output)['sha256'],
            'workspace_initial':str(directory/'workspace-initial.bin'),'workspace_initial_sha256':PIN(workspace)['sha256'],
            'output':str(directory/'output.bin'),'workspace':str(directory/'workspace.bin')}
        (directory/'request.json').write_text(json.dumps(call,sort_keys=True,indent=2)+'\n')
        child=subprocess.run([sys.executable,'-I','-B',str(args.probe),str(directory/'request.json')],capture_output=True,timeout=20)
        (directory/'stdout.log').write_bytes(child.stdout);(directory/'stderr.log').write_bytes(child.stderr)
        require(child.returncode==0,(label,child.stderr.decode(errors='replace')))
        receipt=json.loads(child.stdout);actual=(directory/'output.bin').read_bytes();work=(directory/'workspace.bin').read_bytes()
        require(receipt['core_u32']==wanted and receipt['abi_status']==0,('native result',label))
        require(actual==bytes(owners[1].data) and work==bytes(owners[2].data),('complete native/VM buffers differ',label))
        require(receipt['source_unchanged'] and receipt['readonly_source'] and receipt['sealed_read_execute_image']
            and receipt['inaccessible_buffer_boundary_pages'] and receipt['explicit_initial_buffers_verified'],'guarded observation incomplete')
        require(receipt['runner_sha256']==PROBE_SHA and receipt['artifact_sha256']==build['image']['sha256'],'observer/image drift')
        rows.append({'label':label,'mode':mode,'code':wanted,'input':PIN(wire),'output':PIN(actual),'workspace':PIN(work),
            'receipt':PIN(child.stdout),'original_query_semantics_compared':reference_case,'full_native_vm_buffers_exact':True})
        if len(rows)%25==0:print(json.dumps({'completed_calls':len(rows)}),flush=True)
        return actual,work

    helper=constants['RETIREMENT_HELPER_SHA256']
    base_query=dict(job_id='Ab_9-z',request_digest='ab'*32,job_dir='/owned/jobs/Ab_9-z',unit='hepta-runtime-job-Ab_9-z',
        host_alias='ai395',original_launch_state='launch_unknown',old_start_helper_sha256=helper,acknowledge_historical_unknown=True)
    cases=[]
    def add(label,value,modes=(0,1)):
        for mode in modes:cases.append((label+'-'+str(mode),value,mode))
    add('valid',base_query)
    for value in (None,[],1,True,'text',1.5):add('non-object-'+str(len(cases)),value)
    missing=object()
    for field in ('job_id','request_digest','job_dir','unit'):
        for index,value in enumerate((missing,None,False,1,[],{},'')):
            altered=dict(base_query)
            if value is missing:altered.pop(field)
            else:altered[field]=value
            add(field+'-type-'+str(index),altered)
    for index,value in enumerate(('a','Z','_','-','a'*128,'','a'*129,'.','a/b','中','a\n')):
        add('job-ascii-'+str(index),dict(base_query,job_id=value,job_dir='/jobs/'+value,unit='hepta-runtime-job-'+value))
    for index,value in enumerate(('0'*64,'f'*64,'A'*64,'g'*64,'a'*63,'a'*65)):
        add('digest-'+str(index),dict(base_query,request_digest=value))
    jid=base_query['job_id']
    directories=['/jobs/'+jid,'///jobs/'+jid,'/owned//jobs/'+jid,'/路径/jobs/'+jid,'/nul\0/jobs/'+jid,
        '/line\n/jobs/'+jid,'/.../jobs/'+jid,'/./jobs/'+jid,'/x/../jobs/'+jid,'/jobs/'+jid+'/',
        'jobs/'+jid,'/x/jobs//'+jid,'/x/jobs/foreign']
    for index,value in enumerate(directories):add('directory-'+str(index),dict(base_query,job_dir=value))
    for index,value in enumerate(('hepta-runtime-job-'+jid+'-','hepta-runtime-job-foreign','hepta-runtime-job','hepta-runtime-job-')):
        add('unit-'+str(index),dict(base_query,unit=value))
    for field in ('host_alias','original_launch_state','old_start_helper_sha256','acknowledge_historical_unknown'):
        for index,value in enumerate((missing,None,False,1,[],{},'bad')):
            altered=dict(base_query)
            if value is missing:altered.pop(field)
            else:altered[field]=value
            add('scope-'+field+'-'+str(index),altered)
    for index,value in enumerate(('a'*64,'a'*65,'中文','','x/y','-_AZ09')):
        add('host-alias-'+str(index),dict(base_query,host_alias=value))
    for index,value in enumerate((None,False,1.5,{'nested':[True,2.5]},'unknown')):
        add('unknown-field-'+str(index),dict(base_query,extra=value))
    add('observation-offsets',dict(base_query,stdout_offset=0,stderr_offset=0,limit=None))
    add('four-binding-keys', {key: base_query[key] for key in ('job_id','request_digest','job_dir','unit')})
    for index,value in enumerate((1.0,'true')):
        add('acknowledgement-non-boolean-'+str(index),dict(base_query,acknowledge_historical_unknown=value))
    for field in ('host_alias','original_launch_state','old_start_helper_sha256','acknowledge_historical_unknown'):
        altered=dict(base_query);altered.pop(field);altered['unknown_replacement']=True
        add('eight-members-wrong-key-set-'+field,altered)
    add('adjacent-objects-reuse-key',dict(base_query,extra=[{'same':1},{'same':2}]))

    current_query={key:value for key,value in base_query.items() if key!='old_start_helper_sha256'}
    current_query.update(constants['_RETIREMENT_CURRENT_QUALIFICATION'])
    add('current-valid',current_query)
    for field in constants['_RETIREMENT_CURRENT_QUALIFICATION']:
        for index,value in enumerate((missing,None,False,1,[],{},'','bad',helper)):
            altered=dict(current_query)
            if value is missing:altered.pop(field)
            else:altered[field]=value
            add('current-qualification-'+field+'-'+str(index),altered)
    for field in ('job_id','request_digest','job_dir','unit',
                  'host_alias','original_launch_state','acknowledge_historical_unknown'):
        for index,value in enumerate((missing,None,False,1,[],{},'')):
            altered=dict(current_query)
            if value is missing:altered.pop(field)
            else:altered[field]=value
            add('current-common-field-'+field+'-'+str(index),altered)
    for field in constants['_RETIREMENT_CURRENT_QUALIFICATION']:
        altered=dict(current_query);altered.pop(field);altered['unknown_replacement']=True
        add('current-eleven-members-wrong-key-set-'+field,altered)
    for key in ('_RETIREMENT_PREVIOUS_QUALIFICATION','_RETIREMENT_RETAINED_QUALIFICATION',
                '_RETIREMENT_PRE_DIAGNOSTIC_QUALIFICATION'):
        retained=dict(current_query);retained.update(constants[key])
        add('retained-tuple-cannot-mint-'+key,retained)
        add('retained-tuple-cannot-fall-back-'+key,dict(retained,old_start_helper_sha256=helper))
    add('current-and-legacy-scope-is-not-closed',dict(current_query,old_start_helper_sha256=helper))
    add('wrong-profile-legacy-qualified-but-extra-scope',dict(base_query,retirement_profile='wrong'))
    add('exact-profile-takes-precedence-over-valid-legacy',dict(base_query,
        retirement_profile=constants['RETIREMENT_CURRENT_PROFILE']))
    add('current-qualification-precedes-bad-ack',dict(current_query,
        qualified_current_start_helper_sha256='wrong',acknowledge_historical_unknown=False))
    add('legacy-qualification-precedes-bad-ack',dict(base_query,
        old_start_helper_sha256='wrong',acknowledge_historical_unknown=False))
    for field in ('job_id','request_digest','job_dir','unit'):
        add('binding-precedes-current-qualification-'+field,dict(current_query,
            **{field:None,'qualified_current_start_helper_sha256':'wrong'}))
        add('binding-precedes-legacy-qualification-'+field,dict(base_query,
            **{field:None,'old_start_helper_sha256':'wrong'}))
    add('current-observation-offsets',dict(current_query,stdout_offset=0,stderr_offset=0,limit=None))
    add('current-unknown-nested-field',dict(current_query,extra={'same':[True,{'same':2}]}))
    for value in (1.0,'true'):
        add('current-acknowledgement-is-not-bool-'+str(value),dict(current_query,acknowledge_historical_unknown=value))
    for label,value,mode in cases:execute(label,request(encoded(value),mode),expected(value,mode),mode,reference_case=True)
    for mode in (0,1):
        raw=json.dumps(dict(base_query,job_dir='/路径/jobs/'+jid),ensure_ascii=True,indent=2).encode()
        execute('escaped-and-whitespace-'+str(mode),request(raw,mode),expected(json.loads(raw),mode),mode,reference_case=True)
    raw_cases=[
        ('reordered-keys',json.dumps(dict(reversed(list(base_query.items()))),separators=(',',':')).encode()),
        ('escaped-known-key',encoded(base_query).replace(b'"job_id":',b'"job\\u005fid":')),
        ('escaped-job-slashes',encoded(base_query).replace(b'/jobs/',b'\\/jobs\\/')),
        ('escaped-dot-segment',encoded(dict(base_query,job_dir='/./jobs/'+jid)).replace(b'/./',b'/\\u002e/')),
        ('escaped-dotdot-segment',encoded(dict(base_query,job_dir='/../jobs/'+jid)).replace(b'/../',b'/\\u002e\\u002e/')),
        ('acknowledgement-exponent-one',encoded(base_query).replace(b'"acknowledge_historical_unknown":true',b'"acknowledge_historical_unknown":1e0')),
        ('large-exponent-irrelevant',encoded(dict(base_query,extra=0)).replace(b'"extra":0',b'"extra":1e9999')),
    ]
    for point in (0x10000,0x10ffff):
        value=dict(base_query,job_dir='/'+chr(point)+'/jobs/'+jid)
        raw_cases.append(('non-bmp-utf8-'+str(point),encoded(value)))
        raw_cases.append(('non-bmp-surrogate-pair-'+str(point),json.dumps(value,ensure_ascii=True,separators=(',',':')).encode()))
    raw_cases.extend([
        ('current-reordered-keys',json.dumps(dict(reversed(list(current_query.items()))),separators=(',',':')).encode()),
        ('current-escaped-profile-key',encoded(current_query).replace(b'"retirement_profile":',b'"retirement\\u005fprofile":')),
        ('current-escaped-profile-value',encoded(current_query).replace(b'hepta.launch-retirement-qualified-helpers.v2',b'hepta.launch-retirement-qualified-helpers.\\u00762')),
        ('current-escaped-helper',encoded(current_query).replace(constants['RETIREMENT_CURRENT_HELPER_SHA256'].encode(),
            b'\\u0036'+constants['RETIREMENT_CURRENT_HELPER_SHA256'][1:].encode())),
    ])
    for label,raw in raw_cases:
        for mode in (0,1):
            execute(label+'-'+str(mode),request(raw,mode),expected(json.loads(raw),mode),mode,reference_case=True)
    good=request(encoded(base_query),1)
    malformed=[('empty',b''),('short',good[:31]),('magic',b'INVALID!'+good[8:]),('version',good[:8]+Q(1)+good[16:]),
        ('old-private-abi',b'HRLTQ001'+Q(1)+good[16:]),('mode',good[:16]+Q(2)+good[24:]),('length',good[:24]+Q(1)+good[32:]),('input-limit',request(b' '*65533+b'null',0))]
    for label,raw in malformed:execute('frame-'+label,raw,FRAME)
    for size in (0,31,SIZE-1,SIZE+1):
        execute('output-capacity-'+str(size),good,CAPACITY,output=bytes([0xa5])*size)
        execute('workspace-capacity-'+str(size),good,CAPACITY,workspace=bytes([0x5a])*size)
    parser_cases=[('syntax',b'{',JSON_ERROR),('invalid-utf8',b'"\xff"',JSON_ERROR),
        ('duplicate',b'{"job_id":"a","job_id":"b"}',DUPLICATE),
        ('escaped-duplicate',b'{"job_id":"a","job\\u005fid":"b"}',DUPLICATE),
        ('nested-escaped-duplicate',b'{"extra":{"same":1,"sa\\u006de":2}}',DUPLICATE),
        ('lone-high-surrogate',b'"\\ud800"',JSON_ERROR),
        ('lone-low-surrogate',b'"\\udc00"',JSON_ERROR),
        ('utf8-surrogate',b'"\xed\xa0\x80"',JSON_ERROR),
        ('overlong-utf8',b'"\xc0\xaf"',JSON_ERROR),
        ('nonstandard-nan',b'NaN',JSON_ERROR),('nonstandard-infinity',b'Infinity',JSON_ERROR),
        ('nodes-over',encoded([0]*512),LIMIT),('depth-over',b'['*65+b'0'+b']'*65,LIMIT),
        ('depth-scalar-exact',b'['*64+b'0'+b']'*64,16),
        ('depth-empty-65',b'['*65+b']'*65,16),
        ('depth-empty-66',b'['*66+b']'*66,LIMIT),
        ('nodes-exact',encoded([0]*511),16),('wire-exact',b' '*65532+b'null',16)]
    for label,raw,code in parser_cases:execute('parser-'+label,request(raw,0),code)
    last_o,last_w=None,None
    for index,(value,mode) in enumerate(((base_query,1),(dict(base_query,acknowledge_historical_unknown=1),1),
            (dict(base_query,extra=42),0),(current_query,1),
            (dict(current_query,qualified_current_start_helper_sha256='wrong'),1),({},1),(base_query,0))):
        last_o,last_w=execute('reused-buffers-'+str(index),request(encoded(value),mode),expected(value,mode),mode,
            output=last_o,workspace=last_w,reference_case=True)
    for path,raw in captured.items():require(path.read_bytes()==raw,'terminal input changed')
    report={'schema':'hepta.runtime.retirement-query-current.native-equivalence.v1','status':'PASS','native_calls':len(rows),
        'original_query_comparisons':sum(r['original_query_semantics_compared'] for r in rows),'independent_vm_full_buffers':len(rows),
        'input_readonly_and_image_sealed':True,'same_physical_buffers_claimed':False,'prior_buffer_bytes_restored':True,
        'original_query_ast_only_executed':True,
        'qualification_retained_argument':False,'current_and_legacy_management_queries_compared':True,
        'retained_fence_tuples_refused_for_new_management':True,'qualification_precedes_closed_scope':True,
        'reference_git_blob':REFERENCE_BLOB,'error_codes_observed':sorted({r['code'] for r in rows}),'filesystem_owner_executed':False,'original_reference':PIN(original),
        'source':build['source'],'image':build['image'],'strict_native_json_profile':{'maximum_bytes':65536,'maximum_nodes':512,'maximum_depth':64,
            'unicode_scalar_values':True,'decoded_duplicate_keys':'reject_within_each_object',
            'depth_rule':'retained preflight rejects depth > 64 before entering each value; an empty container adds no child value'},
        'unicode_scalar_json_domain':True,'arbitrary_python_object_domain_claimed':False,'compiler_development_only':True,
        'public_route_registered':False,'fence_owner_implemented':False,'production_qualified':False,'old_stack_removal_qualified':False,
        'terminal_inputs_rechecked':True,'observations':rows,'inputs':{str(path):PIN(raw) for path,raw in captured.items()}}
    (args.output/'RESULT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('status','native_calls','original_query_comparisons')},sort_keys=True),flush=True)

if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
