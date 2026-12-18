"""One bounded HIA compile and 233-call qualification on frozen score bytes.

No Actor, optimization, policy-value recurrence, or production owner change.
"""
from pathlib import Path
import ast,ctypes,datetime,gzip,hashlib,io,json,math,os,platform,resource,stat,struct,sys,time,traceback,zipfile

START=time.monotonic()
PREFIX=b'\xd3'*32;SUFFIX=b'\x7b'*32
COUNTERS={'compile_calls':0,'assembly_calls':0,'emission_calls':0,'compile_wrapper_calls':0,
          'native_calls':0,'native_calls_returned':0,'Actor_calls':0,'optimizer_calls':0,
          'value_DP_passes':0,'new_worlds':0,'new_statistical_slots':0,'model_weight_writes':0}

def need(ok,label):
    if not ok:raise ValueError(label)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def unique(pairs):
    result={}
    for key,value in pairs:
        need(key not in result,'duplicate JSON key');result[key]=value
    return result
def parse(raw):return json.loads(raw,object_pairs_hook=unique)
def stable_read(path,maximum):
    path=Path(path);need(path.is_absolute() and path.resolve()==path,'absolute non-symlink path')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<=before.st_size<=maximum,'bounded single-link source')
        chunks=[];count=0
        while True:
            block=os.read(fd,min(65536,maximum+1-count))
            if not block:break
            count+=len(block);need(count<=maximum,'read bound');chunks.append(block)
        after=os.fstat(fd)
        fields=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_nlink')
        need(all(getattr(before,k)==getattr(after,k) for k in fields),'stable source descriptor')
        raw=b''.join(chunks);need(len(raw)==before.st_size,'complete source bytes');return raw
    finally:os.close(fd)
def write_new(path,raw,mode=0o600):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    try:
        data=memoryview(raw)
        while data:
            count=os.write(fd,data);need(count>0,'output write');data=data[count:]
        os.fsync(fd)
    finally:os.close(fd)
def save(name,value):
    raw=canonical(value)+b'\n';write_new(OUT/name,raw)
    return {'path':name,'bytes':len(raw),'sha256':sha(raw)}
def log(value):
    with (OUT/'ATTEMPTS.jsonl').open('ab') as f:
        f.write(canonical(value)+b'\n');f.flush();os.fsync(f.fileno())
def pin_read(root,pin,maximum=16<<20):
    rel=Path(pin['path']);need(not rel.is_absolute() and '..' not in rel.parts,'contained pin')
    raw=stable_read(root/rel,min(maximum,pin['bytes']))
    need(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'frozen '+str(rel));return raw

def npy_data(raw,shape,dtype,itemsize):
    need(raw[:6]==b'\x93NUMPY' and raw[6:8] in (b'\x01\x00',b'\x02\x00'),'NPY format')
    begin=10 if raw[6]==1 else 12
    length=struct.unpack('<H' if begin==10 else '<I',raw[8:begin])[0]
    need(0<length<=4096,'bounded NPY header')
    header=ast.literal_eval(raw[begin:begin+length].decode('ascii'))
    need(header=={'descr':dtype,'fortran_order':False,'shape':shape},'exact NPY dtype shape order')
    data=raw[begin+length:]
    need(len(data)==math.prod(shape)*itemsize,'exact NPY payload extent');return data

def saved_wire(replay,n,masks):
    with zipfile.ZipFile(io.BytesIO(replay)) as z:
        names={'q.npy','belief.npy','logit.npy','actions.npy'}
        need(set(z.namelist())==names and len(z.namelist())==4,'exact replay members')
        need(all(z.getinfo(k).file_size<=262144 for k in names),'bounded replay members')
        qraw=z.read('q.npy');araw=z.read('actions.npy')
    scores=npy_data(qraw,(n,6),'<f8',8);actions=npy_data(araw,(n,),'|u1',1)
    raw=bytearray(struct.pack('<6Q',int.from_bytes(b'HFARGM01','little'),1,n,6,56,0))
    for i,mask in enumerate(masks):
        words=scores[48*i:48*(i+1)];values=struct.unpack('<6d',words)
        need(all(math.isfinite(x) for x in values),'all six saved scores finite')
        legal=[a for a in range(6) if mask[a]]
        need(actions[i]==max(legal,key=lambda a:values[a]),'original saved numeric first-legal argmax')
        raw.extend(struct.pack('<Q',sum(1<<a for a in legal)));raw.extend(words)
    return bytes(raw),actions,{'q_npy_sha256':sha(qraw),'actions_npy_sha256':sha(araw),
            'q_raw_f64_sha256':sha(scores),'saved_actions_sha256':sha(actions)}

class Guarded:
    def __init__(self,payload):
        self.size=len(payload);self.before=PREFIX+payload+SUFFIX
        self.array=(ctypes.c_ubyte*len(self.before)).from_buffer_copy(self.before)
        self.pointer=ctypes.addressof(self.array)+len(PREFIX)
    def all(self):return bytes(self.array)
    def data(self):return self.all()[len(PREFIX):len(PREFIX)+self.size]
    def canaries(self):
        raw=self.all();return raw[:len(PREFIX)]==PREFIX and raw[-len(SUFFIX):]==SUFFIX

def freeze_case(private,cases,name,raw,size,status,expected=None,override=None,metadata=None):
    ordinal=len(cases);input_path=str(ordinal)+'.input.bin'
    write_new(private/input_path,raw)
    record={'name':name,'path':input_path,'bytes':len(raw),'sha256':sha(raw),
            'output_bytes':size,'expected_status':status,'abi_override':override}
    if expected is not None:
        need(len(expected)==size,'complete expected actions')
        record['expected_path']=str(ordinal)+'.expected.bin';record['expected_sha256']=sha(expected)
        write_new(private/record['expected_path'],expected)
    if metadata:record['source']=metadata
    cases.append(record)

def prepare(p,protocol_raw):
    need(platform.system()=='Linux' and platform.machine()=='x86_64' and sys.byteorder=='little','Linux x86-64')
    need(sys.flags.isolated==sys.flags.no_site==1 and len(os.sched_getaffinity(0))==1,'isolated one-CPU worker')
    need(resource.getrlimit(resource.RLIMIT_CPU)==(60,60),'CPU soft=hard=60')
    need(resource.getrlimit(resource.RLIMIT_AS)==(536870912,536870912),'AS512MiB')
    need(resource.getrlimit(resource.RLIMIT_FSIZE)==(16777216,16777216),'FSIZE16MiB')
    need(not any(k.startswith('HEPTA_HIA_') for k in os.environ),'original compiler owners unselected')
    need(sha(stable_read(Path(sys.executable).resolve(),16<<20))==p['python_sha256'],'frozen Python executable')
    need(sha(stable_read(Path(p['linker_path']).resolve(),16<<20))==p['linker_sha256'],'frozen linker executable')
    need(len({r['path'] for r in p['source_files']})==len(p['source_files']),'unique source pins')
    for row in p['source_files']:pin_read(ROOT,row)
    need(any(x['path']==Path(__file__).name for x in p['source_files']),'worker is frozen')
    closure=stable_read(ROOT/'COMPILER_SOURCE_CLOSURE.json',65536)
    need(sha(closure)==p['compiler_source_closure_sha256'],'compiler closure manifest')
    compiler=OUT/'compiler_snapshot';compiler.mkdir(mode=0o700)
    need(len(p['compiler_files'])==52 and len({r['path'] for r in p['compiler_files']})==52,'complete frozen compiler closure')
    for row in p['compiler_files']:
        raw=pin_read(Path(p['compiler_root']),row)
        destination=compiler/row['path'];destination.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        write_new(destination,raw)

    manifest_raw=stable_read(p['input_manifest'],1<<20)
    need(sha(manifest_raw)==p['input_manifest_sha256'],'original scientific manifest')
    pins={};ledger=[];data_root=Path(p['input_root'])
    for row in parse(manifest_raw)['files']:
        rel=Path(row['path'])
        need(not rel.is_absolute() and '..' not in rel.parts and str(rel) not in pins,'unique contained data pin')
        pins[str(rel)]=row
    def read(rel):
        need(rel in pins,'frozen data pin present')
        raw=pin_read(data_root,pins[rel],8<<20);ledger.append(pins[rel]);return raw
    checkpoint=read('output/candidate_04/CANDIDATE_FROZEN.safetensors')
    need(sha(checkpoint)==p['BP4_sha256'] and len(checkpoint)==17592,'exact BP4 checkpoint identity only')
    index_raw=read('SANITIZED_WORLD_INDEX.json')
    need(sha(index_raw)==p['index_sha256'],'exact full index')
    index=parse(index_raw);entries=index['worlds']
    need(index['world_count']==len(entries)==161 and index['states']==71433,'161 world 71433 state scope')
    need(len({row['key'] for row in entries})==161,'unique world keys')
    private=OUT/'private';private.mkdir(mode=0o700)
    cases=[];actions_all=bytearray();max_rows=0
    for item in entries:
        key=item['key'];need(Path(key).name==key and key not in ('','.','..'),'world key')
        compressed=read('inputs/worlds/'+key+'/WORLD.private.json.gz')
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as f:world_raw=f.read((8<<20)+1)
        need(len(world_raw)<=8<<20,'decompressed world cap');world=parse(world_raw)
        need(set(world)=={'public','states','masks','root','raw_laws'},'original world schema')
        identity=sha(canonical({k:world[k] for k in ('public','states','masks','root','raw_laws')}))
        need(identity==item['state_mask_law_identity'],'complete original world identity')
        n=len(world['states']);masks=world['masks']
        need(1<=n<=4096 and n==item['states'] and len(masks)==n and world['root']==item['root'],'indexed row domain')
        need(item['offset']==len(actions_all),'full global order without missing rows')
        for mask in masks:need(len(mask)==6 and all(type(v) is bool for v in mask) and any(mask),'six-bit legal nonempty mask')
        replay=read('output/candidate_04/replay/'+key+'.npz')
        raw,expected,members=saved_wire(replay,n,masks);actions_all.extend(expected);max_rows=max(max_rows,n)
        freeze_case(private,cases,'BP4_'+key,raw,n,0,expected,metadata={'world':key,'offset':item['offset'],
            'states':n,'state_mask_law_identity':identity,'world_gzip_sha256':sha(compressed),
            'world_json_sha256':sha(world_raw),'replay_sha256':sha(replay),**members})
    need(len(actions_all)==71433 and sha(actions_all)==p['BP4_policy_sha256'],'entire original BP4 policy identity')
    need(len(cases)==161,'exact saved world call count')

    # Pinned local fixture source; it never loads or compares a native kernel.
    sys.path.insert(0,str(ROOT))
    from argmax_cases import fixtures
    control=fixtures();records=[]
    for c in control:
        record={k:v for k,v in c.items() if k not in ('raw','expected')}
        record.update(input_bytes=len(c['raw']),input_sha256=sha(c['raw']))
        if 'expected' in c:record['expected_sha256']=sha(c['expected'])
        records.append(record)
        freeze_case(private,cases,c['name'],c['raw'],c['output_bytes'],c['expected_status'],
                    c.get('expected'),c.get('abi_override'),metadata={'kind':'fixed_boundary_or_refusal_control'})
    declared=parse(stable_read(ROOT/'CONTROL_CASES_FOR_REVIEW.json',65536))
    need(records==declared['cases'] and len(control)==72 and sum(c['expected_status']==0 for c in control)==9,'fixed control bytes and count')
    need(sum(c['output_bytes'] for c in control if c['expected_status']==0)==33328,'exact positive control row count')
    need(len(cases)==233 and len({c['name'] for c in cases})==233,'exact one-pass native inventory')
    freeze=save('INPUTS_FROZEN.json',{'schema':'hepta.hia.f64-first-legal-argmax.input-freeze.v1',
        'status':'ALL_INPUTS_AND_EXPECTATIONS_DURABLE_BEFORE_COMPILE_OR_NATIVE_CALL',
        'protocol_sha256':sha(protocol_raw),'BP4_sha256':sha(checkpoint),'BP4_policy_sha256':sha(actions_all),
        'input_manifest_sha256':sha(manifest_raw),'index_sha256':sha(index_raw),
        'worlds':161,'saved_rows':71433,'max_saved_world_rows':max_rows,'control_calls':72,'positive_control_rows':33328,
        'compiler_source_closure_sha256':sha(closure),'cases':cases,'source_read_ledger':ledger,**COUNTERS})
    return private,cases,compiler,freeze

def native_case(function,private,c,ordinal):
    raw=pin_read(private,c,1<<20);size=c['output_bytes'];override=c['abi_override']
    expected=None
    if c['expected_status']==0:
        expected=stable_read(private/c['expected_path'],4096)
        need(len(expected)==size and sha(expected)==c['expected_sha256'],'frozen expected actions')
    allocation=raw if override!='extent_limit' else raw+bytes((1<<20)+1-len(raw))
    source=Guarded(allocation);output=Guarded(b'\xa5'*size)
    gp,gn,op,on=source.pointer,len(raw),output.pointer,size
    if override=='alias':op=source.pointer+8
    elif override=='null_input':gp=0
    elif override=='null_output':op=0
    elif override=='address_overflow':gp=(1<<64)-16;gn=32
    elif override=='extent_limit':gn=(1<<20)+1
    elif override is not None:raise ValueError('unknown frozen ABI override')
    need(COUNTERS['native_calls']<233,'exact native call cap')
    log({'phase':'before_native_call','ordinal':ordinal,'name':c['name'],'input_sha256':sha(raw),
         'declared_input_bytes':gn,'declared_output_bytes':on,'expected_status':c['expected_status'],
         'abi_override':override,'native_calls_before':COUNTERS['native_calls']})
    started=time.monotonic();COUNTERS['native_calls']+=1
    status=int(function(gp,gn,op,on));COUNTERS['native_calls_returned']+=1
    record={'ordinal':ordinal,'name':c['name'],'status':status,'expected_status':c['expected_status'],
        'input_unchanged':source.all()==source.before,'canaries_unchanged':source.canaries() and output.canaries(),
        'output_sha256':sha(output.data()),'wall_seconds':time.monotonic()-started,'abi_override':override}
    if status==0 and expected is not None:
        record['expected_actions_equal']=output.data()==expected;output_ok=record['expected_actions_equal']
    else:
        record['complete_output_unchanged']=output.all()==output.before;output_ok=record['complete_output_unchanged']
    record['passed']=status==c['expected_status'] and record['input_unchanged'] and record['canaries_unchanged'] and output_ok
    log(dict(record,phase='after_native_call'));return record

def main(protocol_raw):
    p=parse(protocol_raw);private,cases,compiler,freeze=prepare(p,protocol_raw)
    sys.dont_write_bytecode=True;sys.path.insert(0,str(compiler))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    source=stable_read(ROOT/'f64_first_legal_argmax.hepta',65536)
    log({'phase':'before_compile','source_sha256':sha(source),'input_freeze':freeze,**COUNTERS})
    COUNTERS['compile_calls']+=1;COUNTERS['assembly_calls']+=1
    program=assemble_program(source)
    COUNTERS['emission_calls']+=1
    machine=emit_program_machine(program,foreign_buffer_exports=(('hia_f64_first_legal_argmax_v1',1<<20),))
    save('EMISSION_RECEIPT.json',{'exports':list(machine.exports),'expected_exports':['hia_f64_first_legal_argmax_v1'],'source_sha256':sha(source),**COUNTERS})
    need(machine.exports==('hia_f64_first_legal_argmax_v1',),'only declared borrowed export')
    library=OUT/'f64_first_legal_argmax.so';commands=[]
    try:
        COUNTERS['compile_wrapper_calls']+=1
        build=compile_program_machine(machine,program=program,output=library,
                linker=p['linker_path'],timeout_seconds=30,command_log=commands,parent_death_guard=True)
        build_pin=save('BUILD_RECEIPT.json',build)
    finally:save('COMMAND_LOG.json',commands)
    need(build['implementation_sha256']==p['compiler_implementation_sha256'],'frozen compiler implementation')
    need(len(commands)==2 and commands[0]['argv'][-1]=='--version' and '-shared' in commands[1]['argv'],
         'one pinned linker version query and one actual link')
    need(all(c['returncode']==0 and c['status']=='completed' for c in commands),'both linker commands complete')
    kernel=stable_read(library,1<<20);kernel_sha=sha(kernel)
    log({'phase':'compiled_before_first_native_call','kernel_sha256':kernel_sha,'kernel_bytes':len(kernel),**COUNTERS})
    handle=ctypes.CDLL(str(library),mode=os.RTLD_NOW|os.RTLD_LOCAL)
    function=handle.hia_f64_first_legal_argmax_v1
    function.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64]
    function.restype=ctypes.c_uint64
    reports=[]
    try:
        for ordinal,c in enumerate(cases):
            result=native_case(function,private,c,ordinal);reports.append(result)
            need(result['passed'],'native qualification mismatch; preserve, no retry: '+c['name'])
    finally:calls=save('CALL_RESULTS.json',reports)
    need(COUNTERS['native_calls']==COUNTERS['native_calls_returned']==233,'full fixed native qualification')
    need(sha(stable_read(library,1<<20))==kernel_sha,'unchanged compiled ELF')
    return {'schema':'hepta.hia.f64-first-legal-argmax.result.v1','passed':True,
        'input_freeze':freeze,'build':build_pin,'calls':calls,'kernel_sha256':kernel_sha,'kernel_bytes':len(kernel),
        'source_sha256':sha(source),'compiler_implementation_sha256':build['implementation_sha256'],
        'linker_version_processes':1,'linker_build_processes':1,'worlds':161,'saved_BP4_rows':71433,
        'control_calls':72,'positive_control_rows':33328,'BP4_policy_sha256':p['BP4_policy_sha256'],
        'model_admission':False,'native_parameter_forward':False,
        'scope':'Finite saved score words plus legal mask to original first-legal-argmax only. No parameters-to-scores, FP/Reset, quality or NDU admission.',**COUNTERS}

if __name__=='__main__':
    sys.dont_write_bytecode=True
    need(len(sys.argv)==4,'protocol path, SHA and output path required')
    protocol_path,expected_sha,output_path=sys.argv[1:]
    ROOT=Path(__file__).resolve().parent;OUT=Path(output_path);OUT.mkdir(mode=0o700,exist_ok=False)
    try:
        protocol_raw=stable_read(protocol_path,65536);need(sha(protocol_raw)==expected_sha,'protocol SHA')
        result=main(protocol_raw);code=0
    except BaseException as error:
        result={'schema':'hepta.hia.f64-first-legal-argmax.result.v1','passed':False,
            'error':repr(error),'traceback':traceback.format_exc(),**COUNTERS};code=1
    result.update({'wall_seconds':time.monotonic()-START,'completed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'maxrss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'cpu_affinity':sorted(os.sched_getaffinity(0)),
        'rlimit_cpu':resource.getrlimit(resource.RLIMIT_CPU),'rlimit_as':resource.getrlimit(resource.RLIMIT_AS),
        'rlimit_fsize':resource.getrlimit(resource.RLIMIT_FSIZE),'isolated':sys.flags.isolated,'no_site':sys.flags.no_site})
    result['prior_attempt_result_sha256']='5b56faf6f3d872e9c6d343d6b1019c83969e350742e27a86b4ca012ebcd503da'
    result['cumulative_counts_including_export_refusal']={k:COUNTERS[k]+(1 if k in ('compile_calls','assembly_calls','emission_calls') else 0) for k in COUNTERS}
    save('RESULT.json',result);print(json.dumps(result,sort_keys=True,separators=(',',':'),allow_nan=False),flush=True)
    raise SystemExit(code)
