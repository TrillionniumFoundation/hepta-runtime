"""One supplied-policy closure check; no Actor, solver, DP, edit or compilation.
All 322 graph/oracle pairs freeze before the first already-qualified HIA call.
"""
from pathlib import Path
import ast,ctypes,datetime,gzip,hashlib,io,json,math,os,platform,resource,stat,struct,sys,time,traceback,zipfile
START=time.monotonic();PREFIX=b'\xd3'*32;SUFFIX=b'\x7b'*32
COUNTERS={'native_calls':0,'native_calls_returned':0,'actor_calls':0,'solver_calls':0,'value_dp_calls':0,'model_weight_writes':0,'compiler_calls':0}
def need(v,s):
    if not v:raise ValueError(s)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def unique(pairs):
    out={}
    for k,v in pairs:need(k not in out,'duplicate JSON key');out[k]=v
    return out
def parse(b):return json.loads(b,object_pairs_hook=unique)
def stable_read(path,maximum):
    path=Path(path);need(path.is_absolute() and path.resolve()==path,'absolute nonsymlink input')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd);need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<=before.st_size<=maximum,'bounded single-link input')
        blocks=[];count=0
        while True:
            b=os.read(fd,min(65536,maximum+1-count))
            if not b:break
            blocks.append(b);count+=len(b);need(count<=maximum,'input extent bound')
        after=os.fstat(fd);fields=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_nlink')
        need(all(getattr(before,k)==getattr(after,k) for k in fields),'stable input descriptor')
        raw=b''.join(blocks);need(len(raw)==before.st_size,'complete input');return raw
    finally:os.close(fd)
def write_new(path,raw,mode=0o600):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    try:
        view=memoryview(raw)
        while view:
            n=os.write(fd,view);need(n>0,'output write');view=view[n:]
        os.fsync(fd)
    finally:os.close(fd)
def save(name,value):
    raw=canonical(value)+b'\n';write_new(OUT/name,raw);return {'path':name,'bytes':len(raw),'sha256':sha(raw)}
def log(value):
    with (OUT/'NATIVE_ATTEMPTS.jsonl').open('ab') as f:f.write(canonical(value)+b'\n');f.flush();os.fsync(f.fileno())
def npy(raw,shape,dtype):
    need(raw[:6]==b'\x93NUMPY' and raw[6:8] in (b'\x01\x00',b'\x02\x00'),'NPY version')
    start=10 if raw[6]==1 else 12;size=struct.unpack('<H' if start==10 else '<I',raw[8:start])[0]
    need(0<size<=4096,'NPY header');header=ast.literal_eval(raw[start:start+size].decode('ascii'))
    need(header=={'descr':dtype,'fortran_order':False,'shape':shape},'exact NPY schema')
    data=raw[start+size:];count=math.prod(shape)
    if dtype=='|u1':need(len(data)==count,'complete actions');return tuple(data),sha(raw)
    need(dtype=='<f8' and len(data)==8*count,'complete binary64 scores');v=struct.unpack('<'+'d'*count,data)
    need(all(math.isfinite(x) for x in v),'finite saved scores');return v,sha(raw)
def saved_policy(raw,n,masks):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names={'q.npy','belief.npy','logit.npy','actions.npy'}
        need(set(z.namelist())==names and len(z.namelist())==4,'exact saved replay members')
        need(all(z.getinfo(k).file_size<=100000 for k in names),'bounded replay arrays')
        actions,ah=npy(z.read('actions.npy'),(n,),'|u1');scores,qh=npy(z.read('q.npy'),(n,6),'<f8')
    for i,a in enumerate(actions):
        legal=[j for j in range(6) if masks[i][j]]
        need(legal and a==max(legal,key=lambda j:scores[6*i+j]),'saved first legal argmax; no Actor recomputation')
    return list(actions),{'actions_npy_sha256':ah,'q_npy_sha256':qh}
def bitmap(n,indices):
    raw=bytearray((n+7)//8)
    for i in indices:need(type(i) is int and 0<=i<n,'bitmap index');raw[i//8]|=1<<(i%8)
    return bytes(raw)
def raw_stack_closure(edges,actions,root):
    """Stack/set traversal of unsorted original JSON, not the packed native buffer."""
    seen,stack={root},[root]
    while stack:
        i=stack.pop();a=actions[i]
        if a in (0,4,5):continue
        for p,child,_fee in edges[i][a-1]:
            if float(p)>0 and child not in seen:seen.add(child);stack.append(child)
    return sorted(seen)
def graph_bytes(world,law_name,actions):
    states,masks=world['states'],world['masks'];n=len(states);law=world['raw_laws'][law_name]
    need(set(law)=={'posterior','terminal_rewards','edges','probability_sum_error_max'},'original law schema')
    need(all(len(law[k])==n for k in ('posterior','terminal_rewards','edges')),'law extents')
    rows=[];edges=[];zero_count=0
    for i,action_rows in enumerate(law['edges']):
        need(type(action_rows) is list and len(action_rows)==3,'three continuation rows');row=[]
        for a in (1,2,3):
            original=action_rows[a-1];need(type(original) is list,'stored edge list')
            if not masks[i][a]:need(not original,'illegal action has no edges');continue
            need(0<len(original)<=64,'bounded complete legal row');positive=False
            for item in original:
                need(type(item) is list and len(item)==3,'mass child fee triple');mass,child,fee=item
                need(type(mass) in (int,float) and math.isfinite(mass),'finite raw mass');p=float(mass)
                need((type(mass) is not int or int(p)==mass) and p>=0,'lossless nonnegative mass')
                need(type(fee) in (int,float) and math.isfinite(fee) and fee>=0,'finite nonnegative fee')
                need(type(child) is int and i<child<n and states[child]['tick']==states[i]['tick']+1,'strict one-tick edge')
                word=struct.unpack('<Q',struct.pack('<d',p))[0]
                need((p>0)==((word&((1<<63)-1))!=0),'raw-word positive support');positive|=p>0;zero_count+=p==0
                row.append((a,child,word))
            need(positive,'positive exact row sum from finite nonnegative words')
        row.sort(key=lambda x:(x[0],x[1]));need(len({(a,ch) for a,ch,_ in row})==len(row),'unique action child')
        rows.append((len(edges),len(edges)+len(row)));edges.extend(row)
    need(len(edges)<=16384,'native edge bound')
    raw=bytearray(struct.pack('<8Q',int.from_bytes(b'HREACH01','little'),1,n,len(edges),world['root'],6,40,24))
    for i,(begin,end) in enumerate(rows):
        mask=sum(1<<a for a,v in enumerate(masks[i]) if v);raw.extend(struct.pack('<5Q',actions[i],mask,begin,end,states[i]['tick']))
    for edge in edges:raw.extend(struct.pack('<3Q',*edge))
    need(len(raw)==64+40*n+24*len(edges)<=557120,'complete native wire extent');return bytes(raw),len(edges),zero_count
class Guarded:
    def __init__(self,payload):
        self.size=len(payload);self.before=PREFIX+payload+SUFFIX
        self.array=(ctypes.c_ubyte*len(self.before)).from_buffer_copy(self.before);self.pointer=ctypes.addressof(self.array)+len(PREFIX)
    def all(self):return bytes(self.array)
    def payload(self):return self.all()[len(PREFIX):len(PREFIX)+self.size]
    def canaries(self):
        raw=self.all();return raw[:len(PREFIX)]==PREFIX and raw[-len(SUFFIX):]==SUFFIX

def main(protocol_raw):
    p=parse(protocol_raw)
    need(platform.system()=='Linux' and platform.machine()=='x86_64' and sys.byteorder=='little','qualified Linux x86-64')
    need(sys.flags.isolated==sys.flags.no_site==1 and len(os.sched_getaffinity(0))==1,'isolated one-CPU worker')
    need(resource.getrlimit(resource.RLIMIT_CPU)==(60,60),'CPU60 enforced')
    need(resource.getrlimit(resource.RLIMIT_AS)==(536870912,536870912),'AS512MiB enforced')
    need(resource.getrlimit(resource.RLIMIT_FSIZE)==(16777216,16777216),'bounded result files')
    source=stable_read(Path(__file__).resolve(),65536);need(sha(source)==p['worker_sha256'],'frozen worker source')
    source_root=Path(p['input_root']);ledger=[]
    mr=stable_read(p['input_manifest'],1048576);need(sha(mr)==p['input_manifest_sha256'],'original science manifest')
    manifest=parse(mr);pins={}
    for pin in manifest['files']:
        rel=pin['path'];path=Path(rel)
        need(rel and not path.is_absolute() and '..' not in path.parts and rel not in pins,'unique contained source pin')
        need(type(pin['bytes']) is int and 0<=pin['bytes']<=134217728,'bounded source pin');pins[rel]=pin
    def read(rel):
        need(rel in pins,'declared source');pin=pins[rel];raw=stable_read(source_root/rel,min(pin['bytes'],8388608))
        need(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'frozen input '+rel);ledger.append(pin);return raw
    model=read('output/candidate_04/CANDIDATE_FROZEN.safetensors')
    need(len(model)==17592 and sha(model)==p['BP4_sha256'],'complete saved BP4 identity')
    ir=read('SANITIZED_WORLD_INDEX.json');need(sha(ir)==p['index_sha256'],'full world index')
    entries=parse(ir)['worlds']
    need(len(entries)==161 and sum(x['states'] for x in entries)==71433 and len({x['key'] for x in entries})==161,'full161/71433 scope')
    kernel=stable_read(p['kernel_path'],65536);need(len(kernel)==34472 and sha(kernel)==p['kernel_sha256'],'already qualified HIA ELF')
    private=OUT/'private';private.mkdir(mode=0o700)
    cases=[];unions=[];baseline_all=bytearray();policy_all=bytearray();total_edges=total_zero=changes=0
    for item in entries:
        key=item['key'];need(Path(key).name==key and key not in ('','.','..'),'world key')
        compressed=read('inputs/worlds/'+key+'/WORLD.private.json.gz')
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as f:wr=f.read(8388609)
        need(len(wr)<=8388608,'decompressed world bound');w=parse(wr)
        need(set(w)=={'public','states','masks','root','raw_laws'},'complete world')
        identity=sha(canonical({k:w[k] for k in ('public','states','masks','root','raw_laws')}))
        need(identity==item['state_mask_law_identity'],'full state/mask/law identity')
        n=len(w['states']);masks=w['masks']
        need(1<=n<=4096 and n==item['states'] and len(masks)==n and w['root']==item['root'],'indexed native domain')
        need(type(w['root']) is int and 0<=w['root']<n and item['offset']==len(policy_all),'global index alignment')
        need(set(w['raw_laws'])=={'independent','learned'},'two separate laws')
        for state,mask in zip(w['states'],masks):
            need(type(state['tick']) is int and 0<=state['tick']<=6,'fixed horizon')
            need(len(mask)==6 and all(type(x) is bool for x in mask) and any(mask),'legal mask')
        replay=read('output/candidate_04/replay/'+key+'.npz');actions,members=saved_policy(replay,n,masks);baseline=bytes(actions)
        if key=='iid_45':
            need(n==206 and actions[23]==2 and masks[23][1],'sole READ to legal WAIT edit');actions[23]=1;changes+=1
        chosen=bytes(actions);baseline_all.extend(baseline);policy_all.extend(chosen);seen_by_law={}
        for law in ('independent','learned'):
            raw,edge_count,zeros=graph_bytes(w,law,actions)
            expected_set=raw_stack_closure(w['raw_laws'][law]['edges'],actions,w['root'])
            expected=bitmap(n,expected_set);seen_by_law[law]=set(expected_set);name=key+'__'+law
            write_new(private/(name+'.bin'),raw);write_new(private/(name+'.expected.bin'),expected)
            cases.append({'name':name,'world':key,'law':law,'nodes':n,'edges':edge_count,'root':w['root'],
                'graph_sha256':sha(raw),'graph_bytes':len(raw),'expected_sha256':sha(expected),'output_bytes':len(expected),
                'reachable_nodes':len(expected_set),'state_mask_law_identity':identity,'source_world_sha256':sha(compressed),
                'source_world_json_sha256':sha(wr),'source_replay_sha256':sha(replay),'saved_BP4_action_bytes_sha256':sha(baseline),
                'pistar_action_bytes_sha256':sha(chosen),**members})
            total_edges+=edge_count;total_zero+=zeros
        union=sorted(seen_by_law['independent']|seen_by_law['learned']);ub=bitmap(n,union)
        write_new(private/(key+'.union.bin'),ub)
        unions.append({'world':key,'offset':item['offset'],'nodes':n,'reachable_union_nodes':len(union),'union_sha256':sha(ub),
            'independent_nodes':len(seen_by_law['independent']),'learned_nodes':len(seen_by_law['learned'])})
    need(changes==1 and len(policy_all)==len(baseline_all)==71433 and len(cases)==322,'sole edit and full graph count')
    need(sum(a!=b for a,b in zip(policy_all,baseline_all))==1,'only one policy word differs')
    need(total_edges==155240,'original all-action edge census')
    write_new(private/'BP4_ACTIONS.private.bin',bytes(baseline_all));write_new(private/'PISTAR_ACTIONS.private.bin',bytes(policy_all))
    freeze={'schema':'hepta.bp4.pistar.native-support-freeze.v1','status':'FROZEN_BEFORE_NATIVE_CALL',
        'protocol_sha256':sha(protocol_raw),'worker_sha256':sha(source),'input_manifest_sha256':sha(mr),'index_sha256':sha(ir),
        'BP4_sha256':sha(model),'BP4_complete_action_sha256':sha(baseline_all),'pistar_complete_action_sha256':sha(policy_all),
        'override':{'world':'iid_45','local_state':23,'global_state':23824,'before':2,'after':1},
        'kernel_sha256':sha(kernel),'kernel_source_sha256':p['kernel_source_sha256'],'compiler_closure_sha256':p['compiler_closure_sha256'],
        'worlds':161,'graphs':322,'states':71433,'all_action_edges':total_edges,'zero_edges':total_zero,
        'max_nodes':max(c['nodes'] for c in cases),'max_edges':max(c['edges'] for c in cases),'max_graph_bytes':max(c['graph_bytes'] for c in cases),
        'cases':cases,'unions':unions,'source_read_ledger':ledger,'resource_budget':p['resource_budget'],
        'actions_provenance':'saved BP4 first-argmax checked; one caller WAIT override; no new Actor binding',
        'support_scope':'per-law positive support; union only after separate reachability',**COUNTERS}
    fr=save('INPUTS_FROZEN.json',freeze)
    copied=OUT/'positive_reachability.so';write_new(copied,kernel,0o500)
    handle=ctypes.CDLL(str(copied),mode=os.RTLD_NOW|os.RTLD_LOCAL);function=handle.hia_positive_reachability_v1
    function.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];function.restype=ctypes.c_uint64
    receipts=[]
    for ordinal,c in enumerate(cases):
        raw=stable_read(private/(c['name']+'.bin'),557120);expected=stable_read(private/(c['name']+'.expected.bin'),512)
        need(sha(raw)==c['graph_sha256'] and len(raw)==c['graph_bytes'] and sha(expected)==c['expected_sha256'] and len(expected)==c['output_bytes'],'frozen case')
        graph=Guarded(raw);output=Guarded(b'\xa5'*len(expected))
        log({'phase':'before_native_call','ordinal':ordinal,'name':c['name'],'graph_sha256':sha(raw),'expected_sha256':sha(expected),'native_calls_before':COUNTERS['native_calls']})
        COUNTERS['native_calls']+=1;status=int(function(graph.pointer,len(raw),output.pointer,len(expected)));COUNTERS['native_calls_returned']+=1
        receipt={'ordinal':ordinal,'name':c['name'],'status':status,'input_unchanged':graph.all()==graph.before,
            'canaries_unchanged':graph.canaries() and output.canaries(),'output_sha256':sha(output.payload()),
            'expected_sha256':sha(expected),'exact_bitmap_equal':output.payload()==expected}
        receipt['passed']=status==0 and receipt['input_unchanged'] and receipt['canaries_unchanged'] and receipt['exact_bitmap_equal']
        receipts.append(receipt);log(dict(receipt,phase='after_native_call'));need(receipt['passed'],'native mismatch/refusal; no retry')
    need(COUNTERS['native_calls']==COUNTERS['native_calls_returned']==322,'exact native call count')
    need(sha(stable_read(copied,65536))==p['kernel_sha256'],'kernel unchanged')
    cr=save('CALL_RESULTS.json',receipts)
    return {'schema':'hepta.bp4.pistar.native-support-result.v1','passed':True,'input_freeze':fr,'calls':cr,
        'pistar_complete_action_sha256':sha(policy_all),'BP4_complete_action_sha256':sha(baseline_all),'kernel_sha256':p['kernel_sha256'],
        'worlds':161,'graphs':322,'states':71433,'protected_union_states':sum(x['reachable_union_nodes'] for x in unions),
        'support_scope':'caller policy support only; not parameters-to-Actor, value, optimizer or NDU quality qualification',**COUNTERS}

if __name__=='__main__':
    need(len(sys.argv)==4,'protocol path, SHA and output path required');protocol_path,expected_sha,output_path=sys.argv[1:]
    OUT=Path(output_path);OUT.mkdir(mode=0o700,exist_ok=False)
    try:
        raw=stable_read(protocol_path,65536);need(sha(raw)==expected_sha,'protocol SHA');result=main(raw);code=0
    except BaseException as error:
        result={'schema':'hepta.bp4.pistar.native-support-result.v1','passed':False,'error':repr(error),'traceback':traceback.format_exc(),**COUNTERS};code=1
    result.update({'wall_seconds':time.monotonic()-START,'completed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'maxrss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'cpu_affinity':sorted(os.sched_getaffinity(0)),
        'rlimit_cpu':resource.getrlimit(resource.RLIMIT_CPU),'rlimit_as':resource.getrlimit(resource.RLIMIT_AS),
        'rlimit_fsize':resource.getrlimit(resource.RLIMIT_FSIZE),'isolated':sys.flags.isolated,'no_site':sys.flags.no_site})
    save('RESULT.json',result);print(json.dumps(result,sort_keys=True,separators=(',',':'),allow_nan=False),flush=True);raise SystemExit(code)
