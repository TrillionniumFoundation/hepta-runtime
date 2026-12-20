"""Posthoc description of the fixed, already exposed Fresh6 collection."""
from pathlib import Path
from fractions import Fraction as F
import argparse,ast,gzip,hashlib,io,json,math,os,resource,struct,sys,time,traceback,zipfile
from attribution_core import need,decompose
from fixed_value_core import prepare_law

ROOT=Path(__file__).resolve().parents[1]
NAMES=('STOP','WAIT','READ','REPAIR','SUBMIT_0','SUBMIT_1')
C={'worlds_completed':0,'law_graphs_completed':0,'Actor_calls':0,'head_calls':0,'value_DP_passes':0,
   'optimizer_calls':0,'scientific_RNG_calls':0,'new_weight_candidates':0,'saved_argmax_checks':0,
   'changed_action_states':0,'gzip_reads':0,'NPZ_reads':0,'input_reads':0,'input_bytes':0,'output_bytes':0}
BOOT=time.monotonic()

def sha(b):return hashlib.sha256(b).hexdigest()
def encode(x):
    if isinstance(x,F):return {'n':hex(x.numerator),'d':hex(x.denominator),'display':float(x)}
    if isinstance(x,dict):return {k:encode(v) for k,v in x.items()}
    if isinstance(x,(list,tuple)):return [encode(v) for v in x]
    return x
def canonical(x):return (json.dumps(encode(x),sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def read_pin(pin):
    f=ROOT/pin['path'];s=f.lstat();need(f.is_file() and not f.is_symlink() and s.st_size<=16*1024**2,'bounded fixed input')
    b=f.read_bytes();C['input_reads']+=1;C['input_bytes']+=len(b)
    need(len(b)==pin['bytes'] and sha(b)==pin['sha256'],'fixed input identity '+pin['path'])
    need(s.st_ino==f.stat().st_ino and s.st_mtime_ns==f.stat().st_mtime_ns,'stable read')
    return b
def save(name,x,compressed=False):
    b=canonical(x)
    if compressed:b=gzip.compress(b,compresslevel=3,mtime=0)
    need(len(b)<=8*1024**2 and C['output_bytes']+len(b)<=64*1024**2,'bounded evidence')
    f=ROOT/'run'/name;f.parent.mkdir(parents=True,exist_ok=True)
    with f.open('xb') as h:h.write(b);h.flush();os.fsync(h.fileno())
    C['output_bytes']+=len(b)
def unpack_gzip(b):
    C['gzip_reads']+=1
    with gzip.GzipFile(fileobj=io.BytesIO(b)) as g:r=g.read(16*1024**2+1)
    need(len(r)<=16*1024**2,'bounded decoded saved JSON')
    return json.loads(r)
def npy(b,kind,shape):
    need(b[:6]==b'\x93NUMPY' and b[6:8] in (b'\x01\x00',b'\x02\x00'),'simple NPY version')
    off=10 if b[6]==1 else 12;size=struct.unpack('<H' if off==10 else '<I',b[8:off])[0]
    need(size<=4096,'bounded literal header');h=ast.literal_eval(b[off:off+size].decode('ascii'))
    need(h=={'descr':kind,'fortran_order':False,'shape':shape},'exact saved array schema')
    count=math.prod(shape);code={'<f8':'d','<i8':'q','|b1':'B'}[kind];unit={'d':8,'q':8,'B':1}[code]
    payload=b[off+size:];need(len(payload)==count*unit,'array payload extent')
    return struct.unpack('<'+str(count)+code,payload)
def saved_forward(raw,n,masks):
    C['NPZ_reads']+=1
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        need(len(z.infolist())==7 and sum(x.file_size for x in z.infolist())<=8*1024**2,'saved NPZ closure')
        actions=npy(z.read('actions.npy'),'<i8',(n,));flat=npy(z.read('q.npy'),'<f8',(n,6));mask=npy(z.read('legal_masks.npy'),'|b1',(n,6))
    need(all(math.isfinite(x) for x in flat),'finite saved Q')
    q=[flat[i*6:i*6+6] for i in range(n)]
    need(list(mask)==[int(v) for row in masks for v in row],'same saved legality')
    for i,a in enumerate(actions):
        selected=max((j for j in range(6) if masks[i][j]),key=lambda j:q[i][j])
        need(a==selected,'saved first legal argmax');C['saved_argmax_checks']+=1
    return list(actions),q

def new_group():
    return {'worlds':0,'positive_roots':0,'negative_roots':0,'zero_roots':0,'delta_sum':F(0),
      'terminal_component':F(0),'fee_component':F(0),'continuation_component':F(0),
      'positive_contribution':F(0),'negative_contribution':F(0),'changed_states':0,
      'candidate_reachable_changed_states':0,'reachable_negative_advantage_states':0,
      'newly_reachable_negative_advantage_states':0,'by_action_pair':{},'by_tick':{}}

def add_row(g,key,row,parts):
    item=g.setdefault(key,{'states':0,'reachable':0,'sum':F(0),'positive':F(0),'negative':F(0),
                          'terminal':F(0),'fee':F(0),'continuation':F(0)})
    item['states']+=1;item['reachable']+=int(row['new_visit']>0);item['sum']+=row['contribution']
    if row['contribution']>0:item['positive']+=row['contribution']
    elif row['contribution']<0:item['negative']+=row['contribution']
    for name,v in zip(('terminal','fee','continuation'),parts):item[name]+=v

def budget():
    need(time.monotonic()-BOOT<=240,'worker wall cap')
    need(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024<=1024**3,'observed RSS cap')

def execute(p,pins):
    groups={};world_reports=[];total_states=0
    for wi in range(128):
        budget();prefix=f'inputs/world_{wi:03d}/'
        inp=unpack_gzip(read_pin(pins[prefix+'INPUTS.json.gz']))
        values=unpack_gzip(read_pin(pins[prefix+'ALL_EXACT_VALUES.json.gz']))['values']
        receipt=json.loads(read_pin(pins[prefix+'WORLD_COMPLETE.json']))
        states=inp['states'];masks=inp['masks'];root=inp['root'];n=len(states)
        need(receipt['global_index']==wi and receipt['root']==root and receipt['states']==n and 0<n<=5461,'original world extent')
        need(sha(canonical(inp['public']).rstrip(b'\n'))==receipt['public_sha256'],'original public identity')
        old_a,old_q=saved_forward(read_pin(pins[prefix+'base.npz']),n,masks)
        new_a,new_q=saved_forward(read_pin(pins[prefix+'candidate.npz']),n,masks)
        changed=[i for i in range(n) if old_a[i]!=new_a[i]]
        C['changed_action_states']+=len(changed);total_states+=n
        need(len(changed)==receipt['action_changes']['candidate_939b']['f32_576'],'original saved changes')
        for law_name in ('learned','independent'):
            budget();law=prepare_law(inp['raw_laws'][law_name],states,masks,C)
            vs={arm:[F(int(a,16),int(b,16)) for a,b in values[law_name][arm]] for arm in ('f32_576','candidate_939b')}
            rows,parts,delta=decompose(law,old_a,new_a,vs['f32_576'],vs['candidate_939b'],root,C)
            for arm in vs:
                check=receipt['root_utility'][law_name][arm]
                need(vs[arm][root]==F(int(check['numerator_hex'],16),int(check['denominator_hex'],16)),'original exact root identity')
            g=groups.setdefault(receipt['split']+'/'+law_name,new_group());g['worlds']+=1;g['delta_sum']+=delta
            g['positive_roots' if delta>0 else 'negative_roots' if delta<0 else 'zero_roots']+=1
            for name,v in zip(('terminal_component','fee_component','continuation_component'),parts):g[name]+=v
            details=[]
            for i in changed:
                row=rows[i];old,new=old_a[i],new_a[i]
                margin=F(new_q[i][new])-F(new_q[i][old]);old_margin=F(old_q[i][old])-F(old_q[i][new])
                need(margin>=0 and old_margin>=0,'saved argmax switching margins')
                g['changed_states']+=1;g['candidate_reachable_changed_states']+=int(row['new_visit']>0)
                if row['new_visit']>0 and row['advantage']<0:
                    g['reachable_negative_advantage_states']+=1
                    g['newly_reachable_negative_advantage_states']+=int(row['old_visit']==0)
                if row['contribution']>0:g['positive_contribution']+=row['contribution']
                elif row['contribution']<0:g['negative_contribution']+=row['contribution']
                add_row(g['by_action_pair'],NAMES[old]+'->'+NAMES[new],row,row['weighted_parts'])
                add_row(g['by_tick'],str(states[i]['tick']),row,row['weighted_parts'])
                details.append({'state_index':i,'state':states[i],'old_action':old,'new_action':new,
                    'candidate_saved_Q_margin':margin,'baseline_saved_Q_margin':old_margin,**row})
            report={'global_index':wi,'split':receipt['split'],'law':law_name,'states':n,'root':root,
              'old_root_action':old_a[root],'new_root_action':new_a[root],
              'base_root':vs['f32_576'][root],'candidate_root':vs['candidate_939b'][root],
              'delta':delta,'weighted_components':parts,'changed_states':len(changed),
              'positive_contribution':sum((r['contribution'] for r in rows if r['contribution']>0),F(0)),
              'negative_contribution':sum((r['contribution'] for r in rows if r['contribution']<0),F(0)),
              'reachable_negative_states':[i for i in changed if rows[i]['new_visit']>0 and rows[i]['advantage']<0]}
            save(f'world_{wi:03d}/{law_name}_COMPLETE.json',report)
            save(f'world_{wi:03d}/{law_name}_CHANGED_ROWS.json.gz',details,True)
            save(f'world_{wi:03d}/{law_name}_FULL_VISITS_ADVANTAGES.json.gz',
                 [[r['old_visit'],r['new_visit'],r['advantage']] for r in rows],True)
            world_reports.append(report);C['law_graphs_completed']+=1
        C['worlds_completed']+=1
    need(total_states==55930 and C['changed_action_states']==993,'fixed saved state/action counts')
    need(C['occupancy_DP_passes']==512 and C['occupancy_DP_rows']==223720 and C['saved_Bellman_rows_checked']==223720,'full recursion counts')
    need(C['advantage_rows']==111860 and C['exact_root_identities']==256 and C['saved_argmax_checks']==111860,'full attribution counts')
    for g in groups.values():
        need(g['worlds']==64 and g['positive_contribution']+g['negative_contribution']==g['delta_sum'],'full group closure')
        g['delta_mean']=g['delta_sum']/64
    return {'groups':groups,'world_reports':world_reports,'states':total_states,'scope':'Posthoc fixed exposed simulation collection; no new policy, benchmark, holdout or quality admission.'}

def main(a):
    pb=(ROOT/'preparation/PROTOCOL_FROZEN.json').read_bytes();need(sha(pb)==a.protocol_sha256,'frozen protocol')
    p=json.loads(pb);need(p['status']=='ROOT_APPROVED_POSTHOC_DESCRIPTION' and p['event_key']=='wsp4e1f-fresh6-exact-attribution-20261220-r1','specific posthoc event')
    need(os.getppid()==a.parent,'owner parent')
    import ctypes,signal
    libc=ctypes.CDLL(None,use_errno=True);need(libc.prctl(1,signal.SIGKILL,0,0,0)==0 and os.getppid()==a.parent,'parent guard')
    need(resource.getrlimit(resource.RLIMIT_CPU)==(180,181) and resource.getrlimit(resource.RLIMIT_AS)==(2147483648,2147483648),'inherited fixed limits')
    def timeout(signum,frame):raise TimeoutError('posthoc wall cap')
    signal.signal(signal.SIGALRM,timeout);signal.alarm(240)
    need(sys.byteorder=='little' and sys.version==p['python_version'],'fixed Python')
    manifest=json.loads(read_pin(p['manifest_pin']));pins={x['path']:x for x in manifest['files']}
    need(len(pins)==len(manifest['files']),'unique complete manifest')
    result={'status':'INCOMPLETE','event_key':p['event_key'],'protocol_sha256':a.protocol_sha256,'posthoc_exposed_data':True,'quality_admission':False}
    try:
        for x in pins.values():read_pin(x)
        prior=json.loads(read_pin(pins['inputs/PRIOR_OUTER_RESULT.json']));need(prior['status']=='COMPLETE','completed original world event')
        save('STARTED.json',{'protocol_sha256':a.protocol_sha256,'counts':dict(C),'input_files':len(pins)})
        result['attribution']=execute(p,pins)
        for x in pins.values():read_pin(x)
        need((ROOT/'preparation/PROTOCOL_FROZEN.json').read_bytes()==pb,'unchanged protocol')
        budget();result['status']='COMPLETE_POSTHOC_EXACT_ATTRIBUTION'
    except BaseException as error:
        result['status']='FAILED_PRESERVED_NO_RETRY';result['error']={'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()}
    finally:
        signal.alarm(0);result.update(counts=dict(C),worker_CPU_seconds=time.process_time(),worker_wall_before_result=time.monotonic()-BOOT,max_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024)
        save('RESULT.json',result)
    print(json.dumps({'status':result['status'],'counts':C,'error':result.get('error')},sort_keys=True))
    return 0 if result['status']=='COMPLETE_POSTHOC_EXACT_ATTRIBUTION' else 1

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--protocol-sha256',required=True);ap.add_argument('--parent',required=True,type=int)
    raise SystemExit(main(ap.parse_args()))
