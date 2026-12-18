"""Serialize existing graph support; no Actor, HIA, planner or value recurrence."""
from pathlib import Path
from fractions import Fraction as F
import ast,gzip,hashlib,io,json,math,struct,tarfile,zipfile
from reach_format import bitmap,f64_word,pack_graph

ROOT=Path(__file__).resolve().parent
SCIENCE=Path('/tmp/hepta-reachable-root-repair-2a7-v1')
OUT=ROOT/'real_graphs'
MANIFEST_SHA='83e7f21bf9c537045e6bba9e9c3fe65b25ed3bd9bb2ea049dfaaebe19712690b'
CANDIDATE_SHA='932b1783c795956621097a09a788be905522062d5b2371586381810e034eeac2'
READ_LEDGER={}

def need(ok,label):
    if not ok:raise ValueError(label)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

manifest_raw=(SCIENCE/'SCIENTIFIC_OUTPUT_MANIFEST.json').read_bytes()
need(sha(manifest_raw)==MANIFEST_SHA,'original complete scientific manifest')
manifest=json.loads(manifest_raw)
pins={x['path']:x for x in manifest['files']}
need(len(pins)==len(manifest['files']),'unique original manifest paths')

def read_original(relative):
    p=SCIENCE/relative;s=p.stat();raw=p.read_bytes();t=p.stat()
    need((s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==
         (t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns),'stable source read')
    pin=pins[relative]
    need(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'manifest pinned '+relative)
    READ_LEDGER[relative]=pin
    return raw

def original_actions(raw,n):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        need(z.namelist().count('actions.npy')==1,'unique saved action array')
        b=z.read('actions.npy')
    need(b[:8]==b'\x93NUMPY\x01\x00','original NPY v1 encoding')
    size=struct.unpack_from('<H',b,8)[0]
    h=ast.literal_eval(b[10:10+size].decode('ascii'))
    need(h=={'descr':'|u1','fortran_order':False,'shape':(n,)},'full uint8 action vector')
    v=b[10+size:];need(len(v)==n,'exact action payload')
    return list(v),sha(b)

def world_payload(entry):
    key=entry['key']
    if entry['stratum']=='old33':
        rel='inputs/old33/worlds/'+key+'.json.gz';container=read_original(rel)
        raw=gzip.decompress(container)
        return json.loads(raw),{'container':rel,'container_sha256':sha(container),
                                'json_sha256':sha(raw),'tar_member':None}
    need(entry['stratum']=='new128','original stratum')
    rel='inputs/new128/'+key+'.tar.gz';container=read_original(rel)
    with tarfile.open(fileobj=io.BytesIO(container),mode='r:gz') as t:
        members=[m for m in t.getmembers() if m.isfile() and Path(m.name).name=='INPUTS.private.json.gz']
        need(len(members)==1,'unique original input member');m=members[0]
        compressed=t.extractfile(m).read()
    raw=gzip.decompress(compressed)
    return json.loads(raw),{'container':rel,'container_sha256':sha(container),
                            'tar_member':m.name,'member_sha256':sha(compressed),'json_sha256':sha(raw)}

def boolean_oracle(raw_edges,actions,root):
    """Independent stack/set traversal on original unsorted JSON edges."""
    seen,stack={root},[root]
    while stack:
        i=stack.pop();a=actions[i]
        if a in (0,4,5):continue
        for p,child,_fee in raw_edges[i][a-1]:
            if float(p)>0 and child not in seen:
                seen.add(child);stack.append(child)
    return sorted(seen)

scope=json.loads(read_original('WORLD_SCOPE.json'))
need(len(scope['worlds'])==161 and scope['states']==71433,'full frozen scope')
need(sha(read_original('output/root_selected/candidate_03/CANDIDATE_FROZEN.safetensors'))==CANDIDATE_SHA,
     'candidate identity bound to saved action record')
saved_raw=read_original('output/root_selected/candidate_03/CANDIDATE_OWN_REACH.private.json.gz')
saved=json.loads(gzip.decompress(saved_raw));saved_by_world={x['world']:x for x in saved['reachable']}
need(set(saved_by_world)=={x['key'] for x in scope['worlds']},'complete saved oracle')
for name in ('source/fixed_value_core.py','source/reach_constraints.py'):read_original(name)
OUT.mkdir(exist_ok=False)
cases=[]
census={'worlds':0,'graphs':0,'states':0,'all_action_edges':0,'legal_rows':0,
        'rows_reordered':0,'duplicate_triples':0,'zero_edges':0,'max_nodes':0,'max_edges':0,'max_row':0}
support_path=ROOT/'EDGE_SUPPORT_BINDING.private.jsonl.gz'
with support_path.open('xb') as raw_support,gzip.GzipFile(fileobj=raw_support,mode='wb',mtime=0,filename='') as support:
    for entry in scope['worlds']:
        key=entry['key'];w,provenance=world_payload(entry)
        need(set(w)=={'masks','public','raw_laws','root','states'},'complete world')
        identity=sha(canonical({k:w[k] for k in ('public','states','masks','root','raw_laws')}))
        need(identity==entry['state_mask_law_identity'],'full original world identity')
        n,root=len(w['states']),w['root']
        need(n==entry['states'] and root==entry['root'] and 1<=n<=4096,'fixed graph domain')
        action_relative='output/root_selected/candidate_03/replay/'+key+'.npz'
        action_raw=read_original(action_relative);actions,action_member_sha=original_actions(action_raw,n)
        nodes=[]
        for state,mask,action in zip(w['states'],w['masks'],actions):
            need(len(mask)==6 and all(type(v) is bool for v in mask),'full mask')
            need(0<=action<6 and mask[action],'selected action legal at every node')
            tick=state['tick'];need(type(tick) is int and 0<=tick<=6,'clock domain')
            nodes.append((action,sum(1<<a for a,legal in enumerate(mask) if legal),tick))
        need(len(nodes)==n and len(w['masks'])==n,'complete node arrays')
        census['worlds']+=1;census['states']+=n;census['max_nodes']=max(census['max_nodes'],n)
        for law_name in ('independent','learned'):
            raw_edges=w['raw_laws'][law_name]['edges'];need(len(raw_edges)==n,'complete law edges')
            rows,count=[],0
            for i,action_rows in enumerate(raw_edges):
                need(len(action_rows)==3,'complete continuation axis')
                original_flat,records=[],[]
                for a in (1,2,3):
                    row=action_rows[a-1]
                    if not w['masks'][i][a]:
                        need(not row,'illegal action has no edge');continue
                    need(0<len(row)<=64,'nonempty bounded original legal row')
                    values=[]
                    for ordinal,(p,child,_fee) in enumerate(row):
                        need(type(p) in (int,float) and math.isfinite(p),'finite JSON numeric mass')
                        fp=float(p);need(type(p) is not int or int(fp)==p,'lossless integer conversion')
                        v=F(fp);need(v>=0,'nonnegative original mass')
                        need(type(child) is int and i<child<n and w['states'][child]['tick']==w['states'][i]['tick']+1,
                             'strict original forward time-layer edge')
                        values.append((v,child,f64_word(fp),ordinal))
                    total=sum((v[0] for v in values),F(0));need(total>0,'positive original row mass')
                    binding=[]
                    for v,child,pword,ordinal in values:
                        normalized=v/total;positive=v>0
                        need(positive==(normalized>0)==((pword&((1<<63)-1))!=0),'exact per-edge support equivalence')
                        original_flat.append((a,child,pword))
                        binding.append({'source_row_ordinal':ordinal,'child':child,
                            'json_binary64_word_hex':format(pword,'016x'),'raw_fraction':str(v),
                            'normalized_fraction':str(normalized),'positive_support':positive})
                        census['zero_edges']+=not positive
                    records.append({'world':key,'law':law_name,'state':i,'action':a,
                        'source_container_sha256':provenance['container_sha256'],
                        'source_json_sha256':provenance['json_sha256'],'row_sum_fraction':str(total),'edges':binding})
                    census['legal_rows']+=1;census['max_row']=max(census['max_row'],len(row))
                permutation=sorted(range(len(original_flat)),key=lambda k:original_flat[k][:2])
                ordered=[original_flat[k] for k in permutation]
                need(len({(a,ch) for a,ch,_ in ordered})==len(ordered),'unique (source,action,child)')
                census['rows_reordered']+=permutation!=list(range(len(permutation)))
                for record in records:
                    for edge in record['edges']:
                        edge['serialized_edge_index']=count+next(k for k,e in enumerate(ordered) if e[:2]==(record['action'],edge['child']))
                    support.write(canonical(record)+b'\n')
                rows.append(ordered);count+=len(ordered)
            need(count<=16384,'native edge bound')
            expected=saved_by_world[key]['per_law'][law_name]
            need(expected==sorted(set(expected)),'canonical saved reach set')
            need(boolean_oracle(raw_edges,actions,root)==expected,'independent raw-edge stack/set Boolean oracle')
            packed=pack_graph(nodes,rows,root);expected_bytes=bitmap(n,expected);name=key+'__'+law_name
            path=OUT/(name+'.bin');epath=OUT/(name+'.expected.bin')
            path.write_bytes(packed);epath.write_bytes(expected_bytes)
            cases.append({'name':name,'world':key,'law':law_name,'path':str(path.relative_to(ROOT)),
                'bytes':len(packed),'sha256':sha(packed),'output_bytes':len(expected_bytes),
                'expected_path':str(epath.relative_to(ROOT)),'expected_sha256':sha(expected_bytes),'expected_status':0,
                'nodes':n,'edges':count,'root':root,'reachable_nodes':len(expected),'original_world':provenance,
                'state_mask_law_identity':identity,'original_actions_path':action_relative,
                'original_actions_npz_sha256':sha(action_raw),'original_actions_npy_sha256':action_member_sha,
                'saved_reach_file_sha256':sha(saved_raw),'candidate_sha256':CANDIDATE_SHA})
            census['graphs']+=1;census['all_action_edges']+=count;census['max_edges']=max(census['max_edges'],count)
need((census['worlds'],census['graphs'],census['states'],census['all_action_edges'])==(161,322,71433,155240),'full graph census')
result={'schema':'hepta.weight.hia-positive-reachability-real-inputs.v1',
    'original_scientific_root':str(SCIENCE),'original_scientific_manifest_sha256':MANIFEST_SHA,
    'candidate_sha256':CANDIDATE_SHA,'source_read_ledger':list(READ_LEDGER.values()),'census':census,'cases':cases,
    'support_binding':{'path':support_path.name,'bytes':support_path.stat().st_size,'sha256':sha(support_path.read_bytes()),
        'probability_provenance':'binary64 words losslessly reconstructed from frozen JSON numeric values; not originally stored binary words',
        'normalization_scope':'per-edge positive support only; no value recurrence or law quality certification'},
    'new_actor_calls':0,'new_worlds':0,'new_policy_value_evaluations':0,'new_quality_episodes':0,'native_hia_calls':0}
(ROOT/'REAL_INPUTS_FROZEN.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
print(json.dumps({'census':census,'support_bytes':support_path.stat().st_size,
    'source_files_read':len(READ_LEDGER),'new_actor_or_value_calls':0,'native_hia_calls':0},sort_keys=True))
