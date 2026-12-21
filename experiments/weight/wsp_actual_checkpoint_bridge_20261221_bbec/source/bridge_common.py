"""Research bridge helpers. No production owner or implicit execution."""
import hashlib, importlib.util, json, os, sys, time
from pathlib import Path

def need(ok, why):
    if not ok: raise ValueError(why)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=False)+"\n").encode()
def load_module(name, path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec); sys.modules[name]=module
    spec.loader.exec_module(module); return module

class Evidence:
    def __init__(self, root):
        self.root=root; root.mkdir(parents=True,exist_ok=False)
        self.events=open(root/'EVENTS.jsonl','xb',buffering=0)
        self.wall,self.cpu=time.perf_counter_ns(),time.process_time_ns(); self.costs=[]
    def put(self,name,raw):
        path=self.root/name; path.parent.mkdir(parents=True,exist_ok=True)
        with open(path,'xb') as f: f.write(raw); f.flush(); os.fsync(f.fileno())
        need(path.read_bytes()==raw,'complete artifact readback')
        return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
    def json(self,name,value): return self.put(name,canonical(value))
    def event(self,value): self.events.write(canonical(value))
    def stage(self,name):
        owner=self
        class Scope:
            def __enter__(self):
                self.w,self.c=time.perf_counter_ns(),time.process_time_ns()
                owner.event(dict(event='stage_intent',stage=name))
            def __exit__(self,kind,value,tb):
                r=dict(stage=name,wall_ns=time.perf_counter_ns()-self.w,cpu_ns=time.process_time_ns()-self.c,completed=kind is None)
                owner.costs.append(r); owner.event(dict(event='stage_return',**r)); return False
        return Scope()

class Ledger:
    def __init__(self):
        from collections import Counter
        self.counts=Counter(); self.wall=time.monotonic()
    def check(self): need(time.monotonic()-self.wall<180,'new bridge cooperative wall bound')
    def hit(self,name,amount=1): self.check(); self.counts[name]+=amount

def relocated_factory_view(inputs):
    original=inputs/'original/preparation'
    p=json.loads((original/'PROTOCOL_FROZEN.json').read_bytes())
    for group in ('inputs','sources','references','qualified_original_math_sources'):
        for pin in p[group].values():
            old=Path(pin['path']); pin['path']=str(original/old.parent.name/old.name)
    p['numeric_profile']['path']=str(original/'EXACT_SOFTWARE_PROFILE.json')
    return p

def freeze(inputs,out):
    import struct
    from fractions import Fraction as F
    for pin in json.loads((inputs/'INPUT_MANIFEST.json').read_bytes()):
        raw=(inputs/pin['path']).read_bytes()
        need(len(raw)==pin['bytes'] and sha(raw)==pin['sha256'],'private closure '+pin['path'])
    base=inputs/'original/preparation/inputs59'
    geometry=json.loads((inputs/'original/actual/scientific/GEOMETRY_DOMAINS.json').read_bytes())
    def f32(w): return F(struct.unpack('<f',struct.pack('<I',w))[0])
    def word(r): return 0x80000000|(0x7f7fffff-r) if r<0x7f7fffff else r-0x7f7fffff
    cap=F(0)
    for row in geometry['families']:
        if row['original_rank_interval'] is not None:
            old=f32(int(row['parent_f32_word'],16))
            cap=max(cap,*( (f32(word(r))-old)**2 for r in row['original_rank_interval']))
    source_pins={p.name:sha(p.read_bytes()) for p in sorted(Path(__file__).parent.glob('*.py'))}
    p=dict(schema='hepta.research.native-row-inverse-owner-bridge.v1',source_sha256=source_pins,
        input_manifest_sha256=sha((inputs/'INPUT_MANIFEST.json').read_bytes()),
        parent_sha256=sha((base/'family_base_checkpoint__family_base_checkpoint.json.gz').read_bytes()),
        world_sha256=sha((base/'world_gzip__world_gzip.json.gz').read_bytes()),
        row_kernel_sha256=sha((inputs/'fixed_q147_rows.so').read_bytes()),
        inverse_kernel_sha256=sha((inputs/'inverse_add64.so').read_bytes()),
        patch_kernel_sha256=sha((base/'native_elf__native_elf.so').read_bytes()),
        case='old33_08_train_07',states=319,laws=['independent','learned'],new_holdout=False,
        retained_global_scope=dict(worlds=177,states=76984),
        candidate_rule='one-coordinate minimum exact squared Q distance to original R3 over newly compiled inner intervals; tie coordinate then rank',
        maximum_candidates=1,gradient_steps=0,step_squared_cap_from_all_frozen_domain_endpoints=str(cap),
        local_gates=['complete non-Q and all fixed channels unchanged','all native guards and outputs verified',
            'all319 original Actor actions legal','all-state both-law values no lower than parent and saved R3','native and actual Actor actions identical'],
        adoption_gates=['all retained177 worlds full-state retention','unchanged strict targets and paths',
            'registered cost units and offline amortization; every candidate-call incremental cost included','production owner authorization and fence'],
        on_failure='preserve candidate and evidence; native inverse and exact gzip restore in isolated owner; no replacement candidate',
        cpu_seconds=170,wall_seconds=180,inverse_calls=18117,row_calls=2,patch_calls=2,Actor_calls=957,DP_passes=6,
        projection='unchanged exact host integer F32 projection, native projection not claimed',
        cost='exact symbolic incremental nonnegative per-candidate-call cost plus measured one-time cost; no assumed CPU-to-utility conversion',
        production_owner_installed=False,prior_failures_reclassified=False,
        revision=2,candidate_reference_cap=373230,
        candidate_reference_cap_derivation='319*3*97 RN64 ops *4 ledger entries +319*3*2 strict-neighbor upper bound',
        prior_terminal_attempt_preserved=True,scientific_objective_and_quality_gates_unchanged=True)
    return p,out.json('PROTOCOL_FROZEN.json',p)
