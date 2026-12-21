"""Actual artifact publication only in a newly created isolated research owner."""
import copy,ctypes,fcntl,gzip,json,mmap,os,struct,time
from dataclasses import asdict
from fractions import Fraction as F
from bridge_common import need,sha,canonical

def select_candidate(inputs,out,compiled):
    from f32_direct_projection import rank_word,_word_rank
    from f64_codec import extract_head,check_only_Q_changed
    base=inputs/'original/preparation/inputs59'
    parent_raw=(base/'family_base_checkpoint__family_base_checkpoint.json.gz').read_bytes()
    reference_raw=(base/'reference_r3_checkpoint__reference_r3_checkpoint.json.gz').read_bytes()
    parent,reference=(json.loads(gzip.decompress(r)) for r in (parent_raw,reference_raw))
    def qvalues(m): return [x for j in range(3) for x in m['network']['w2'][j]+[m['network']['b2'][j]]]
    pq,rq=qvalues(parent),qvalues(reference); old=sum((F(a)-F(b))**2 for a,b in zip(pq,rq))
    hypotheses=[]
    for row in compiled['all147_families']:
        interval=row.get('inner',{}).get('interval')
        if interval is None: continue
        c=row['coordinate']; nearest=_word_rank(struct.unpack('<I',struct.pack('<f',rq[c]))[0])
        r=min(max(nearest,interval[0]),interval[1])
        choices=[]
        for rank in sorted({r,max(interval[0],r-1),min(interval[1],r+1)}):
            word=rank_word(rank); value=struct.unpack('<f',struct.pack('<I',word))[0]
            objective=old-(F(pq[c])-F(rq[c]))**2+(F(value)-F(rq[c]))**2
            choices.append((objective,rank,word,value))
        objective,rank,word,value=min(choices); hypotheses.append((objective,c,rank,word,value))
    need(len(hypotheses)==95,'all nonempty independent families considered')
    objective,coordinate,rank,word,value=min(hypotheses)
    candidate=copy.deepcopy(parent); row,k=divmod(coordinate,49)
    if k==48: candidate['network']['b2'][row]=value
    else: candidate['network']['w2'][row][k]=value
    check_only_Q_changed(parent,candidate)
    retained=(base/'checkpoint__checkpoint.json.gz').read_bytes()
    same=canonical(candidate)==canonical(json.loads(gzip.decompress(retained)))
    raw=retained if same else gzip.compress(canonical(candidate),mtime=0)
    out.put('CANDIDATE.json.gz',raw)
    receipt=dict(hypotheses=len(hypotheses),candidate_count=1,coordinate=coordinate,rank=rank,
        word_f32_hex='%08x'%word,objective_exact=str(objective),parent_objective_exact=str(old),
        candidate_sha256=sha(raw),same_as_prior_quarantined_e6=same,objective_is_global_NDU=False,
        all_hypotheses=[dict(coordinate=c,rank=r,word_f32_hex='%08x'%w,objective_exact=str(o)) for o,c,r,w,v in hypotheses])
    out.json('SELECTION.json',receipt)
    return parent_raw,raw,reference_raw,extract_head(candidate)[:147],receipt

class GuardedFour:
    def __init__(self,parts):
        self.maps=[]; self.args=[]; self.initial=[]
        libc=ctypes.CDLL(None,use_errno=True)
        libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
        for i,part in enumerate(parts):
            extent=((len(part)+64+4095)//4096)*4096
            mm=mmap.mmap(-1,extent,prot=mmap.PROT_READ|mmap.PROT_WRITE)
            mm[:]=b'\xcc'*extent; mm[32:32+len(part)]=part
            address=ctypes.addressof(ctypes.c_ubyte.from_buffer(mm))
            self.maps.append(mm); self.initial.append(mm[:]); self.args.extend((address+32,len(part)))
            if i<3: need(libc.mprotect(address,extent,mmap.PROT_READ)==0,'read-only patch input')
    def close(self):
        for mm in self.maps: mm.close()

def run_patch(inputs,out,prepared,identity,phase):
    from artifact_transaction import accept_native_result
    library=ctypes.CDLL(str(inputs/'original/preparation/inputs59/native_elf__native_elf.so'),mode=os.RTLD_NOW|os.RTLD_LOCAL)
    fn=library.hia_f64_q147_patch_v1; fn.argtypes,fn.restype=[ctypes.c_void_p,ctypes.c_uint64]*4,ctypes.c_uint64
    memory=GuardedFour((prepared.snapshot,prepared.request,prepared.trusted_expected_header,b'\xa5'*1568))
    out.event(dict(event='patch_intent',phase=phase,request_sha256=sha(prepared.request)))
    try:
        w,c=time.perf_counter_ns(),time.process_time_ns(); status=fn(*memory.args)
        elapsed=dict(wall_ns=time.perf_counter_ns()-w,cpu_ns=time.process_time_ns()-c)
        pages=tuple(mm[:] for mm in memory.maps); output=pages[3][32:32+1568]
        guards=all(pages[i]==memory.initial[i] for i in range(3)) and pages[3][:32]==memory.initial[3][:32] and pages[3][32+1568:]==memory.initial[3][32+1568:]
        for i,raw in enumerate(pages): out.put(phase+'_patch/after_%d.bin'%i,raw)
        need(guards,'all patch input/full surrounding bytes')
        plan=accept_native_result(prepared,authenticated_owner_sha256=prepared.state.owner_sha256,
            current_state=prepared.state,installed_identity=identity,native_status=status,native_output=output,
            native_request_sha256=sha(prepared.request),native_snapshot_sha256=sha(prepared.snapshot),
            native_expected_header_sha256=sha(prepared.trusted_expected_header))
        out.put(phase+'_patch/CORE_RECEIPT.json',plan.receipt_json)
        out.json(phase+'_patch/CALL.json',dict(status=status,guards=guards,**elapsed))
        return plan
    finally: memory.close()

class ResearchOwner:
    """Local CAS + atomic pointer; production authentication/crash recovery unclaimed."""
    def __init__(self,root,state,raw,head):
        self.root=root; root.mkdir()
        self.immutable('generation_0000.json.gz',raw); self.immutable('generation_0000.head',head)
        self.immutable('state.json',canonical(asdict(state)))
    def immutable(self,name,raw):
        with open(self.root/name,'xb') as f: f.write(raw); f.flush(); os.fsync(f.fileno())
    def state(self):
        from artifact_transaction import OwnerState
        return OwnerState(**json.loads((self.root/'state.json').read_bytes()))
    def publish(self,*,expected_state,next_state,artifact_bytes,head_bytes,original_parent_bytes,prior_artifact_bytes,receipt_bytes):
        with open(self.root/'owner.lock','a+b') as lock:
            fcntl.flock(lock.fileno(),fcntl.LOCK_EX)
            need(self.state()==expected_state,'research owner locked generation CAS')
            need(sha(artifact_bytes)==next_state.checkpoint_gzip_sha256 and sha(head_bytes)==next_state.head_sha256,'complete target identities')
            prefix='generation_%04d'%next_state.generation
            self.immutable(prefix+'.json.gz',artifact_bytes); self.immutable(prefix+'.head',head_bytes)
            self.immutable(prefix+'.receipt.json',receipt_bytes)
            pending='.state_%04d.pending'%next_state.generation
            self.immutable(pending,canonical(asdict(next_state)))
            os.replace(self.root/pending,self.root/'state.json')
            fd=os.open(self.root,os.O_DIRECTORY); os.fsync(fd); os.close(fd)
            need(self.state()==next_state,'research pointer readback')
            return dict(generation=next_state.generation,research_atomic_publication=True,production=False,crash_recovery_tested=False)
