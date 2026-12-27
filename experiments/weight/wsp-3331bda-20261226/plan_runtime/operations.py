"""Typed lowering adapters. No access to any policy evaluation worlds or holdout rows."""
from dataclasses import dataclass
from pathlib import Path
from collections import Counter
import ctypes,os,sys,itertools
from shared import (require,sha,wire,HERE,ROOT,ROLES,TOOLS,repair,trial,kernels,identify,
                    qualify,model,F,struct,digest,math)
from cards import difference
import plan_emit as emit


class Rules:
    @staticmethod
    def pin(*args):
        return int(args[:4]==args[4:])

    @staticmethod
    def type(v,tool,pair,parent,card,budget):
        if v!=1 or tool not in range(4) or pair not in (0,1) or (parent,card,budget)!=(1,1,126):
            return -1
        if tool==1 and not pair:
            return -1
        return (0,257,513,894)[tool]

    @staticmethod
    def word(tool,role,i,last,count,old,new):
        basic=(role in range(1,5) and -1<=last<i<(4080,48,192,4)[role-1]
               and old!=new and all(math.isfinite(kernels.value(t)) for t in (old,new)))
        return int(basic and ((tool in (1,2) and count==1) or
             (tool==3 and role==3 and i<144 and i%8!=0 and 1<=count<=126)))

    @staticmethod
    def transition(state,event):
        events={0:{1:1,11:10},1:{2:2,11:10},2:{3:11,4:3,11:10},3:{5:4,11:10},
                4:{6:5,8:7,12:12},5:{7:6,8:7,12:12},6:{9:8,8:7,12:12},
                7:{9:8,12:12},8:{10:9,12:12}}
        return events.get(state,{}).get(event,-1)

    @staticmethod
    def gate(link,rows,worlds,old,wrong,act,served,a,b,policy):
        failed=(link!=1,rows!=64,worlds!=16,not 1<=old<=64,wrong!=0,act!=0,served!=1,
                not 1<=a<=12<<36,not 1<=b<=12<<36,policy!=1)
        return sum((1<<i) for i,x in enumerate(failed) if x)


class Engine:
    def __init__(self,directory=None):
        self.calls=Counter()
        self.backend={}
        self.handles={}
        self.align=repair.PythonOps()
        self.response=kernels.Golden
        self.rank=None
        if directory is None:
            return
        path=Path(directory)
        compiler=Path(os.environ['COMPILER'])
        sys.path.insert(0,str(compiler))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import compile_program_machine,emit_program_machine
        src=(HERE/'plan.hia').read_bytes()
        require(src==emit.generate(),'plan source')
        prog=assemble_program(src)
        image=path/'plan.so'
        compile_program_machine(emit_program_machine(prog),program=prog,output=image,linker='ld',timeout_seconds=90)
        self.lib=ctypes.CDLL(str(image))
        for name,n in emit.ARITY.items():
            fn=getattr(self.lib,'pl_'+name)
            fn.argtypes=[ctypes.c_int64]*n
            fn.restype=ctypes.c_int64
            self.handles[name]=fn
        self.align=repair.HiaOps(path)
        self.response=kernels.Native(path)
        self.rank=qualify.Driver(compiler,path)
        self.backend=dict(plan=dict(source=sha(src),program=prog.sha256,binary=sha(image.read_bytes())),
             dispatch=self.align.locate.ids,repair=self.align.ids,response=self.response.ids,
             rank=dict(source=qualify.SOURCE,program=qualify.CORE,binary=qualify.ELF))

    def ask(self,name,*args):
        require(name in emit.ARITY and len(args)==emit.ARITY[name] and
                all(type(v) is int and -(1<<63)<=v<1<<63 for v in args),'abi')
        expected=getattr(Rules,name)(*args)
        result=self.handles[name](*args) if self.handles else expected
        require(expected==result,'hia_disagreement')
        self.calls[name]+=1
        return result

    def pin(self,a,b):
        return self.ask('pin',*struct.unpack('<8q',bytes.fromhex(a+b)))


def controls(engine):
    baseline=engine.calls.copy()
    for i,j in itertools.product(range(-1,14),repeat=2):
        engine.ask('transition',i,j)
    for tool,pair,scope,allowed in itertools.product(range(-1,5),range(-1,3),(0,1),(125,126,127)):
        engine.ask('type',1,tool,pair,scope,1,allowed)
    for j in range(8):
        probe=[0]*8
        probe[j]=1
        require(not engine.ask('pin',*probe),'binding')
    for tool,role,index,count,new in itertools.product(range(1,4),range(1,5),
            (-1,0,1,4,48,85,96,143,144,191,192,4079,4080),(0,1,2,126,127),(0,1,2,0x7ff0000000000000)):
        engine.ask('word',tool,role,index,-1,count,0,new)
    ok=[1,64,16,1,0,0,1,1,1,1]
    for j in range(10):
        for k in [-1,0,1,2,64,65,12<<36,(12<<36)+1]:
            values=ok.copy()
            values[j]=k
            engine.ask('gate',*values)
    return dict(engine.calls-baseline)


@dataclass(frozen=True)
class Candidate:
    role:str
    words:tuple
    raw:bytes
    evidence:dict


def build(before,role,edits,evidence):
    weights=list(trial.parse(before))
    items=[]
    for index,packed in edits:
        offset=identify.OFFSET[role]+index
        old=kernels.bits(weights[offset])
        items.append((index,old,packed))
        weights[offset]=kernels.value(packed)
    return Candidate(role,tuple(items),trial.serialize(weights),evidence)


def alignment(engine,e,source,left):
    require(left is not None and e.reference is not None,'reference_required')
    ticket=repair.Ticket(repair.SCOPE,sha(e.reference),sha(e.before),e.expected)
    candidate,reason=repair.plan(engine.align,left,source,ticket)
    if candidate is None:
        return None,reason
    target=build(source,candidate.tensor_name,[(candidate.index,struct.unpack('<q',candidate.new)[0])],
                 dict(sign=candidate.sign,anchor=sha(left),report=reason))
    require(target.raw==candidate.projected and sha(target.raw)==ticket.expected,'alignment_target')
    return target,None


def responses(engine,e,source):
    w=trial.parse(source)
    requests=[]
    def teacher(i,fmt):
        require(0<=i<64 and fmt in ('e','f') and (i,fmt) not in requests,'query')
        requests.append((i,fmt))
        return identify.cast(e.teacher[i],fmt)
    q,log=identify.plan(engine.response,w,[x for x,m in e.calibration],teacher,'new')
    require(32<=len(requests)<=34,'probe_budget')
    if not q:
        return None,'response_not_unique'
    role,j,t,word=q
    require(kernels.Golden.add(kernels.bits(w[identify.OFFSET[role]+j]),t,1,1)==word,'response_word')
    return build(source,role,[(j,word)],dict(requests=len(requests),counts=log['count'],grid=t)),None


def rank(engine,e,source):
    residuals=difference(e,source)
    if any(t%model.H for lane in residuals for t in lane):
        return None,'rank_grid'
    observations=[[t//model.H for t in lane] for lane in residuals]
    if any(abs(t)>768000 for lane in observations for t in lane):
        return None,'rank_domain'
    pages=[qualify.reference_page(g,r) for r in observations for g in range(16)]
    if engine.rank:
        actual=engine.rank.plan(observations)
        require(actual==pages,'rank_inversion')
        pages=actual
    total=engine.rank.cert(pages) if engine.rank else qualify.reference_cert(pages)
    if total<=0:
        return None,'rank_certificate'
    delta=qualify.unpack(pages)
    current=trial.parse(source)
    edits=[]
    for j,old in enumerate(current[4128:4272]):
        base=int(F(old)*model.Q)
        step=delta[j//48][j%48]*model.H
        word=model.bits(base+step)
        if engine.rank:
            word=engine.rank.run('patch_word',[j,kernels.bits(old),base,0,*pages],word)
            engine.rank.run('patch_word',[j,word,base,1,*pages],kernels.bits(old))
        if step:
            edits.append((j,word))
    return build(source,'w2',edits,dict(norm_q40=total,orthogonal=digest(observations))),None


def resolve(engine,handle,e,before,left=None):
    if handle==257:
        return alignment(engine,e,before,left)
    if handle==513:
        return responses(engine,e,before)
    if handle==894:
        return rank(engine,e,before)
    raise ValueError('invalid_lowering')


def validate(engine,handle,source,candidate):
    role=ROLES.index(candidate.role)+1
    tool,maximum=divmod(handle,256)
    n=len(candidate.words)
    require(1<=n<=maximum,'word_count')
    copied=bytearray(source)
    last=-1
    operations=[]
    for i,old,new in candidate.words:
        require(engine.ask('word',tool,role,i,last,n,old,new)==1,'site')
        last=i
        start=len(trial.PREFIX)+8*(identify.OFFSET[candidate.role]+i)
        expected,replacement=struct.pack('<q',old),struct.pack('<q',new)
        require(copied[start:start+8]==expected,'preimage')
        copied[start:start+8]=replacement
        operations.append(dict(index=i,expected_hex=expected.hex(),replacement_hex=replacement.hex()))
    require(bytes(copied)==candidate.raw,'unlisted_change')
    return operations
