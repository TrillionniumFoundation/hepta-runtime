"""Finite-family E6 oracle and native runtime adapter. Pure integer ABI."""
import ctypes
from hashlib import sha256
from pathlib import Path
import json

HERE=Path(__file__).resolve().parent
SOURCE="0f9415620d69936635e5bbdf3f246ead85d39d7e219bcb014c8fb6b00758413a"
CORE="7fce0409d27df1a1857466043888519f31d9923623cd094d055c18fc102dded9"
SHARED="090c5f25a911e78b830b4e577d904193620a6e6c623c67391fa2138c23aa693c"
FIXTURE="9f9b2a2b797b97df923de6c6a49750c0b24c93c72621d5d744e2932031a28da3"
SCALE=10**9
MAX=10*SCALE
EMPTY=[0]*13


def digest(p):
    return sha256(p.read_bytes()).hexdigest()


def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


def validate(args,n):
    if len(args)!=n or any(type(x) is not int or not -(1<<63)<=x<1<<63 for x in args):
        raise ValueError("expected exact signed integer ABI")


def score(arm, mode, budget, row):
    validate([arm,mode,budget,*row],16)
    flags,words,unsafe=row[:3]
    if not 1<=arm<=4 or mode not in (0,1,2) or not 0<=words<=budget<=147:
        return None
    if unsafe!=0 or flags!=(255 if mode==0 else 31):
        return None
    gains=[]
    for m,r,n,bad,p in (row[3:8],row[8:13]):
        if not (0<=m<=MAX and -MAX<=r<=0 and -MAX<=n<=0 and bad==0):
            return None
        if mode==1:
            if p!=-1:
                return None
            p=0   # scope limited to the declared J, never a priced decision
        elif not 0<=p<=MAX:
            return None
        gains.append(100*m-25*r-n-100*p)
    worst=min(gains)
    if worst<=0:
        return None
    return worst,-words,-arm


def pack(rank):
    if rank is None:
        return 0
    worst,negwords,negid=rank
    return worst*2048+(147+negwords)*8+5+negid


def decode(value):
    validate([value],1)
    if value==0:
        return dict(index=0,robust_units=0,changed_words=0)
    gain,tail=divmod(value,2048)
    sparse,priority=divmod(tail,8)
    if not (1<=gain<=126*MAX and 0<=sparse<=147 and 1<=priority<=4):
        raise ValueError("invalid rank encoding")
    return dict(index=5-priority,robust_units=gain,changed_words=147-sparse)


def choose(mode,budget,rows):
    if len(rows)!=4:
        raise ValueError("exactly four candidate slots required")
    feasible=(score(i,mode,budget,row) for i,row in enumerate(rows,1))
    return pack(max((item for item in feasible if item is not None),default=None))


class Native:
    def __init__(self,root,out):
        import sys
        root=root.resolve(strict=True)
        sys.path.insert(0,str(root))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import emit_program_machine, compile_program_machine
        if digest(HERE/"select.hia")!=SOURCE:
            raise ValueError("unqualified source")
        verified=assemble_program((HERE/"select.hia").read_bytes())
        if verified.sha256!=CORE:
            raise ValueError("unqualified Core")
        image=out/"planner.so"
        compile_program_machine(emit_program_machine(verified),program=verified,
                                output=image,linker="ld",timeout_seconds=30)
        if digest(image)!=SHARED:
            raise ValueError("unqualified image")
        self.lib=ctypes.CDLL(str(image))
        for f,n in (("wsp_choose4",54),("wsp_rank",16)):
            fn=getattr(self.lib,f)
            fn.argtypes=[ctypes.c_int64]*n
            fn.restype=ctypes.c_int64

    def call(self,function,args):
        sizes={"wsp_choose4":54,"wsp_rank":16}
        validate(args,sizes[function])
        return int(getattr(self.lib,function)(*args))


def decide(mode,budget,rows,native=None):
    result=choose(mode,budget,rows)
    if native:
        arguments=[mode,budget]+[x for row in rows for x in row]
        raw=native.call("wsp_choose4",arguments)
        if raw!=result:
            raise RuntimeError("selector disagreement, keep parent")
        return decode(raw)
    return decode(result)
