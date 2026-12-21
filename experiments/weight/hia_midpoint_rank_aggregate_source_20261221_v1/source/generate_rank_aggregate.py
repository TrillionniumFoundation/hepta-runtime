"""SOURCE_ONLY ordered exact rank aggregation; no arithmetic target is run.

The input carries one original nonempty family and every state in order.
Winning intervals must be authenticated by the future host to actual prior
row/inverse/cut/projection results. The kernel itself only checks the declared
rank/mask structure, applies the original allowed-action rule, and intersects.
"""
from asm_builder import Function
from safe_ops import block
from layout import *

LOANS = [("input","readbuf"),("output","mutbuf"),("w","mutbuf")]
LN = ["input","output","w"]

def validate_record():
    fields=[("input","readbuf"),"i","target","lo","hi"]
    names=["input","i","target","lo","hi"]
    f=Function("ag_validate_record",fields,effects="read,trap")
    b=block(f,"entry",fields)
    off=b.op("int.add.checked",b.c(AGG_INPUT_HEADER),b.op("int.mul.checked",b.v("i"),b.c(AGG_RECORD_BYTES)))
    state=b.load(b.v("input"),off)
    masks=b.load(b.v("input"),b.op("int.add.checked",off,b.c(8)))
    winner=b.load(b.v("input"),b.op("int.add.checked",off,b.c(16)))
    winning=b.load(b.v("input"),b.op("int.add.checked",off,b.c(24)))
    legal=b.op("bit.and",masks,b.c(63))
    inner=b.op("bit.and",b.op("int.shr.checked",masks,b.c(8)),b.c(63))
    outer=b.op("bit.and",b.op("int.shr.checked",masks,b.c(16)),b.c(63))
    reserved=b.op("bit.and",masks,b.c(((1<<64)-1)^0x003F3F3F))
    ok=b.all([b.cmp("eq",state,b.v("i")),b.cmp("eq",reserved,b.c(0)),
              b.cmp("ne",legal,b.c(0)),b.cmp("ne",inner,b.c(0)),b.cmp("ne",outer,b.c(0)),
              b.cmp("eq",b.op("bit.and",inner,outer),inner),
              b.cmp("eq",b.op("bit.and",outer,legal),outer)])
    more=fields+["legal","winner","winning"]
    more_names=names+["legal","winner","winning"]
    b.branch(ok,("competitor",b.values(names)+[legal,winner,winning]),("error",[b.v("input")]))
    b=block(f,"competitor",more)
    bit=b.op("int.shl.checked",b.c(1),b.v("target"))
    others=b.op("bit.and",b.v("legal"),b.op("bit.xor",bit,b.c(63)))
    islegal=b.op("bit.and",b.v("legal"),bit)
    b.branch(b.cmp("eq",others,b.c(0)),
             ("sole",b.values(more_names)+[islegal]),
             ("winner_range",b.values(more_names)+[islegal,others]))
    sole_fields=more+["islegal"]
    b=block(f,"sole",sole_fields)
    domain=b.op("bit.or",b.op("int.shl.checked",b.v("hi"),b.c(32)),b.v("lo"))
    ok=b.all([b.cmp("ne",b.v("islegal"),b.c(0)),b.cmp("eq",b.v("winner"),b.c(255)),
              b.cmp("eq",b.v("winning"),domain)])
    b.ret(b.select(ok,b.c(0),b.c(1)))
    other_fields=more+["islegal","others"]
    other_names=more_names+["islegal","others"]
    b=block(f,"winner_range",other_fields)
    ok=b.cmp("lt",b.v("winner"),b.c(6))
    b.branch(ok,("winner_mask",b.values(other_names)),("error",[b.v("input")]))
    b=block(f,"winner_mask",other_fields)
    bit=b.op("int.shl.checked",b.c(1),b.v("winner"))
    ok=b.cmp("ne",b.op("bit.and",b.v("others"),bit),b.c(0))
    b.branch(ok,("target",b.values(other_names)),("error",[b.v("input")]))
    b=block(f,"target",other_fields)
    b.branch(b.cmp("eq",b.v("islegal"),b.c(0)),
             ("illegal",b.values(other_names)),("winning",b.values(other_names)))
    b=block(f,"illegal",other_fields)
    b.ret(b.select(b.cmp("eq",b.v("winning"),b.c(EMPTY_PACKED)),b.c(0),b.c(1)))
    b=block(f,"winning",other_fields)
    b.branch(b.cmp("eq",b.v("winning"),b.c(EMPTY_PACKED)),("ok",[b.v("input")]),
             ("rank_shape",b.values(other_names)))
    b=block(f,"rank_shape",other_fields)
    lo=b.op("bit.and",b.v("winning"),b.c(0xFFFFFFFF))
    hi=b.op("int.shr.checked",b.v("winning"),b.c(32))
    anchored=b.boolean("or",b.cmp("eq",lo,b.v("lo")),b.cmp("eq",hi,b.v("hi")))
    ok=b.all([b.cmp("le",b.v("lo"),lo),b.cmp("le",lo,hi),
              b.cmp("le",hi,b.v("hi")),anchored])
    b.ret(b.select(ok,b.c(0),b.c(1)))
    b=block(f,"ok",[("input","readbuf")]);b.ret(b.c(0))
    b=block(f,"error",[("input","readbuf")]);b.ret(b.c(1))
    return f

def allowed_interval():
    # w is an internal loan marker, intentionally unmodified; no scalar export.
    fields=[("w","mutbuf"),"mode","members","winning","domain"]
    f=Function("ag_allowed_interval",fields,effects="read,trap")
    b=block(f,"entry",fields)
    b.branch(b.cmp("eq",b.v("mode"),b.c(0)),
             ("illegal",b.values(["w","members","domain"])),
             ("legal",b.values(["w","mode","members","winning","domain"])))
    b=block(f,"illegal",[("w","mutbuf"),"members","domain"])
    include=b.cmp("ne",b.op("bit.and",b.v("members"),b.c(2)),b.c(0))
    b.ret(b.select(include,b.v("domain"),b.c(EMPTY_PACKED)))
    b=block(f,"legal",fields)
    b.branch(b.cmp("eq",b.v("mode"),b.c(1)),
             ("sole",b.values(["w","members","domain"])),
             ("contested",b.values(["w","members","winning","domain"])))
    b=block(f,"sole",[("w","mutbuf"),"members","domain"])
    include=b.cmp("ne",b.op("bit.and",b.v("members"),b.c(1)),b.c(0))
    b.ret(b.select(include,b.v("domain"),b.c(EMPTY_PACKED)))
    cf=[("w","mutbuf"),"members","winning","domain"]
    b=block(f,"contested",cf)
    b.branch(b.cmp("eq",b.v("members"),b.c(0)),("empty",[b.v("w")]),
             ("not_empty",b.values(["w","members","winning","domain"])))
    b=block(f,"not_empty",cf)
    b.branch(b.cmp("eq",b.v("members"),b.c(3)),("whole",b.values(["w","domain"])),
             ("single",b.values(["w","members","winning","domain"])))
    b=block(f,"single",cf)
    b.branch(b.cmp("eq",b.v("members"),b.c(1)),("win",b.values(["w","winning"])),
             ("complement",b.values(["w","winning","domain"])))
    wf=[("w","mutbuf"),"winning","domain"]
    b=block(f,"complement",wf)
    b.branch(b.cmp("eq",b.v("winning"),b.c(EMPTY_PACKED)),("whole",b.values(["w","domain"])),
             ("win_nonempty",b.values(["w","winning","domain"])))
    b=block(f,"win_nonempty",wf)
    b.branch(b.cmp("eq",b.v("winning"),b.v("domain")),("empty",[b.v("w")]),
             ("halfline",b.values(["w","winning","domain"])))
    b=block(f,"halfline",wf)
    dlo=b.op("bit.and",b.v("domain"),b.c(0xFFFFFFFF))
    dhi=b.op("int.shr.checked",b.v("domain"),b.c(32))
    wlo=b.op("bit.and",b.v("winning"),b.c(0xFFFFFFFF))
    whi=b.op("int.shr.checked",b.v("winning"),b.c(32))
    b.branch(b.cmp("eq",wlo,dlo),("upper", [b.v("w"),whi,dhi]),
             ("lower",[b.v("w"),dlo,wlo]))
    b=block(f,"upper",[("w","mutbuf"),"whi","dhi"])
    lower=b.op("int.add.checked",b.v("whi"),b.c(1))
    b.ret(b.op("bit.or",b.op("int.shl.checked",b.v("dhi"),b.c(32)),lower))
    b=block(f,"lower",[("w","mutbuf"),"dlo","wlo"])
    upper=b.op("int.sub.checked",b.v("wlo"),b.c(1))
    b.ret(b.op("bit.or",b.op("int.shl.checked",upper,b.c(32)),b.v("dlo")))
    b=block(f,"empty",[("w","mutbuf")]);b.ret(b.c(EMPTY_PACKED))
    b=block(f,"whole",[("w","mutbuf"),"domain"]);b.ret(b.v("domain"))
    b=block(f,"win",[("w","mutbuf"),"winning"]);b.ret(b.v("winning"))
    return f

def absorb():
    """Original strict-update witnesses; local empties leave bounds unchanged."""
    fields=[("w","mutbuf"),"base","state","packed"]
    f=Function("ag_absorb",fields,effects="read,write,trap")
    b=block(f,"entry",fields)
    b.branch(b.cmp("eq",b.v("packed"),b.c(EMPTY_PACKED)),
             ("empty",b.values(["w","base","state"])),
             ("nonempty",b.values(["w","base","state","packed"])))
    b=block(f,"empty",[("w","mutbuf"),"base","state"])
    count_off=b.op("int.add.checked",b.v("base"),b.c(32))
    first_off=b.op("int.add.checked",b.v("base"),b.c(40))
    count=b.load(b.v("w"),count_off);first=b.load(b.v("w"),first_off)
    first=b.select(b.cmp("eq",first,b.c(NONE_STATE)),b.v("state"),first)
    b.store(b.v("w"),count_off,b.op("int.add.checked",count,b.c(1)))
    b.store(b.v("w"),first_off,first);b.ret(b.c(0))
    b=block(f,"nonempty",fields)
    lo=b.load(b.v("w"),b.v("base"))
    hi_off=b.op("int.add.checked",b.v("base"),b.c(8))
    lw_off=b.op("int.add.checked",b.v("base"),b.c(16))
    uw_off=b.op("int.add.checked",b.v("base"),b.c(24))
    hi=b.load(b.v("w"),hi_off);lw=b.load(b.v("w"),lw_off);uw=b.load(b.v("w"),uw_off)
    newlo=b.op("bit.and",b.v("packed"),b.c(0xFFFFFFFF))
    newhi=b.op("int.shr.checked",b.v("packed"),b.c(32))
    tighterlo=b.cmp("gt",newlo,lo);tighterhi=b.cmp("lt",newhi,hi)
    b.store(b.v("w"),b.v("base"),b.select(tighterlo,newlo,lo))
    b.store(b.v("w"),hi_off,b.select(tighterhi,newhi,hi))
    b.store(b.v("w"),lw_off,b.select(tighterlo,b.v("state"),lw))
    b.store(b.v("w"),uw_off,b.select(tighterhi,b.v("state"),uw))
    b.ret(b.c(0))
    return f

def rank_aggregate():
    f=Function("wsp_rank_aggregate",LOANS,returns="u32",effects="read,write,trap")
    b=block(f,"entry",LOANS)
    il=b.length(b.v("input"));ol=b.length(b.v("output"));wl=b.length(b.v("w"))
    ok=b.all([b.cmp("ge",il,b.c(AGG_INPUT_HEADER)),
              b.cmp("le",il,b.c(AGG_INPUT_HEADER+MAX_STATES*AGG_RECORD_BYTES)),
              b.cmp("ge",ol,b.c(AGG_OUTPUT_HEADER)),
              b.cmp("le",ol,b.c(AGG_OUTPUT_HEADER+MAX_STATES*AGG_RECORD_BYTES)),
              b.cmp("eq",wl,b.c(AGG_WORK_BYTES))])
    b.branch(ok,("header",b.values(LN)+[il,ol]),("error1",b.values(LN)))
    for code in range(1,6):
        b=block(f,"error"+str(code),LOANS);b.ret(b.c(code,"u32"))
    b=block(f,"header",LOANS+["il","ol"])
    n=b.load(b.v("input"),24);coord=b.load(b.v("input"),32)
    lo=b.load(b.v("input"),40);hi=b.load(b.v("input"),48)
    ok=b.all([b.cmp("eq",b.load(b.v("input"),0),b.c(AGG_INPUT_MAGIC)),
              b.cmp("eq",b.load(b.v("input"),8),b.c(VERSION)),
              b.cmp("eq",b.load(b.v("input"),16),b.v("il")),
              b.cmp("eq",b.load(b.v("input"),56),b.c(0)),
              b.cmp("ge",n,b.c(1)),b.cmp("le",n,b.c(MAX_STATES)),
              b.cmp("lt",coord,b.c(MAX_COORDINATES)),
              b.cmp("le",lo,hi),b.cmp("le",hi,b.c(MAX_RANK))])
    flds=LOANS+["il","ol","n","coord","lo","hi"]
    nms=LN+["il","ol","n","coord","lo","hi"]
    b.branch(ok,("sizes",b.values(LN+["il","ol"])+[n,coord,lo,hi]),("error2",b.values(LN)))
    b=block(f,"sizes",flds)
    data=b.op("int.mul.checked",b.v("n"),b.c(AGG_RECORD_BYTES))
    ok=b.all([b.cmp("eq",b.v("il"),b.op("int.add.checked",data,b.c(AGG_INPUT_HEADER))),
              b.cmp("eq",b.v("ol"),b.op("int.add.checked",data,b.c(AGG_OUTPUT_HEADER)))])
    target=b.select(b.cmp("lt",b.v("coord"),b.c(98)),b.c(2),b.c(3))
    target=b.select(b.cmp("lt",b.v("coord"),b.c(49)),b.c(1),target)
    fields=LOANS+["n","coord","lo","hi","target"]
    names=LN+["n","coord","lo","hi","target"]
    b.branch(ok,("validate",b.values(LN+["n","coord","lo","hi"])+[target,b.c(0)]),
             ("error3",b.values(LN)))
    loopfields=fields+["i"];loopnames=names+["i"]
    b=block(f,"validate",loopfields)
    b.branch(b.cmp("eq",b.v("i"),b.v("n")),("initialize",b.values(names)),
             ("validate_one",b.values(loopnames)))
    b=block(f,"validate_one",loopfields)
    rc=b.call("ag_validate_record",b.v("input"),b.v("i"),b.v("target"),b.v("lo"),b.v("hi"))
    b.branch(b.cmp("eq",rc,b.c(0)),
             ("validate",b.values(names)+[b.op("int.add.checked",b.v("i"),b.c(1))]),
             ("error4",b.values(LN)))
    b=block(f,"initialize",fields)
    b.fill(b.v("output"));b.fill(b.v("w"))
    for base in (0,64):
        for off,val in ((0,b.v("lo")),(8,b.v("hi")),(16,b.c(NONE_STATE)),
                        (24,b.c(NONE_STATE)),(40,b.c(NONE_STATE))):
            b.store(b.v("w"),base+off,val)
    domain=b.op("bit.or",b.op("int.shl.checked",b.v("hi"),b.c(32)),b.v("lo"))
    for off,val in ((0,b.c(AGG_OUTPUT_MAGIC)),(8,b.c(VERSION)),(24,b.v("n")),
                    (32,b.v("coord")),(40,domain)):
        b.store(b.v("output"),off,val)
    runfields=LOANS+["n","target","domain","i"]
    runnames=LN+["n","target","domain","i"]
    b.jump("run",*b.values(LN+["n","target"]),domain,b.c(0))
    b=block(f,"run",runfields)
    b.branch(b.cmp("eq",b.v("i"),b.v("n")),("final",b.values(LN+["n"])),
             ("local",b.values(runnames)))
    b=block(f,"local",runfields)
    off=b.op("int.add.checked",b.c(AGG_INPUT_HEADER),b.op("int.mul.checked",b.v("i"),b.c(AGG_RECORD_BYTES)))
    masks=b.load(b.v("input"),b.op("int.add.checked",off,b.c(8)))
    winner=b.load(b.v("input"),b.op("int.add.checked",off,b.c(16)))
    winning=b.load(b.v("input"),b.op("int.add.checked",off,b.c(24)))
    legal=b.op("bit.and",masks,b.c(63))
    bit=b.op("int.shl.checked",b.c(1),b.v("target"))
    islegal=b.cmp("ne",b.op("bit.and",legal,bit),b.c(0))
    others=b.op("bit.and",legal,b.op("bit.xor",bit,b.c(63)))
    mode=b.select(b.cmp("eq",others,b.c(0)),b.c(1),b.c(2))
    mode=b.select(islegal,mode,b.c(0))
    present=b.cmp("ne",winner,b.c(255))
    safe_winner=b.select(present,winner,b.c(0))
    locals_=[]
    for shift in (8,16):
        allowed=b.op("bit.and",b.op("int.shr.checked",masks,b.c(shift)),b.c(63))
        target_in=b.op("bit.and",b.op("int.shr.checked",allowed,b.v("target")),b.c(1))
        comp_in=b.op("bit.and",b.op("int.shr.checked",allowed,safe_winner),b.c(1))
        comp_in=b.select(present,comp_in,b.c(0))
        members=b.op("bit.or",target_in,b.op("int.shl.checked",comp_in,b.c(1)))
        locals_.append(b.call("ag_allowed_interval",b.v("w"),mode,members,winning,b.v("domain")))
    inner,outer=locals_
    ie=b.cmp("eq",inner,b.c(EMPTY_PACKED));oe=b.cmp("eq",outer,b.c(EMPTY_PACKED))
    ilo=b.op("bit.and",inner,b.c(0xFFFFFFFF));ihi=b.op("int.shr.checked",inner,b.c(32))
    olo=b.op("bit.and",outer,b.c(0xFFFFFFFF));ohi=b.op("int.shr.checked",outer,b.c(32))
    nonempty_outer=b.cmp("ne",outer,b.c(EMPTY_PACKED))
    contained=b.all([nonempty_outer,b.cmp("le",olo,ilo),b.cmp("le",ihi,ohi)])
    ok=b.boolean("or",ie,contained)
    b.branch(ok,("store_local",b.values(runnames)+[inner,outer]),("error5",b.values(LN)))
    b=block(f,"store_local",runfields+["inner","outer"])
    outoff=b.op("int.add.checked",b.c(AGG_OUTPUT_HEADER),b.op("int.mul.checked",b.v("i"),b.c(AGG_RECORD_BYTES)))
    ie=b.select(b.cmp("eq",b.v("inner"),b.c(EMPTY_PACKED)),b.c(1),b.c(0))
    oe=b.select(b.cmp("eq",b.v("outer"),b.c(EMPTY_PACKED)),b.c(2),b.c(0))
    flags=b.op("bit.or",ie,oe)
    for delta,val in ((0,b.v("i")),(8,b.v("inner")),(16,b.v("outer")),(24,flags)):
        b.store(b.v("output"),b.op("int.add.checked",outoff,b.c(delta)),val)
    b.call("ag_absorb",b.v("w"),b.c(0),b.v("i"),b.v("inner"))
    b.call("ag_absorb",b.v("w"),b.c(64),b.v("i"),b.v("outer"))
    b.jump("run",*b.values(LN+["n","target","domain"]),b.op("int.add.checked",b.v("i"),b.c(1)))
    b=block(f,"final",LOANS+["n"])
    for base,dst in ((0,48),(64,104)):
        lower=b.load(b.v("w"),base)
        upper=b.load(b.v("w"),base+8)
        lw=b.load(b.v("w"),base+16)
        uw=b.load(b.v("w"),base+24)
        count=b.load(b.v("w"),base+32)
        first=b.load(b.v("w"),base+40)
        empty=b.boolean("or",b.cmp("ne",count,b.c(0)),b.cmp("gt",lower,upper))
        packed=b.op("bit.or",b.op("int.shl.checked",upper,b.c(32)),lower)
        packed=b.select(empty,b.c(EMPTY_PACKED),packed)
        for delta,val in ((0,lower),(8,upper),(16,lw),(24,uw),(32,count),(40,first),(48,packed)):
            b.store(b.v("output"),dst+delta,val)
    b.store(b.v("output"),160,b.v("n"))
    b.store(b.v("output"),16,b.c(1))
    b.ret(b.c(0,"u32"))
    return f
