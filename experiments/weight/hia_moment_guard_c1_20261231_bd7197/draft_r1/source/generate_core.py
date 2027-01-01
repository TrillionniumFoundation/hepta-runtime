# Copyright 2027 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate a new C=1, n=2 F32 moment guard/project/restore Core source.
Not run in draft preparation. No compiler, native load, model or fit.
The Builder is copied byte-for-byte from the preserved Q29 generator.
"""
import json

ONE = 0x3f800000
SIGN = 0x80000000
MAG = 0x7fffffff
MAGIC = 0x3144524147554d48
PARENT_BYTES, COMMAND_BYTES, STATE_BYTES = 48, 16, 224
TARGET, SCRATCH = 128, 176
PASS, NEEDS_REPAIR, RESTORED = 0, 1, 2
BAD_LENGTH, BAD_COMMAND, STALE_PARENT, INVALID_DOMAIN, OVER_BUDGET = 3, 4, 5, 6, 7

class Builder:
    def __init__(self):
        self.functions = []
        self.serial = 0

    def fn(self, name, params, returns, effects):
        self.function = dict(name=name, params=[dict(name=n, type=t) for n,t in params],
                             returns=returns, effects=effects, entry="entry", blocks=[])
        self.functions.append(self.function)
        return self.block("entry", params, exact=True)

    def block(self, name, params, exact=False):
        values = [(n if exact else name + "_" + n, t) for n,t in params]
        self.current = dict(id=name, params=[dict(name=n, type=t) for n,t in values], ops=[])
        self.function["blocks"].append(self.current)
        return tuple(n for n,t in values)

    def op(self, typ, name, args=(), **attrs):
        self.serial += 1
        v = "v" + str(self.serial)
        self.current["ops"].append(dict(op=name, args=list(args),
            out=[] if typ is None else [dict(name=v,type=typ)], attrs=attrs))
        return v if typ is not None else None

    def c(self, value, typ="u64"):
        return self.op(typ,"const",value=value)

    def cast(self, value, typ):
        return self.op(typ,"int.cast",[value],mode="wrap")

    def call(self, typ, name, *args):
        return self.op(typ,"call",args,function=name)

    def ret(self, *args):
        self.current["term"] = dict(op="ret",values=list(args))

    def jump(self, name, *args):
        self.current["term"] = dict(op="jump",target=name,args=list(args))

    def branch(self, condition, yes, yargs, no, nargs=()):
        self.current["term"] = dict(op="branch",cond=condition,
             then=dict(target=yes,args=list(yargs)), **{"else":dict(target=no,args=list(nargs))})

    def trap(self, code):
        self.current["term"] = dict(op="trap",code=code)

    def binary(self, typ, opcode, a, b):
        return self.op(typ, opcode, [a,b])

    def load_le(self, buffer, offset, width):
        total = self.c(0)
        for j in range(width):
            where = self.binary("usize","int.add.checked",offset,self.c(j,"usize"))
            byte = self.op("u8","buffer.load",[buffer,where])
            wide = self.cast(byte,"u64")
            shifted = self.binary("u64","int.shl.checked",wide,self.c(8*j))
            total = self.binary("u64","bit.or",total,shifted)
        return total

    def store_le(self, buffer, offset, value):
        for j in range(8):
            where = self.binary("usize","int.add.checked",offset,self.c(j,"usize"))
            shifted = self.binary("u64","int.shr.checked",value,self.c(8*j))
            self.op(None,"buffer.store",[buffer,where,self.cast(shifted,"u8")])


def all_of(b, items):
    value = b.c(True, "bool")
    for item in items:
        value = b.binary("bool", "bool.and", value, item)
    return value

def bitflag(b, predicate):
    return b.op("u64", "select", [predicate, b.c(1), b.c(0)])

def bind(b, name, spec):
    return dict(zip((n for n,t in spec), b.block(name, spec)))

def values(context, spec):
    return [context[n] for n,t in spec]

def store32(b, buffer, offset, word):
    for j in range(4):
        byte = b.cast(b.binary("u64", "int.shr.checked", word, b.c(8*j)), "u8")
        b.op(None, "buffer.store", [buffer, b.c(offset+j, "usize"), byte])

def words_at(b, buffer, base):
    return [b.load_le(buffer, b.c(base+4*j, "usize"), 4) for j in range(12)]

def copy48(b, src, source_base, dst, dest_base):
    for j in range(48):
        byte = b.op("u8", "buffer.load", [src, b.c(source_base+j, "usize")])
        b.op(None, "buffer.store", [dst, b.c(dest_base+j, "usize"), byte])

def diff(b, old, new):
    mask, count, byte_count = b.c(0), b.c(0), b.c(0)
    for j,(a,z) in enumerate(zip(old,new)):
        changed = b.binary("bool", "compare.ne", a, z)
        mask = b.binary("u64", "bit.or", mask,
            b.op("u64", "select", [changed, b.c(1<<j), b.c(0)]))
        count = b.binary("u64", "int.add.checked", count, bitflag(b, changed))
        for k in range(4):
            x = b.binary("u64", "bit.and", b.binary("u64", "int.shr.checked", a, b.c(8*k)), b.c(255))
            y = b.binary("u64", "bit.and", b.binary("u64", "int.shr.checked", z, b.c(8*k)), b.c(255))
            byte_count = b.binary("u64", "int.add.checked", byte_count,
                bitflag(b, b.binary("bool", "compare.ne", x, y)))
    return mask,count,byte_count

def report(b, state, mode, status, mask, math_mask, count, byte_count,
           lo0, up0, lo1, up1, before, after, wrote):
    fields = [b.c(MAGIC),b.c(1),mode,status,mask,math_mask,count,byte_count,
              lo0,up0,lo1,up1,bitflag(b,before),bitflag(b,after),b.c(wrote),b.c(0)]
    b.op(None,"call",[state]+fields,function="write_report")

def empty_report(b, context, status):
    zero = b.c(0)
    report(b,context["state"],context["mode"],b.c(status),zero,zero,zero,zero,
           zero,zero,zero,zero,context["same"],context["same"],0)
    b.ret(b.c(status,"u32"))

def helpers(b):
    report_args=b.fn("write_report",[("state","mutbuf")]+[(f"field{i}","u64") for i in range(16)],
                     [],["write","trap"])
    report_state,report_fields=report_args[0],report_args[1:]
    for i,word in enumerate(report_fields):
        b.store_le(report_state,b.c(8*i,"usize"),word)
    b.ret()

    p,s=b.fn("same_target",[("parent","readbuf"),("state","readbuf")],["bool"],["read","trap"])
    b.jump("loop",p,s,b.c(0,"usize"),b.c(True,"bool"))
    p,s,i,same=b.block("loop",[("p","readbuf"),("s","readbuf"),("i","usize"),("same","bool")])
    more=b.binary("bool","compare.lt",i,b.c(48,"usize"))
    b.branch(more,"step",[p,s,i,same],"done",[same])
    p,s,i,same=b.block("step",[("p","readbuf"),("s","readbuf"),("i","usize"),("same","bool")])
    x=b.op("u8","buffer.load",[p,i])
    y=b.op("u8","buffer.load",[s,b.binary("usize","int.add.checked",i,b.c(TARGET,"usize"))])
    same=b.binary("bool","bool.and",same,b.binary("bool","compare.eq",x,y))
    b.jump("loop",p,s,b.binary("usize","int.add.checked",i,b.c(1,"usize")),same)
    same,=b.block("done",[("same","bool")]);b.ret(same)

    p,shift=b.fn("ceil_shift48",[("p","u64"),("shift","u64")],["u64"],["trap"])
    valid=all_of(b,[b.binary("bool","compare.lt",p,b.c(1<<48)),
                   b.binary("bool","compare.ge",shift,b.c(1)),
                   b.binary("bool","compare.le",shift,b.c(47))])
    b.branch(valid,"divide",[p,shift],"invalid")
    p,shift=b.block("divide",[("p","u64"),("shift","u64")])
    q=b.binary("u64","int.shr.checked",p,shift)
    mask=b.binary("u64","int.sub.checked",b.binary("u64","int.shl.checked",b.c(1),shift),b.c(1))
    rem=b.binary("u64","bit.and",p,mask)
    b.ret(b.binary("u64","int.add.checked",q,bitflag(b,b.binary("bool","compare.ne",rem,b.c(0)))))
    b.block("invalid",[]);b.trap("user")

    mag,=b.fn("ceil_square_c1",[("mag","u64")],["u64"],["trap"])
    valid=b.binary("bool","compare.le",mag,b.c(ONE))
    b.branch(valid,"classify",[mag],"invalid")
    mag,=b.block("classify",[("mag","u64")])
    zero=b.binary("bool","compare.eq",mag,b.c(0))
    b.branch(zero,"zero",(),"nonzero",[mag])
    b.block("zero",[]);b.ret(b.c(0))
    mag,=b.block("nonzero",[("mag","u64")])
    exponent=b.binary("u64","int.shr.checked",mag,b.c(23))
    tiny=b.binary("bool","compare.le",exponent,b.c(51))
    b.branch(tiny,"tiny",(),"square",[mag,exponent])
    b.block("tiny",[]);b.ret(b.c(1))
    mag,exponent=b.block("square",[("mag","u64"),("exponent","u64")])
    mant=b.binary("u64","bit.or",b.binary("u64","bit.and",mag,b.c(0x7fffff)),b.c(1<<23))
    product=b.binary("u64","int.mul.checked",mant,mant)
    subnormal=b.binary("bool","compare.le",exponent,b.c(63))
    b.branch(subnormal,"subnormal",[product,exponent],"normal",[product,exponent])
    product,exponent=b.block("subnormal",[("product","u64"),("exponent","u64")])
    shift=b.binary("u64","int.sub.checked",b.c(151),b.binary("u64","int.mul.checked",exponent,b.c(2)))
    b.ret(b.call("u64","ceil_shift48",product,shift))
    product,exponent=b.block("normal",[("product","u64"),("exponent","u64")])
    high=b.binary("bool","compare.ge",product,b.c(1<<47))
    bit=b.op("u64","select",[high,b.c(47),b.c(46)])
    shift=b.binary("u64","int.sub.checked",bit,b.c(23))
    mant_up=b.call("u64","ceil_shift48",product,shift)
    exponent_field_minus_one=b.binary("u64","int.sub.checked",
        b.binary("u64","int.add.checked",b.binary("u64","int.mul.checked",exponent,b.c(2)),bit),b.c(174))
    bits=b.binary("u64","int.add.checked",
        b.binary("u64","int.shl.checked",exponent_field_minus_one,b.c(23)),mant_up)
    b.ret(bits)
    b.block("invalid",[]);b.trap("user")

    mag,=b.fn("twice_negative_c1",[("mag","u64")],["u64"],["trap"])
    valid=b.binary("bool","compare.le",mag,b.c(ONE))
    b.branch(valid,"pack",[mag],"invalid")
    mag,=b.block("pack",[("mag","u64")])
    subnormal=b.binary("bool","compare.lt",mag,b.c(1<<23))
    shifted=b.binary("u64","int.shl.checked",mag,b.c(1))
    advanced=b.binary("u64","int.add.checked",mag,b.c(1<<23))
    absolute=b.op("u64","select",[subnormal,shifted,advanced])
    signed=b.binary("u64","bit.or",absolute,b.c(SIGN))
    zero=b.binary("bool","compare.eq",mag,b.c(0))
    b.ret(b.op("u64","select",[zero,b.c(0),signed]))
    b.block("invalid",[]);b.trap("user")

BASE=[("parent","readbuf"),("state","mutbuf"),("mode","u64"),("budget","u64"),("same","bool")]
WORD_SPEC=BASE+[(f"w{i}","u64") for i in range(12)]
CALC_SPEC=BASE+[(f"v{i}","u64") for i in range(12)]+[
    ("mask","u64"),("math_mask","u64"),("count","u64"),("bytes","u64"),
    ("lo0","u64"),("up0","u64"),("lo1","u64"),("up1","u64")]

def full_report(b, c, status, after, wrote):
    report(b,c["state"],c["mode"],status,c["mask"],c["math_mask"],c["count"],c["bytes"],
           c["lo0"],c["up0"],c["lo1"],c["up1"],c["same"],after,wrote)

def entry(b):
    parent,command,state=b.fn("moment_guard_c1",
        [("parent","readbuf"),("command","readbuf"),("state","mutbuf")],
        ["u32"],["read","write","trap"])
    valid=all_of(b,[b.binary("bool","compare.eq",b.op("usize","buffer.len",[v]),b.c(n,"usize"))
                   for v,n in [(parent,PARENT_BYTES),(command,COMMAND_BYTES),(state,STATE_BYTES)]])
    b.branch(valid,"command",[parent,command,state],"bad_length")
    b.block("bad_length",[]);b.ret(b.c(BAD_LENGTH,"u32"))
    parent,command,state=b.block("command",[("parent","readbuf"),("command","readbuf"),("state","mutbuf")])
    mode=b.load_le(command,b.c(0,"usize"),8)
    budget=b.load_le(command,b.c(8,"usize"),8)
    valid=all_of(b,[b.binary("bool","compare.le",mode,b.c(2)),
                   b.binary("bool","compare.le",budget,b.c(8))])
    b.branch(valid,"start",[parent,state,mode,budget],"bad_command")
    b.block("bad_command",[]);b.ret(b.c(BAD_COMMAND,"u32"))
    parent,state,mode,budget=b.block("start",[("parent","readbuf"),("state","mutbuf"),("mode","u64"),("budget","u64")])
    same=b.call("bool","same_target",parent,state)
    c=dict(parent=parent,state=state,mode=mode,budget=budget,same=same)
    restore=b.binary("bool","compare.eq",mode,b.c(2))
    b.branch(restore,"restore",values(c,BASE),"check_stale",values(c,BASE))

    c=bind(b,"restore",BASE)
    old=words_at(b,c["state"],TARGET);new=words_at(b,c["parent"],0)
    mask,count,byte_count=diff(b,old,new)
    copy48(b,c["parent"],0,c["state"],TARGET)
    after=b.call("bool","same_target",c["parent"],c["state"])
    zero=b.c(0)
    report(b,c["state"],c["mode"],b.c(RESTORED),mask,zero,count,byte_count,
           zero,zero,zero,zero,c["same"],after,1)
    b.ret(b.c(RESTORED,"u32"))

    c=bind(b,"check_stale",BASE)
    project=b.binary("bool","compare.eq",c["mode"],b.c(1))
    stale=b.binary("bool","bool.and",project,b.op("bool","bool.not",[c["same"]]))
    b.branch(stale,"stale",values(c,BASE),"load",values(c,BASE))
    c=bind(b,"stale",BASE);empty_report(b,c,STALE_PARENT)

    c=bind(b,"load",BASE)
    words=words_at(b,c["state"],TARGET)
    c.update({f"w{i}":w for i,w in enumerate(words)})
    checks=[b.binary("bool","compare.ne",
        b.binary("u64","bit.and",b.binary("u64","int.shr.checked",w,b.c(23)),b.c(255)),b.c(255))
        for w in words]
    checks += [b.binary("bool","compare.eq",words[i],b.c(ONE)) for i in [2,3,10,11]]
    checks += [b.binary("bool","compare.eq",b.binary("u64","bit.and",words[i],b.c(MAG)),b.c(0))
               for i in [4,5]]
    for i in [0,1]:
        mag=b.binary("u64","bit.and",words[i],b.c(MAG))
        negative=b.binary("bool","compare.ne",b.binary("u64","bit.and",words[i],b.c(SIGN)),b.c(0))
        zero=b.binary("bool","compare.eq",mag,b.c(0))
        checks += [b.binary("bool","compare.le",mag,b.c(ONE)),
                   b.binary("bool","bool.or",negative,zero)]
    b.branch(all_of(b,checks),"calculate",values(c,WORD_SPEC),"invalid",values(c,BASE))
    c=bind(b,"invalid",BASE);empty_report(b,c,INVALID_DOMAIN)

    c=bind(b,"calculate",WORD_SPEC)
    old=[c[f"w{i}"] for i in range(12)]
    ds,fs,twice,lows,uppers=[],[],[],[],[]
    math_mask=b.c(0)
    checks=[]
    for i in range(2):
        mag=b.binary("u64","bit.and",old[i],b.c(MAG))
        d=b.op("u64","select",[b.binary("bool","compare.eq",mag,b.c(0)),b.c(0),old[i]])
        lower=b.call("u64","ceil_square_c1",mag)
        doubled=b.call("u64","twice_negative_c1",mag)
        fword=old[6+i]
        fmag=b.binary("u64","bit.and",fword,b.c(MAG))
        neg=b.binary("bool","compare.ne",b.binary("u64","bit.and",fword,b.c(SIGN)),b.c(0))
        neg_nonzero=b.binary("bool","bool.and",neg,b.binary("bool","compare.ne",fmag,b.c(0)))
        flo=b.binary("bool","bool.or",neg_nonzero,b.binary("bool","compare.lt",fmag,lower))
        fhi=b.binary("bool","bool.and",b.op("bool","bool.not",[neg]),b.binary("bool","compare.gt",fmag,mag))
        for flag,bit in [(flo,2*i),(fhi,2*i+1)]:
            math_mask=b.binary("u64","bit.or",math_mask,
                b.op("u64","select",[flag,b.c(1<<bit),b.c(0)]))
        nonnegative=b.op("u64","select",[neg,b.c(0),fmag])
        upper_clamped=b.op("u64","select",[b.binary("bool","compare.gt",nonnegative,mag),mag,nonnegative])
        projected=b.op("u64","select",[b.binary("bool","compare.lt",upper_clamped,lower),lower,upper_clamped])
        checks += [b.binary("bool","compare.le",lower,mag),
                   b.binary("bool","compare.ge",projected,lower),
                   b.binary("bool","compare.le",projected,mag)]
        ds.append(d);fs.append(projected);twice.append(doubled);lows.append(lower);uppers.append(mag)
    candidate=ds+[b.c(ONE),b.c(ONE),b.c(0),b.c(0)]+fs+twice+[b.c(ONE),b.c(ONE)]
    mask,count,byte_count=diff(b,old,candidate)
    checks += [b.binary("bool","compare.le",count,b.c(8)),
               b.binary("bool","compare.le",byte_count,b.c(32))]
    c.update({f"v{i}":w for i,w in enumerate(candidate)})
    c.update(mask=mask,math_mask=math_mask,count=count,bytes=byte_count,
             lo0=lows[0],up0=uppers[0],lo1=lows[1],up1=uppers[1])
    b.branch(all_of(b,checks),"scratch",values(c,CALC_SPEC),"internal_invalid",values(c,BASE))
    c=bind(b,"internal_invalid",BASE);empty_report(b,c,INVALID_DOMAIN)

    c=bind(b,"scratch",CALC_SPEC)
    for i in range(12):store32(b,c["state"],SCRATCH+4*i,c[f"v{i}"])
    guard=b.binary("bool","compare.eq",c["mode"],b.c(0))
    b.branch(guard,"guard_result",values(c,CALC_SPEC),"budget",values(c,CALC_SPEC))
    c=bind(b,"guard_result",CALC_SPEC)
    changed=b.binary("bool","compare.ne",c["count"],b.c(0))
    status=b.op("u64","select",[changed,b.c(NEEDS_REPAIR),b.c(PASS)])
    full_report(b,c,status,c["same"],0)
    b.ret(b.cast(status,"u32"))

    c=bind(b,"budget",CALC_SPEC)
    allowed=b.binary("bool","compare.le",c["count"],c["budget"])
    b.branch(allowed,"commit",values(c,CALC_SPEC),"over_budget",values(c,CALC_SPEC))
    c=bind(b,"over_budget",CALC_SPEC)
    full_report(b,c,b.c(OVER_BUDGET),c["same"],0)
    b.ret(b.c(OVER_BUDGET,"u32"))
    c=bind(b,"commit",CALC_SPEC)
    copy48(b,c["state"],SCRATCH,c["state"],TARGET)
    after=b.call("bool","same_target",c["parent"],c["state"])
    full_report(b,c,b.c(PASS),after,1)
    b.ret(b.c(PASS,"u32"))

def generate():
    b=Builder()
    helpers(b)
    entry(b)
    for function in b.functions:
        for block in function["blocks"]:
            if "term" not in block:
                raise ValueError("Unterminated source block")
    return {"schema":"hepta.hia.program.v8","module":"moment_guard_c1_negative_domain_v1",
            "functions":b.functions}

if __name__=="__main__":
    import argparse,os
    from pathlib import Path
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    raw=(json.dumps(generate(),sort_keys=True,separators=(",",":"))+"\n").encode()
    with args.output.open("xb") as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    directory=os.open(str(args.output.parent),os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(directory)
    finally:os.close(directory)
    print(json.dumps({"status":"CORE_SOURCE_GENERATED_ONLY","bytes":len(raw),
                      "native_calls":0,"compiler_calls":0,"model_calls":0}))
