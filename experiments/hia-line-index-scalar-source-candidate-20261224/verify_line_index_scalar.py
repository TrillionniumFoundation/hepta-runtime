"""Exact source-level numeric line index resolver port; no real file edits."""
if not __debug__:raise SystemExit("active assertions required")
from contextlib import ExitStack
import ctypes,_ctypes,hashlib,json,os,random,struct,subprocess,sys
from pathlib import Path
ROOT=Path(sys.argv[1]).resolve();RUNTIME=Path(sys.argv[2]).resolve()
SOURCE=Path(sys.argv[3]);RUSTC=Path(sys.argv[4]).resolve()
OUT=Path(sys.argv[5]);OUT.mkdir(exist_ok=False)
sys.path.insert(0,str(ROOT))
import z3
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
from hepta.hia_program_runtime import execute_program
sha=lambda b:hashlib.sha256(b).hexdigest()
commit="85b924cbff58002735a45a6c1c91338e5e89731f";path="src/utils/line_hash.rs"
raw=subprocess.check_output(["git","-C",str(RUNTIME),"show",commit+":"+path]);assert (RUNTIME/path).read_bytes()==raw
def extraction(name):
    start=raw.index(("pub(crate) fn "+name+"(").encode())
    end=raw.index(b"\n}\n",start)+2
    return raw[start:end]
strict=extraction("resolve_line_index");clamp=extraction("resolve_line_index_clamped")
rs=OUT/"reference.rs"
rs.write_bytes(strict+b"\n"+clamp+b'''
#[no_mangle]
pub unsafe extern "C" fn strict_reference(i:i64,n:u64,out:*mut u64)->u32 {
    match resolve_line_index(i,n as usize) {
        Ok(v)=>{*out=v as u64;0}
        Err(s)=>{
            *out=0;
            if s=="Line numbers are 1-indexed, use 1 for first line" {1}
            else if s==format!("Line {i} exceeds file length ({n} lines)") {2}
            else if s==format!("Negative index {i} exceeds file length ({n} lines)") {3}
            else {panic!("unexpected original error")}
        }
    }
}
#[no_mangle]
pub unsafe extern "C" fn clamped_reference(i:i64,n:u64,out:*mut u64)->u32 {
    match resolve_line_index_clamped(i,n as usize) {
        Ok((v,clamped))=>{*out=v as u64;if clamped {2}else{0}}
        Err(s)=>{assert_eq!(s,"Line numbers are 1-indexed, use 1 for first line");*out=0;1}
    }
}
''')
rlib=OUT/"ref.so";subprocess.run([str(RUSTC),"--crate-type","cdylib","--edition=2021","-C","opt-level=3","-C","panic=abort",str(rs),"-o",str(rlib)],check=True)
p=assemble_program(SOURCE.read_bytes());d=p.as_dict();functions={f["name"]:f for f in d["functions"]}
assert set(d["exports"])=={"strict_status","strict_value","clamped_status","clamped_value"} and all(f["effects"]==[] for f in functions.values())
idx,total=z3.BitVecs("index total",64);zero=z3.BitVecVal(0,64);max64=z3.BitVecVal((1<<64)-1,64)
width={"i64":64,"u64":64,"u32":32}
def evaluate(f):
    assert len(f["blocks"])==1
    block=f["blocks"][0];vals={"index":idx,"total":total};types={"index":"i64","total":"u64"}
    for o in block["ops"]:
        k=o["op"];out=o["out"][0];t=out["type"];args=[vals[n] for n in o["args"]]
        if k=="const":v=z3.BitVecVal(o["attrs"]["value"],width[t])
        elif k=="int.sub.wrap":v=args[0]-args[1]
        elif k=="int.add.wrap":v=args[0]+args[1]
        elif k=="int.cast":
            assert o["attrs"]=={"mode":"wrap"} and args[0].size()==width[t];v=args[0]
        elif k=="compare.eq":v=args[0]==args[1]
        elif k=="compare.gt":v=args[0]>args[1] if types[o["args"][0]].startswith("i") else z3.UGT(*args)
        elif k=="select":v=z3.If(*args)
        else:raise ValueError(k)
        vals[out["name"]]=v;types[out["name"]]=t
    return vals[block["term"]["values"][0]]
pos=idx>zero;is_zero=idx==zero;mag=z3.If(idx==z3.BitVecVal(-(1<<63),64),max64,-idx)
pos_over=z3.UGT(idx,total);neg_over=z3.UGT(mag,total)
s32=lambda x:z3.BitVecVal(x,32)
strict_status=z3.If(is_zero,s32(1),z3.If(pos,z3.If(pos_over,s32(2),s32(0)),z3.If(neg_over,s32(3),s32(0))))
strict_value=z3.If(strict_status==s32(0),z3.If(pos,idx,total-mag+1),zero)
clamped_status=z3.If(is_zero,s32(1),z3.If(z3.If(pos,pos_over,neg_over),s32(2),s32(0)))
clamped_value=z3.If(is_zero,zero,z3.If(pos,z3.If(pos_over,total,idx),z3.If(neg_over,z3.BitVecVal(1,64),total-mag+1)))
ref={"strict_status":strict_status,"strict_value":strict_value,"clamped_status":clamped_status,"clamped_value":clamped_value}
proof=[]
for n,v in ref.items():
    solver=z3.Solver();solver.add(evaluate(functions[n])!=v);assert solver.check()==z3.unsat,n
    proof.append({"source_export":n,"result":"unsat","smt_sha256":sha(solver.to_smt2().encode())})
# Incorrect i64::MIN treatment is not equivalent to the original checked_neg fallback.
wrongmag=-idx;wrong_status=z3.If(is_zero,s32(1),z3.If(pos,z3.If(pos_over,s32(2),s32(0)),z3.If(z3.UGT(wrongmag,total),s32(3),s32(0))))
solver=z3.Solver();solver.add(wrong_status!=strict_status);assert solver.check()==z3.sat
counter={str(k):str(solver.model()[k]) for k in solver.model()}
image=emit_program_machine(p);obj=OUT/"line-index.o";obj.write_bytes(image.object_bytes)
so=OUT/"line-index.so";compile_program_machine(image,program=p,output=so,kind="shared",linker="ld")
def spans(blob):
    shoff=struct.unpack_from("<Q",blob,40)[0];ss,num=struct.unpack_from("<HH",blob,58)
    sections=[struct.unpack_from("<II4QII2Q",blob,shoff+i*ss) for i in range(num)];out={}
    for sec in sections:
        if sec[1]!=11:continue
        st=sections[sec[6]];names=blob[st[4]:st[4]+st[5]]
        for off in range(sec[4],sec[4]+sec[5],24):
            n,info,_,si,v,size=struct.unpack_from("<IBBHQQ",blob,off)
            if not si or not size or info&15!=2:continue
            name=names[n:names.index(b"\0",n)].decode();target=sections[si];at=target[4]+v-target[3]
            assert target[4]<=at and at+size<=target[4]+target[5]
            out[name]=(v,blob[at:at+size])
    return out
so_raw=so.read_bytes();rows=spans(so_raw);rng=random.Random(20261231)
MIN=-(1<<63);MAX=(1<<63)-1;MASK=(1<<64)-1
edges_i=(MIN,MIN+1,-1000,-2,-1,0,1,2,1000,MAX-1,MAX)
edges_n=(0,1,2,10,1000,MAX,1<<63,(1<<63)+1,MASK-1,MASK)
cases=[(i,n) for i in edges_i for n in edges_n]
cases += [(rng.randrange(MIN,MAX+1),rng.getrandbits(64)) for _ in range(20000)]
with ExitStack() as stack:
    def load(data):
        fd,_=_sealed_executable(data);stack.callback(os.close,fd);assert os.pread(fd,len(data)+1,0)==data
        lib=ctypes.CDLL("/proc/self/fd/"+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);stack.callback(_ctypes.dlclose,lib._handle)
        return fd,lib
    fd,native=load(so_raw);rf,rust=load(rlib.read_bytes());fs={n:getattr(native,n) for n in functions}
    verify_loaded_symbols(fd,fs)
    for n,f in fs.items():f.argtypes=[ctypes.c_int64,ctypes.c_uint64];f.restype=ctypes.c_uint32 if n.endswith("status") else ctypes.c_uint64
    refs={n:getattr(rust,n+"_reference") for n in ("strict","clamped")}
    verify_loaded_symbols(rf,{n+"_reference":f for n,f in refs.items()})
    for f in refs.values():f.argtypes=[ctypes.c_int64,ctypes.c_uint64,ctypes.POINTER(ctypes.c_uint64)];f.restype=ctypes.c_uint32
    base=ctypes.cast(fs["strict_status"],ctypes.c_void_p).value-rows["strict_status"][0]
    for name,(va,body) in rows.items():assert ctypes.string_at(base+va,len(body))==body,name
    for j,(i,n) in enumerate(cases):
        for name,ref_fn in refs.items():
            value=ctypes.c_uint64();status=ref_fn(i,n,ctypes.byref(value))
            assert fs[name+"_status"](i,n)==status and fs[name+"_value"](i,n)==value.value,(i,n,name,status,value.value)
            if j<len(edges_i)*len(edges_n):
                assert execute_program(p,name+"_status",[i,n])["result"]==status
                assert execute_program(p,name+"_value",[i,n])["result"]==value.value
    for name,(va,body) in rows.items():assert ctypes.string_at(base+va,len(body))==body,name
report={"schema":"hepta.runtime.audit.line-index-scalar-source-port.v1","source_sha256":sha(SOURCE.read_bytes()),
        "core_sha256":p.sha256,"rust_original_file_sha256":sha(raw),"rust_source_commit":commit,
        "original_strict_sha256":sha(strict),"original_clamped_sha256":sha(clamp),
        "all_input_source_proof":proof,"wrong_min_abs_counterexample":counter,"actual_input_pairs":len(cases),
        "actual_hia_native_calls":len(cases)*4,"actual_stock_rust_reference_calls":len(cases)*2,
        "actual_core_vm_calls":len(edges_i)*len(edges_n)*4,"loaded_symbol_spans":len(rows),
        "object_sha256":sha(image.object_bytes),"linked_sha256":sha(so_raw),"rust_reference_sha256":sha(rlib.read_bytes()),
        "actual_file_edits":False,"installed_runtime_route":False,"production_activated":False,
        "whole_machine_isa_proved":False,"scope":"numeric resolver outputs/status on LP64; original error formatting/actual file edit remain Rust"}
(OUT/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report,sort_keys=True))
