"""Actual pure scalar HIA arithmetic port and exact stock Rust reference."""
if not __debug__:
    raise SystemExit("qualification requires active assertions")
from contextlib import ExitStack
import _ctypes,ctypes,hashlib,json,os,random,re,struct,subprocess,sys
from pathlib import Path

CORE=Path(sys.argv[1]).resolve(strict=True);RUNTIME=Path(sys.argv[2]).resolve(strict=True)
SOURCE=Path(sys.argv[3]).resolve(strict=True);RUSTC=Path(sys.argv[4]).resolve(strict=True)
OUT=Path(sys.argv[5]);OUT.mkdir(exist_ok=False)
sys.path.insert(0,str(CORE))
import z3
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
from hepta.hia_program_runtime import execute_program

sha=lambda b:hashlib.sha256(b).hexdigest()
commit="85b924cbff58002735a45a6c1c91338e5e89731f";path="src/utils/line_hash.rs"
original=subprocess.check_output(["git","-C",str(RUNTIME),"show",commit+":"+path])
assert (RUNTIME/path).read_bytes()==original
start=original.index(b"fn fnv1a_8(");end=original.index(b"\n}\n",start)+2
body=original[start:end]
harness=body+b'''
#[no_mangle]
pub unsafe extern "C" fn reference_line_hash(p: *const u8, n: usize) -> u8 {
    let b = std::slice::from_raw_parts(p, n);
    fnv1a_8(std::str::from_utf8(b).unwrap())
}
'''
rs=OUT/"reference.rs";rs.write_bytes(harness)
rust_so=OUT/"reference.so"
subprocess.run([str(RUSTC),"--crate-type","cdylib","--edition=2021","-C","opt-level=3","-C","panic=abort",str(rs),"-o",str(rust_so)],check=True)
checked=assemble_program(SOURCE.read_bytes());d=checked.as_dict();funcs={f["name"]:f for f in d["functions"]}
assert set(d["exports"])=={"line_hash_init","line_hash_step","line_hash_fold"}
h=z3.BitVec("hash",32);b=z3.BitVec("byte",8)
width={"u8":8,"u32":32}
def eval_core(f,args):
    assert len(f["blocks"])==1
    block=f["blocks"][0];values={p["name"]:a for p,a in zip(f["params"],args,strict=True)}
    shifts=[]
    for op in block["ops"]:
        k=op["op"];out=op["out"][0];n=width[out["type"]]
        a=[values[x] for x in op["args"]]
        if k=="const":v=z3.BitVecVal(op["attrs"]["value"],n)
        elif k=="bit.xor":v=a[0]^a[1]
        elif k=="int.mul.wrap":v=a[0]*a[1]
        elif k=="int.cast":
            assert op["attrs"]=={"mode":"wrap"}
            v=z3.ZeroExt(n-a[0].size(),a[0]) if n>a[0].size() else z3.Extract(n-1,0,a[0])
        elif k=="int.shr.checked":
            shifts.append(z3.UGE(a[1],z3.BitVecVal(a[0].size(),a[1].size())))
            v=z3.LShR(a[0],a[1])
        else:raise ValueError("unreviewed source opcode")
        assert v.size()==n
        values[out["name"]]=v
    assert block["term"]["op"]=="ret"
    return values[block["term"]["values"][0]],shifts
init,_=eval_core(funcs["line_hash_init"],[])
step,_=eval_core(funcs["line_hash_step"],[h,b])
fold,shift_exceptions=eval_core(funcs["line_hash_fold"],[h])
rust_step=(h^z3.ZeroExt(24,b))*z3.BitVecVal(16777619,32)
r16=z3.Extract(15,0,z3.LShR(h,16)^(h&0xffff))
rust_fold=z3.Extract(7,0,z3.LShR(r16,8)^(r16&0xff))
queries=[("init_exact",init!=z3.BitVecVal(2166136261,32)),
         ("step_all_u32_u8",step!=rust_step),("fold_all_u32",fold!=rust_fold)]
queries += [("constant_shift_no_trap_"+str(i),q) for i,q in enumerate(shift_exceptions)]
proof=[]
for label,q in queries:
    s=z3.Solver();s.add(q);res=s.check()
    assert res==z3.unsat,label
    proof.append({"obligation":label,"result":str(res),"smt_sha256":sha(s.to_smt2().encode())})
# A wrong prime is a distinct semantic negative, not an executable mutation.
s=z3.Solver();s.add(step!=(h^z3.ZeroExt(24,b))*z3.BitVecVal(16777621,32));assert s.check()==z3.sat
mutation={str(k):str(s.model()[k]) for k in s.model()}

image=emit_program_machine(checked);obj=OUT/"hia.o";obj.write_bytes(image.object_bytes)
shared=OUT/"hia.so";compile_program_machine(image,program=checked,output=shared,kind="shared",linker="ld")
raw=shared.read_bytes()
def spans(blob):
    shoff=struct.unpack_from("<Q",blob,40)[0];ss,num=struct.unpack_from("<HH",blob,58)
    sections=[struct.unpack_from("<II4QII2Q",blob,shoff+i*ss) for i in range(num)]
    rows={}
    for sec in sections:
        if sec[1]!=11:continue
        st=sections[sec[6]];names=blob[st[4]:st[4]+st[5]]
        for off in range(sec[4],sec[4]+sec[5],24):
            n,info,_,si,v,size=struct.unpack_from("<IBBHQQ",blob,off)
            if not size or not si or info&15!=2:continue
            name=names[n:names.index(b"\0",n)].decode();target=sections[si];at=target[4]+v-target[3]
            assert target[4]<=at and at+size<=target[4]+target[5]
            rows[name]=(v,blob[at:at+size])
    return rows
symbols=spans(raw)
rng=random.Random(20261228)
lines=[b"",b"\0",b"hello",b"\r\n", "灯🧪é\x00".encode(), bytes(range(128))]
alphabet=["a","\n","\r","\x00","é","灯","🧪","𝄞"," ","Z"]
for _ in range(512):lines.append("".join(rng.choice(alphabet) for _ in range(rng.randrange(0,513))).encode())
states=[(h0,byte) for h0 in (0,1,0x80000000,0xffffffff,2166136261) for byte in range(256)]
states += [(rng.getrandbits(32),rng.getrandbits(8)) for _ in range(4096)]
with ExitStack() as stack:
    fd,_=_sealed_executable(raw);stack.callback(os.close,fd);assert os.pread(fd,len(raw)+1,0)==raw
    lib=ctypes.CDLL("/proc/self/fd/"+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);stack.callback(_ctypes.dlclose,lib._handle)
    fs={n:getattr(lib,n) for n in d["exports"]};verify_loaded_symbols(fd,fs)
    initf=fs["line_hash_init"];initf.restype=ctypes.c_uint32
    stepf=fs["line_hash_step"];stepf.argtypes=[ctypes.c_uint32,ctypes.c_uint8];stepf.restype=ctypes.c_uint32
    foldf=fs["line_hash_fold"];foldf.argtypes=[ctypes.c_uint32];foldf.restype=ctypes.c_uint8
    base=ctypes.cast(initf,ctypes.c_void_p).value-symbols["line_hash_init"][0]
    for n,(va,body) in symbols.items():assert ctypes.string_at(base+va,len(body))==body,n
    rust_raw=rust_so.read_bytes()
    rf,_=_sealed_executable(rust_raw);stack.callback(os.close,rf);assert os.pread(rf,len(rust_raw)+1,0)==rust_raw
    rust=ctypes.CDLL("/proc/self/fd/"+str(rf),mode=os.RTLD_LOCAL|os.RTLD_NOW);stack.callback(_ctypes.dlclose,rust._handle)
    ref=rust.reference_line_hash;ref.argtypes=[ctypes.c_void_p,ctypes.c_size_t];ref.restype=ctypes.c_uint8
    verify_loaded_symbols(rf,{"reference_line_hash":ref})
    vm_count=0
    for index,(h0,byte) in enumerate(states):
        want=(h0^byte)*16777619&0xffffffff
        assert stepf(h0,byte)==want
        fold=(h0^(h0>>16));want_fold=(fold^(fold>>8))&255
        assert foldf(h0)==want_fold
        if index<64:
            assert execute_program(checked,"line_hash_step",[h0,byte])["result"]==want
            assert execute_program(checked,"line_hash_fold",[h0])["result"]==want_fold
            vm_count+=2
    calls=0
    for line in lines:
        h0=initf();calls+=1
        for byte in line:h0=stepf(h0,byte);calls+=1
        actual=foldf(h0);calls+=1
        buf=ctypes.create_string_buffer(line)
        assert actual==ref(buf,len(line))
    for n,(va,body) in symbols.items():assert ctypes.string_at(base+va,len(body))==body,n
report={"schema":"hepta.runtime.audit.line-hash-scalar-hia-port.v1","rust_source_commit":commit,
        "rust_file_sha256":sha(original),"rust_reference_function_sha256":sha(original[start:end]),
        "rust_toolchain":subprocess.check_output([str(RUSTC),"--version"]).decode().strip(),
        "source_sha256":sha(SOURCE.read_bytes()),"core_sha256":checked.sha256,
        "all_input_source_semantics_proofs":proof,"wrong_prime_actual_sat_witness":mutation,
        "actual_native_state_pairs":len(states),"actual_stock_reference_utf8_lines":len(lines),
        "actual_native_line_calls":calls,"actual_core_vm_calls":vm_count,"actual_public_loaded_spans":len(symbols),
        "direct_hia_object_sha256":sha(image.object_bytes),"linked_hia_sha256":sha(raw),
        "rust_reference_so_sha256":sha(rust_raw),"whole_machine_isa_proved":False,
        "runtime_file_edits_or_owner_changed":False,"production_activated":False,"hosted_direct_emitter":True}
(OUT/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps(report,sort_keys=True))
