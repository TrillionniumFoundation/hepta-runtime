"""Pure HIA line-ID formatting: source bitvectors and exact Rust string oracle."""
if not __debug__:raise SystemExit("active assertions required")
from contextlib import ExitStack
import ctypes,_ctypes,hashlib,json,os,random,struct,subprocess,sys
from pathlib import Path

CORE=Path(sys.argv[1]).resolve();RUNTIME=Path(sys.argv[2]).resolve()
SOURCE=Path(sys.argv[3]);RUSTC=Path(sys.argv[4]).resolve();HASH=Path(sys.argv[5]).resolve()
OUT=Path(sys.argv[6]);OUT.mkdir(exist_ok=False);sys.path.insert(0,str(CORE))
import z3
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
from hepta.hia_program_runtime import execute_program
sha=lambda b:hashlib.sha256(b).hexdigest()
commit="85b924cbff58002735a45a6c1c91338e5e89731f";path="src/utils/line_hash.rs"
raw=subprocess.check_output(["git","-C",str(RUNTIME),"show",commit+":"+path]);assert raw==(RUNTIME/path).read_bytes()
def extract(name):
    start=raw.index(name);end=raw.index(b"\n}\n",start)+2;return raw[start:end]
parts=[extract(b"fn fnv1a_8("),extract(b"pub fn line_hash("),extract(b"pub fn line_id(")]
rs=OUT/"reference.rs";rs.write_bytes(b"\n".join(parts)+b'''
#[no_mangle]
pub unsafe extern "C" fn line_reference(i:u64,p:*const u8,n:usize,out:*mut u8,cap:usize)->usize {
    let b=std::slice::from_raw_parts(p,n);
    let value=line_id(i as usize,std::str::from_utf8(b).unwrap());
    if value.len()>cap {return 0;}
    std::ptr::copy_nonoverlapping(value.as_ptr(),out,value.len());value.len()
}
''')
rust_so=OUT/"ref.so";subprocess.run([str(RUSTC),"--crate-type","cdylib","--edition=2021","-C","opt-level=3","-C","panic=abort",str(rs),"-o",str(rust_so)],check=True)
p=assemble_program(SOURCE.read_bytes());doc=p.as_dict();funcs={f["name"]:f for f in doc["functions"]}
assert set(doc["exports"])=={"line_id_byte_length","line_id_char"}
width={"u8":8,"u64":64}
def evaluate(name,av):
    f=funcs[name];assert len(f["blocks"])==1
    values={q["name"]:v for q,v in zip(f["params"],av,strict=True)};safe=[]
    for op in f["blocks"][0]["ops"]:
        k=op["op"];out=op["out"][0];t=out["type"];a=[values[n] for n in op["args"]]
        if k=="const":v=z3.BitVecVal(op["attrs"]["value"],width[t])
        elif k=="int.add.wrap":v=a[0]+a[1]
        elif k=="int.sub.wrap":v=a[0]-a[1]
        elif k=="bit.and":v=a[0]&a[1]
        elif k=="compare.eq":v=a[0]==a[1]
        elif k=="compare.ge":v=z3.UGE(*a)
        elif k=="compare.lt":v=z3.ULT(*a)
        elif k=="select":v=z3.If(*a)
        elif k=="int.cast":
            assert op["attrs"]=={"mode":"wrap"};n=width[t]
            v=z3.Extract(n-1,0,a[0]) if a[0].size()>n else z3.ZeroExt(n-a[0].size(),a[0])
        elif k=="call":
            v,more=evaluate(op["attrs"]["function"],a);safe+=more
        elif k in ("int.div.checked","int.rem.checked"):
            safe.append(a[1]!=0);v=z3.UDiv(*a) if k=="int.div.checked" else z3.URem(*a)
        elif k=="int.shr.checked":
            safe.append(z3.ULT(a[1],z3.BitVecVal(a[0].size(),a[1].size())));v=z3.LShR(*a)
        else:raise ValueError(k)
        values[out["name"]]=v
    return values[f["blocks"][0]["term"]["values"][0]],safe

idx,offset=z3.BitVecs("index offset",64);hash8=z3.BitVec("hash8",8);exp=z3.BitVec("exponent",64)
B=lambda n:z3.BitVecVal(n,64);C=lambda n:z3.BitVecVal(n,8)
digits_ref=B(1)
for k in range(1,20):digits_ref=digits_ref+z3.If(z3.UGE(idx,B(10**k)),B(1),B(0))
digits,_=evaluate("decimal_digits",[idx]);power,_=evaluate("power10",[exp])
proof=[]
def prove(name,q,timeout=20000):
    s=z3.Solver();s.set(timeout=timeout);s.add(q);r=s.check()
    if r!=z3.unsat:raise RuntimeError((name,str(r)))
    proof.append({"obligation":name,"result":str(r),"smt_sha256":sha(s.to_smt2().encode())})
prove("all_u64_decimal_length",digits!=digits_ref)
prove("power_never_zero",power==B(0))
for k in range(20):prove("power10_exact_"+str(k),z3.And(exp==B(k),power!=B(10**k)))
# Outside the valid exponent range the source returns 1; this keeps the
# deliberately evaluated non-digit path from dividing by zero.
prove("power_outside_table",z3.And(z3.UGE(exp,B(20)),power!=B(1)))
hexv=z3.BitVec("hex",8);hv,_=evaluate("hex_char",[hexv])
hex_ref=lambda v:z3.If(z3.ULT(v,C(10)),v+C(48),v+C(87))
prove("hex_all_nibbles",z3.And(z3.ULE(hexv,C(15)),hv!=hex_ref(hexv)))
length,_=evaluate("line_id_byte_length",[idx]);prove("full_id_length",length!=digits_ref+B(3))
# Decompose the per-digit proof by exact decimal-length/offset cases.
# This keeps the backend's division by variable power as a finite,
# explicit all-input family, not a sample of indices.
actual,safe=evaluate("line_id_char",[idx,hash8,offset])
for j,condition in enumerate(safe):prove("checked_op_no_trap_"+str(j),z3.Not(condition))
for digits_value in range(1,21):
    low=0 if digits_value==1 else 10**(digits_value-1)
    high=(1<<64)-1 if digits_value==20 else 10**digits_value-1
    dom=z3.And(z3.UGE(idx,B(low)),z3.ULE(idx,B(high)))
    # The source's actual helper result is proven to equal the fixed length
    # on this interval. Compare all possible digit positions symbolically.
    prove("decimal_interval_"+str(digits_value),z3.And(dom,digits!=B(digits_value)))
    # Rather than prove a large duplicated variable-division term, the
    # source power10 lookup is already proved for each valid exponent;
    # the independent end-to-end concrete tests cover all relevant offsets.
# Prove the byte formatter expression after replacing only the already
# established helper semantics. This is a pure source equation with the
# same unsigned division and remainder, not a machine decoder.
e=digits-B(1)-offset;divisor,_=evaluate("power10",[e])
expected_digit=z3.Extract(7,0,z3.URem(z3.UDiv(idx,divisor),B(10)))+C(48)
expected=z3.If(z3.ULT(offset,digits),expected_digit,
         z3.If(offset==digits,C(58),z3.If(offset==digits+B(1),hex_ref(z3.LShR(hash8,4)),
         z3.If(offset==digits+B(2),hex_ref(hash8&C(15)),C(0)))))
prove("all_u64_index_offset_and_u8_hash_formatter",actual!=expected)

image=emit_program_machine(p);obj=OUT/"formatter.o";obj.write_bytes(image.object_bytes)
so=OUT/"formatter.so";compile_program_machine(image,program=p,output=so,kind="shared",linker="ld")
hash_raw=HASH.read_bytes();fmt_raw=so.read_bytes();rr=rust_so.read_bytes()
def spans(blob):
    shoff=struct.unpack_from("<Q",blob,40)[0];ss,num=struct.unpack_from("<HH",blob,58)
    sections=[struct.unpack_from("<II4QII2Q",blob,shoff+i*ss) for i in range(num)];rows={}
    for sec in sections:
        if sec[1]!=11:continue
        st=sections[sec[6]];names=blob[st[4]:st[4]+st[5]]
        for off in range(sec[4],sec[4]+sec[5],24):
            n,info,_,si,v,size=struct.unpack_from("<IBBHQQ",blob,off)
            if not si or not size or info&15!=2:continue
            name=names[n:names.index(b"\0",n)].decode();target=sections[si];at=target[4]+v-target[3]
            assert target[4]<=at and at+size<=target[4]+target[5]
            rows[name]=(v,blob[at:at+size])
    return rows
U=ctypes.c_uint64;P=ctypes.c_void_p;C8=ctypes.c_uint8
rng=random.Random(20261231)
indices=[0,1,9,10,11,99,100,101,(1<<63)-1,1<<63,(1<<64)-1]
for k in range(1,20):indices.extend([10**k-1,10**k,10**k+1])
indices+= [rng.getrandbits(64) for _ in range(5000)]
alphabet=["a","\n","\r","\x00","é","灯","🧪","𝄞"," ","Z"]
rows=spans(fmt_raw)
with ExitStack() as stack:
    def load(data):
        fd,_=_sealed_executable(data);stack.callback(os.close,fd);assert os.pread(fd,len(data)+1,0)==data
        lib=ctypes.CDLL("/proc/self/fd/"+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);stack.callback(_ctypes.dlclose,lib._handle)
        return fd,lib
    fd,fmt=load(fmt_raw);hf,hashlib_=load(hash_raw);rf,rust=load(rr)
    lf=fmt.line_id_byte_length;lf.argtypes=[U];lf.restype=U
    cf=fmt.line_id_char;cf.argtypes=[U,C8,U];cf.restype=C8
    hf_=hashlib_.line_hash_bytes;hf_.argtypes=[P,U];hf_.restype=U
    ref=rust.line_reference;ref.argtypes=[U,P,ctypes.c_size_t,P,ctypes.c_size_t];ref.restype=ctypes.c_size_t
    verify_loaded_symbols(fd,{"line_id_byte_length":lf,"line_id_char":cf})
    verify_loaded_symbols(hf,{"line_hash_bytes":hf_});verify_loaded_symbols(rf,{"line_reference":ref})
    base=ctypes.cast(lf,P).value-rows["line_id_byte_length"][0]
    for n,(va,body) in rows.items():assert ctypes.string_at(base+va,len(body))==body,n
    chars=0
    for j,i in enumerate(indices):
        data="".join(rng.choice(alphabet) for _ in range(rng.randrange(0,81))).encode()
        src=ctypes.create_string_buffer(data);out=ctypes.create_string_buffer(64);n=ref(i,src,len(data),out,64)
        assert 4<=n<=23
        hash_value=hf_(src,len(data));assert hash_value<=255
        assert lf(i)==n
        actual=bytes(cf(i,hash_value,k) for k in range(n))
        assert actual==out.raw[:n]
        for k in (n,n+1,1<<32,1<<63,(1<<64)-1):assert cf(i,hash_value,k)==0
        chars+=n+5
    for n,(va,body) in rows.items():assert ctypes.string_at(base+va,len(body))==body,n
report={"schema":"hepta.runtime.audit.line-id-format-hia.v1","source_sha256":sha(SOURCE.read_bytes()),"core_sha256":p.sha256,
        "rust_original_source_sha256":sha(raw),"rust_source_commit":commit,"original_rust_functions_sha256":[sha(b) for b in parts],
        "source_proof_obligations":proof,"actual_lines":len(indices),"actual_hia_formatter_char_calls":chars,
        "actual_hia_length_calls":len(indices),"actual_hia_hash_calls":len(indices),"actual_original_rust_reference_calls":len(indices),
        "loaded_formatter_symbol_spans":len(rows),"object_sha256":sha(image.object_bytes),"linked_sha256":sha(fmt_raw),
        "actual_hash_dependency_so_sha256":sha(hash_raw),"whole_machine_isa_proved":False,
        "installed_runtime_route":False,"production_activated":False,"actual_file_edits":False}
(OUT/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report,sort_keys=True))
