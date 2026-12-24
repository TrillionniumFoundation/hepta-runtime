"""Read-only bounded HIA hash loop vs the exact already compiled Rust reference."""
if not __debug__:
    raise SystemExit("qualification requires active assertions")
from contextlib import ExitStack
import ctypes,_ctypes,hashlib,json,mmap,os,random,struct,sys
from pathlib import Path

ROOT=Path(sys.argv[1]).resolve(strict=True);SOURCE=Path(sys.argv[2]).resolve(strict=True)
PREVIOUS=Path(sys.argv[3]).resolve(strict=True);OUT=Path(sys.argv[4]);OUT.mkdir(exist_ok=False)
sys.path.insert(0,str(ROOT))
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import emit_program_machine,compile_program_machine
from hepta.hia_machine_plan import validate_plan,register_assignment_witness,MachinePlanRejected
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
from hepta.hia_native_byte_abi import ABI_EXTENT,ABI_NULL
sha=lambda b:hashlib.sha256(b).hexdigest()
p=assemble_program(SOURCE.read_bytes());doc=p.as_dict()
assert "exports" not in doc
fs={f["name"]:f for f in doc["functions"]}
full=fs["line_hash_bytes"]
assert full["returns"]==["u32"] and full["params"]==[{"name":"content","type":"readbuf"}]
assert set(full["effects"])=={"read","trap"}
assert not any(op["op"] in {"buffer.store","buffer.new","buffer.try_new","owner.move","owner.drop"} for b in full["blocks"] for op in b["ops"])
prior=json.loads((PREVIOUS/"report.json").read_bytes())
rust_raw=(PREVIOUS/"reference.so").read_bytes();assert sha(rust_raw)==prior["rust_reference_so_sha256"]
plan=None
if len(sys.argv)==6:
    plan=json.loads(Path(sys.argv[5]).read_bytes())
    validate_plan(p,plan)
    witness=register_assignment_witness(p,plan["value_registers"],allow_leaf_registers=True)
    (OUT/"plan_witness.json").write_text(json.dumps(witness,sort_keys=True,indent=2)+"\n")
    from copy import deepcopy
    bad=deepcopy(plan);bad["value_registers"]["line_hash_bytes"]["wide" if "wide" in plan["value_registers"]["line_hash_bytes"] else "wide0"]="r13"
    try:validate_plan(p,bad)
    except MachinePlanRejected:pass
    else:raise AssertionError("interfering scalar plan accepted")
image=emit_program_machine(p,foreign_buffer_exports=(("line_hash_bytes",1<<20),),machine_plan=plan)
obj=OUT/"complete.o";obj.write_bytes(image.object_bytes)
so=OUT/"complete.so";compile_program_machine(image,program=p,output=so,kind="shared",linker="ld",machine_plan=plan)
so_raw=so.read_bytes()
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
symbols=spans(so_raw)
rng=random.Random(20261229)
lines=[b"",b"\0",b"hello",b"\r\n","灯🧪é\x00".encode(),bytes(range(128))]
alphabet=["a","\n","\r","\x00","é","灯","🧪","𝄞"," ","Z"]
for _ in range(512):lines.append("".join(rng.choice(alphabet) for _ in range(rng.randrange(0,513))).encode())
with ExitStack() as stack:
    def loaded(data):
        fd,_=_sealed_executable(data);stack.callback(os.close,fd);assert os.pread(fd,len(data)+1,0)==data
        lib=ctypes.CDLL("/proc/self/fd/"+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);stack.callback(_ctypes.dlclose,lib._handle)
        return fd,lib
    fd,hia=loaded(so_raw);rfd,rust=loaded(rust_raw)
    native=hia.line_hash_bytes;native.argtypes=[ctypes.c_void_p,ctypes.c_uint64];native.restype=ctypes.c_uint64
    ref=rust.reference_line_hash;ref.argtypes=[ctypes.c_void_p,ctypes.c_size_t];ref.restype=ctypes.c_uint8
    verify_loaded_symbols(fd,{"line_hash_bytes":native});verify_loaded_symbols(rfd,{"reference_line_hash":ref})
    base=ctypes.cast(native,ctypes.c_void_p).value-symbols["line_hash_bytes"][0]
    for name,(va,body) in symbols.items():assert ctypes.string_at(base+va,len(body))==body,name
    for line in lines:
        buf=ctypes.create_string_buffer(line)
        before=bytes(buf.raw);got=native(buf,len(line));assert got>>32==0 and got&0xffffffff==ref(buf,len(line))
        assert buf.raw==before
    # Exact maximum admitted extent in a truly read-only host mapping.
    # Adjacent inaccessible guard pages are not caller data.
    n=1<<20;page=mmap.PAGESIZE
    mem=mmap.mmap(-1,n+page*2,prot=mmap.PROT_READ|mmap.PROT_WRITE)
    ptr=ctypes.addressof(ctypes.c_char.from_buffer(mem));center=ptr+page
    content=(b"01234567"* (n//8));ctypes.memmove(center,content,n)
    libc=ctypes.CDLL(None);prot=libc.mprotect;prot.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];prot.restype=ctypes.c_int
    assert prot(ptr,page,0)==0 and prot(center+n,page,0)==0 and prot(center,n,mmap.PROT_READ)==0
    try:
        out=native(center,n);assert out>>32==0 and out&0xffffffff==ref(center,n)
        assert sha(ctypes.string_at(center,n))==sha(content)
        # Existing numeric guards refuse before Core access; no arbitrary valid-looking pointer probes.
        a=native(center,n+1);b=native(None,1);c=native(None,0)
        assert a==ABI_EXTENT<<32 and b==ABI_NULL<<32 and c==ref(center,0)
    finally:
        assert prot(ptr,n+page*2,mmap.PROT_READ|mmap.PROT_WRITE)==0
        mem.close()
    for name,(va,body) in symbols.items():assert ctypes.string_at(base+va,len(body))==body,name
report={"schema":"hepta.runtime.audit.line-hash-bounded-readonly-hia.v1","source_sha256":sha(SOURCE.read_bytes()),
        "core_sha256":p.sha256,"object_sha256":sha(image.object_bytes),"linked_sha256":sha(so_raw),
        "same_original_rust_reference_sha256":sha(rust_raw),"actual_complete_hash_calls":len(lines)+4,
        "actual_utf8_lines":len(lines),"actual_max_readonly_guarded_bytes":n,
        "actual_extent_null_refusals":2,"actual_null_zero_acceptance":True,"loaded_function_spans":len(symbols),
        "source_input_write_observed":False,"caller_valid_allocation_required":True,
        "scope":"bounded UTF-8 caller bytes, exact read-only HIA loop + scalar step/fold; file editing/line id formatting remain original",
        "machine_plan_selected":plan is not None,"whole_machine_isa_proved":False,"installed_runtime_route":False,"production_activated":False}
(OUT/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
print(json.dumps(report,sort_keys=True))
