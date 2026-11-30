# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Additional native ELF compression coverage; original captures stay unchanged.

Fixture encoders run only in this observer. The actual decoder is admitted HIA.
Original Rust supplies every adapter result. Seven dependency assertions also
invoke the HIA decoder directly, without the ELF parser or header adapter.
"""
from pathlib import Path
from contextlib import ExitStack
import argparse,collections,ctypes,ctypes.util,gzip,hashlib,json,os,random,re,struct,subprocess,sys,time,traceback,zlib
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'scripts'))
from hia_native_loader import NativeModule
sys.path.insert(0,str(Path(__file__).resolve().parent))
import qualify_rea_elf_captured as capture
import qualify_rea_elf_parser as baseline
SHA=lambda b:hashlib.sha256(b).hexdigest()
DIRECT_BAD=("28b52ffd00882d00000dd4300000","28b52ffd0000250000057d0000","28b52ffd00004d0000054000015401000001","28b52ffd00885500000d002000015401000001")
DIRECT_GOOD=(("28b52ffd00004500000900015401000001",4),("28b52ffd00004d0000d53f00015401000001",1024),("28b52ffd0088550000ddff1f00015401000001",131072))

def decode_wire(kind,payload,declared,wide=True,little=True):
    endian="<" if little else ">"
    raw=struct.pack(endian+("IIQQ" if wide else "III"),kind,0,declared,1) if wide else struct.pack(endian+"III",kind,declared,1)
    raw+=payload
    return b"HREELFO1"+struct.pack("<8Q",2,int(wide)|(int(little)<<1),536870912,32,len(raw),0,0,len(raw))+raw

def producers(out):
    libname=ctypes.util.find_library("zstd")
    if not libname:raise RuntimeError("independent Zstandard fixture encoder unavailable")
    lib=ctypes.CDLL(libname)
    for name,restype,argtypes in [
        ("ZSTD_versionString",ctypes.c_char_p,[]),("ZSTD_createCCtx",ctypes.c_void_p,[]),
        ("ZSTD_freeCCtx",ctypes.c_size_t,[ctypes.c_void_p]),
        ("ZSTD_CCtx_setParameter",ctypes.c_size_t,[ctypes.c_void_p,ctypes.c_int,ctypes.c_int]),
        ("ZSTD_compressBound",ctypes.c_size_t,[ctypes.c_size_t]),
        ("ZSTD_compress2",ctypes.c_size_t,[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t]),
        ("ZSTD_isError",ctypes.c_uint,[ctypes.c_size_t]),("ZSTD_getErrorName",ctypes.c_char_p,[ctypes.c_size_t])]:
        fn=getattr(lib,name);fn.restype=restype;fn.argtypes=argtypes
    def check(result):
        if lib.ZSTD_isError(result):raise RuntimeError(lib.ZSTD_getErrorName(result).decode())
        return result
    def encode(raw,level=3,checksum=0,content_size=1):
        ctx=lib.ZSTD_createCCtx();assert ctx
        try:
            for param,value in [(100,level),(200,content_size),(201,checksum)]:check(lib.ZSTD_CCtx_setParameter(ctx,param,value))
            capacity=lib.ZSTD_compressBound(len(raw));buf=ctypes.create_string_buffer(capacity);source=ctypes.create_string_buffer(raw,max(1,len(raw)))
            n=check(lib.ZSTD_compress2(ctx,buf,capacity,source,len(raw)));return buf.raw[:n]
        finally:check(lib.ZSTD_freeCCtx(ctx))
    maps=Path("/proc/self/maps").read_text();(out/"fixture-encoder.maps").write_text(maps)
    paths=sorted({line.split()[-1] for line in maps.splitlines() if re.search(r"/libzstd\.so",line)})
    identities=[{"path":p,"bytes":Path(p).stat().st_size,"sha256":SHA(Path(p).read_bytes())} for p in paths]
    (out/"fixture-encoder-identities.json").write_text(json.dumps({"python":sys.version,"zlib_build":zlib.ZLIB_VERSION,"zlib_runtime":zlib.ZLIB_RUNTIME_VERSION,"zstd":lib.ZSTD_versionString().decode(),"zstd_library":identities,"role":"Fixture production only. No producer is called during native decoding."},sort_keys=True,indent=2)+"\n")
    return encode

def fixtures(out):
    encode=producers(out);cases=[];representatives={}
    lengths=(0,1,16383,16384,16385,32768,65536,131073)
    rng=random.Random(246813579)
    noise=bytes(rng.randrange(256) for _ in range(4096))
    pattern=(b"native HIA independent FSE Huffman coverage\n"*31+bytes(range(256))*3+noise[:211])
    for index,n in enumerate(lengths):
        raw=(pattern*((n+len(pattern)-1)//len(pattern)))[:n]
        if index in (2,5):raw=bytes(rng.choices(range(32),weights=range(32,0,-1),k=n))
        for label,level,strategy in [("stored",0,zlib.Z_DEFAULT_STRATEGY),("fixed",6,zlib.Z_FIXED),("dynamic",6,zlib.Z_DEFAULT_STRATEGY),("huffman",6,zlib.Z_HUFFMAN_ONLY),("rle",6,zlib.Z_RLE)]:
            obj=zlib.compressobj(level,zlib.DEFLATED,15,8,strategy);payload=obj.compress(raw)+obj.flush()
            cases.append(("zlib-"+label+"-"+str(n),1,payload,n,raw,{"valid_encoder_output":True,"level":level,"strategy":strategy}))
            if n==131073 and label=="dynamic":representatives[1]=(payload,raw)
        for level in (1,3,9):
            payload=encode(raw,level)
            cases.append(("zstd-level-"+str(level)+"-"+str(n),2,payload,n,raw,{"valid_encoder_output":True,"level":level,"checksum":0,"content_size":1}))
        payload=encode(raw,3,checksum=1,content_size=0)
        cases.append(("zstd-checksum-no-size-"+str(n),2,payload,n,raw,{"valid_encoder_output":True,"level":3,"checksum":1,"content_size":0}))
        if n==131073:representatives[2]=(payload,raw)
    for kind,(payload,raw) in representatives.items():
        for label,modified,declared in [
            ("truncated-one",payload[:-1],len(raw)),("truncated-four",payload[:-4],len(raw)),
            ("truncated-half",payload[:len(payload)//2],len(raw)),
            ("bad-checksum",payload[:-1]+bytes([payload[-1]^128]),len(raw)),
            ("trailing",payload+b"ignored trailing bytes",len(raw)),
            ("second-frame",payload+payload,len(raw)),
            ("declared-less",payload,len(raw)-1),("declared-more",payload,len(raw)+1)]:
            cases.append(("mutation-"+str(kind)+"-"+label,kind,modified,declared,None,{"mutation":label}))
    assert len(cases)==88
    corpus=out/"additional-corpus";corpus.mkdir(mode=0o700)
    rows=[]
    for index,(label,kind,payload,declared,raw,meta) in enumerate(cases):
        wire=decode_wire(kind,payload,declared)
        folder=corpus/label;folder.mkdir(mode=0o700);(folder/"request.bin").write_bytes(wire)
        if raw is not None:(folder/"encoder-input.bin").write_bytes(raw)
        rows.append({"index":index,"label":label,"codec":kind,"request_bytes":len(wire),"request_sha256":SHA(wire),"decoded_bytes":None if raw is None else len(raw),"decoded_sha256":None if raw is None else SHA(raw),"producer":meta})
    (corpus/"index.json").write_text(json.dumps(rows,sort_keys=True,indent=2)+"\n")
    return cases,rows

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for key in ("parser","renderer","codec","zlib","zstd","oracle","output"):ap.add_argument("--"+key,type=Path,required=True)
    args=ap.parse_args();args.output.mkdir(mode=0o700,exist_ok=False);out=args.output
    (out/"driver.py").write_bytes(Path(__file__).read_bytes());start=time.monotonic();rows=[];report={}
    source=(ROOT/"src/mcp/rea_elf_notes_parser_tests.rs").read_bytes()
    assert SHA(source)=="d77d88b4e14601403f3f79199d9467d73eed609b1a1cacac5cad57c7a3d6e53c"
    method=source[source.index(b"fn zstandard_dependency_enforces_bounds_without_the_elf_header_adapter()"):];method=method[:method.index(b"\n#[test]")]
    (out/"original-direct-dependency-method.rs").write_bytes(method)
    for payload in DIRECT_BAD:assert payload.encode() in method
    for payload,n in DIRECT_GOOD:assert payload.encode() in method and str(n).encode() in method
    pins={name:capture.module_identity(getattr(args,name))for name in("parser","renderer","codec","zlib","zstd")}
    original=args.oracle.read_bytes();assert SHA(original)=="eb21895135140b6b5d3765da4874e269635a4b26dec27b69c2883c506888fe78"
    (out/"identities.json").write_text(json.dumps({"modules":pins,"original_oracle_sha256":SHA(original),"original_tests_sha256":SHA(source),"original_direct_method_sha256":SHA(method)},sort_keys=True,indent=2)+"\n")
    try:
        cases,catalog=fixtures(out)
        wire_cases=[decode_wire(kind,payload,declared) for _,kind,payload,declared,_,_ in cases]
        batch=b"".join(struct.pack("<Q",len(wire))+wire for wire in wire_cases);(out/"original-requests.bin").write_bytes(batch)
        t=time.monotonic();old=subprocess.run([str(args.oracle)],input=batch,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
        (out/"original.stdout").write_bytes(old.stdout);(out/"original.stderr").write_bytes(old.stderr)
        (out/"original-terminal.json").write_text(json.dumps({"returncode":old.returncode,"seconds":time.monotonic()-t,"cases":88},sort_keys=True)+"\n")
        assert old.returncode==0 and not old.stderr
        gold=baseline.read_frames(old.stdout);assert len(gold)==88
        with ExitStack() as stack:
            modules={name:stack.enter_context(NativeModule(getattr(args,name),manifest_sha256=pin["manifest_sha256"]))for name,pin in pins.items()}
            with (out/"results.jsonl").open("x")as ledger:
                def record(row):
                    rows.append(row);ledger.write(json.dumps(row,sort_keys=True)+"\n");ledger.flush()
                for index,(payload,expected) in enumerate([(p,None)for p in DIRECT_BAD]+list(DIRECT_GOOD)):
                    folder=out/("direct-dependency-"+str(index));folder.mkdir(mode=0o700)
                    # The one-MiB observer output ceiling exceeds every encoded original
                    # block's 128-KiB semantic maximum. A limit error is not accepted.
                    limit=1<<20;wire=b"HREDECO1"+struct.pack("<5Q",2,limit,len(bytes.fromhex(payload)),0,0)+bytes.fromhex(payload)
                    (folder/"request.bin").write_bytes(wire);row={"label":folder.name,"expected_zero_bytes":expected};t=time.monotonic()
                    try:
                        with modules["zstd"].session(output_capacity=32+limit,workspace_capacity=8<<20)as session:
                            try:actual=session.invoke(wire)
                            finally:capture.snapshot(folder,"full-workspace",bytes(session._workspace.raw[:8<<20]))
                        (folder/"native.bin").write_bytes(actual);assert actual[:8]==b"HREDECR1"
                        status,n,code=struct.unpack_from("<3Q",actual,8);assert len(actual)==32+n
                        if expected is None:
                            assert status==1 and code not in(0,8),"original malformed block accepted or hidden by observer output bound"
                        else:assert(status,code,actual[32:])==(0,0,bytes(expected))
                        row.update({"status":"EXACT","decoder_status":status,"decoder_error_code":code,"native_sha256":SHA(actual)})
                    except BaseException as e:row.update({"status":"FAILED","error":repr(e),"traceback":traceback.format_exc()})
                    row["seconds"]=time.monotonic()-t;record(row)
                for index,((label,kind,payload,declared,raw,meta),wire,expected) in enumerate(zip(cases,wire_cases,gold)):
                    folder=out/label;folder.mkdir(mode=0o700);(folder/"request.bin").write_bytes(wire);(folder/"original.json").write_bytes(expected)
                    row={"label":label,"codec":kind,"request_sha256":SHA(wire),"original_sha256":SHA(expected)};t=time.monotonic()
                    try:
                        result,calls=capture.execute(modules,wire,folder);(folder/"native.json").write_bytes(result)
                        actual=json.loads(result);reference=json.loads(expected)
                        assert actual==reference,{"original":reference,"native":actual}
                        if raw is not None:assert reference=={"ok":{"available_hex":raw.hex()}},"independent encoder fixture did not produce admitted reference bytes"
                        row.update({"status":"EXACT","native_sha256":SHA(result),"native_calls_and_acks":calls})
                    except BaseException as e:row.update({"status":"FAILED","error":repr(e),"traceback":traceback.format_exc()})
                    row["seconds"]=time.monotonic()-t;record(row)
                    if index%16==0:print(json.dumps({"completed":len(rows),"counts":dict(collections.Counter(r["status"]for r in rows))}),flush=True)
        for name,pin in pins.items():assert capture.module_identity(getattr(args,name))==pin
        assert (ROOT/"src/mcp/rea_elf_notes_parser_tests.rs").read_bytes()==source and args.oracle.read_bytes()==original
        counts=dict(collections.Counter(r["status"]for r in rows));assert len(rows)==95
        report={"status":"EXACT" if counts=={"EXACT":95} else "FAILED","rows":95,"direct_dependency_assertions":7,"additional_original_comparisons":88,"counts":counts,"failures":[r for r in rows if r["status"]!="EXACT"],"seconds":time.monotonic()-start,"complete_original_34_method_gate_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False}
        assert report["status"]=="EXACT","additional native compression coverage has actual failures"
    except BaseException as e:
        if not report:report={"status":"FAILED_DRIVER","error":repr(e),"traceback":traceback.format_exc(),"completed_rows":len(rows),"seconds":time.monotonic()-start}
        raise
    finally:
        (out/"terminal.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k!="failures"}),flush=True)
if __name__=="__main__":main()
