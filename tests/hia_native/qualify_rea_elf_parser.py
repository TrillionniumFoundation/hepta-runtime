# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact original-Rust versus actual-HIA ELF parser/renderer qualification.

Python is a qualification transport and observer. ELF parsing, descriptor hashes,
budgets, typed IR, JSON escaping and formatting execute in the pinned HIA images.
This gate deliberately refuses any unresolved decompression child. It does not
qualify the public held-file worker lifecycle or the remaining compression modules.
"""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,os,struct,subprocess,sys,time,traceback
SHA=lambda b:hashlib.sha256(b).hexdigest()
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'scripts'))
from hia_native_loader import NativeModule

def frame(raw,max_file_bytes=64<<20,max_entries=32,path="/admitted/fixture.elf",digest=None,artifact_bytes=None):
    path=path.encode();digest=(SHA(raw)if digest is None else digest).encode()
    return b"HREELFO1"+struct.pack("<8Q",1,0,max_file_bytes,max_entries,len(raw)if artifact_bytes is None else artifact_bytes,len(path),len(digest),len(raw))+path+digest+raw

def put16(raw,at,value,little):struct.pack_into("<H"if little else">H",raw,at,value)
def put32(raw,at,value,little):struct.pack_into("<I"if little else">I",raw,at,value)
def putword(raw,at,value,wide,little):struct.pack_into(("<"if little else">")+("Q"if wide else"I"),raw,at,value)
def header(wide,little):
    raw=bytearray(64 if wide else 52);raw[:4]=b"\x7fELF";raw[4:7]=bytes([2 if wide else 1,1 if little else 2,1])
    put16(raw,16,3,little);put16(raw,18,62 if wide else 3,little);put32(raw,20,1,little);put16(raw,52 if wide else 40,len(raw),little)
    return raw
def note(owner,descriptor,kind,alignment,little):
    raw=bytearray(struct.pack("<III"if little else">III",len(owner),len(descriptor),kind));raw.extend(owner)
    raw.extend(bytes((-len(raw))%alignment));raw.extend(descriptor);raw.extend(bytes((-len(raw))%alignment));return bytes(raw)
def image(wide,little,stream,program,names,alignment):
    raw=header(wide,little);phstride=56 if wide else 32;shstride=64 if wide else 40;phoff=len(raw)
    if program:raw.extend(bytes(phstride))
    shoff=len(raw)
    if names is not None:raw.extend(bytes(3*shstride))
    names_at=len(raw)
    if names is not None:raw.extend(names)
    note_at=len(raw);raw.extend(stream)
    if program:
        putword(raw,32 if wide else 28,phoff,wide,little);put16(raw,54 if wide else 42,phstride,little);put16(raw,56 if wide else 44,1,little);put32(raw,phoff,4,little)
        for at,value in[(8 if wide else 4,note_at),(32 if wide else 16,len(stream)),(48 if wide else 28,alignment)]:putword(raw,phoff+at,value,wide,little)
    if names is not None:
        putword(raw,40 if wide else 32,shoff,wide,little);put16(raw,58 if wide else 46,shstride,little);put16(raw,60 if wide else 48,3,little);put16(raw,62 if wide else 50,1,little)
        sh=shoff+shstride;put32(raw,sh+4,3,little)
        putword(raw,sh+(24 if wide else 16),names_at,wide,little);putword(raw,sh+(32 if wide else 20),len(names),wide,little)
        sh=shoff+2*shstride;put32(raw,sh,1,little);put32(raw,sh+4,7,little)
        for at,value in[(24 if wide else 16,note_at),(32 if wide else 20,len(stream)),(48 if wide else 32,alignment)]:putword(raw,sh+at,value,wide,little)
    return raw

def fixtures():
    rows=[]
    for wide in(False,True):
        for little in(False,True):
            label=f"{int(wide)}-{int(little)}"
            rows.append(("absent-"+label,frame(bytes(header(wide,little)))))
            raw=image(wide,little,note(b"GNU\0",b"\x01\x82\xff",3,8,little),True,b"\0.note.\xff\0",8)
            rows.append(("independent-duplicate-build-id-"+label,frame(bytes(raw))))
            descriptor=struct.pack("<4I"if little else">4I",0xffffffff,3,14,159)
            raw=image(wide,little,note(b"GNU\0",descriptor,1,4,little),True,None,4)
            rows.append(("unknown-abi-os-"+label,frame(bytes(raw))))
    for little in(False,True):
        raw=image(True,little,note(b"GNU\0ignored",b"gold\x00\xff\x1b\\\"\x00\x00",4,4,little),True,None,4)
        rows.append(("gold-latin1-"+str(int(little)),frame(bytes(raw))))
    rows.append(("short-identification",frame(b"\x7fELF")))
    rows.append(("not-elf",frame(b"nope"+bytes(60))))
    raw=header(True,True);raw[4]=99;rows.append(("invalid-class",frame(bytes(raw))))
    raw=header(True,True);put16(raw,56,1,True);put16(raw,54,56,True);putword(raw,32,(1<<53)-1,True,True)
    rows.append(("range-error-decimal",frame(bytes(raw))))
    names=bytearray(24);put32(names,0,1,True);putword(names,8,(1<<64)-1,True,True)
    raw=image(True,True,b"",False,bytes(names),4);putword(raw,64+64+8,2048,True,True)
    rows.append(("name-budget-u128-sum",frame(bytes(raw),max_file_bytes=1024)))
    rows.append(("artifact-utf8-controls-u64",frame(bytes(header(True,True)),path="/中文/quote\"/slash\\/\n\0",digest="noncanonical/哈希",artifact_bytes=(1<<64)-1)))
    assert len(rows)==20
    return rows

def read_frames(raw):
    result=[];at=0
    while at<len(raw):
        assert len(raw)-at>=8
        n=struct.unpack_from("<Q",raw,at)[0];at+=8
        assert n<=len(raw)-at
        result.append(raw[at:at+n]);at+=n
    return result

def native_hash(codec,raw,calls):
    def invoke(op,payload=b""):
        wire=b"HRCODEC1"+struct.pack("<QQ",op,0)+payload
        out=codec.invoke(wire,output_capacity=128,workspace_capacity=1184)
        calls.append({"module":"sha","operation":op,"input_bytes":len(wire),"input_sha256":SHA(wire),"output_bytes":len(out),"output_sha256":SHA(out)})
        return out
    if len(raw)<=1<<20:return invoke(1,raw)
    state=invoke(3)
    for at in range(0,len(raw),1<<20):state=invoke(4,state+raw[at:at+(1<<20)])
    return invoke(5,state)

def execute(parser,renderer,codec,wire,out):
    trace=[];workspace_bytes=1<<20;output_bytes=1<<20
    with parser.session(output_capacity=128,workspace_capacity=workspace_bytes)as session:
        while True:
            result=session.invoke(wire)
            trace.append({"module":"parser","output_hex":result.hex()})
            assert len(result)==128
            if result[:8]==b"HREELFR1":break
            assert result[:8]==b"HREELFP1"
            words=struct.unpack("<16Q",result)
            _,sequence,op,at,n,arg,limit,dest,capacity,diagnostic,diagnostic_capacity,*reserved=words
            assert not any(reserved)and at<=len(wire)and n<=len(wire)-at
            assert op==1,("unresolved-native-decompression-child",op)
            assert(arg,limit,dest,capacity,diagnostic,diagnostic_capacity)==(0,32,512,32,2048,512)
            digest=native_hash(codec,wire[at:at+n],trace);assert len(digest)==32
            ctypes.memmove(ctypes.addressof(session._workspace)+dest,digest,len(digest))
            ack=b"HREELFA1"+struct.pack("<8Q",sequence,op,0,len(digest),0,0,0,0)
            ctypes.memmove(ctypes.addressof(session._workspace)+1024,ack,len(ack))
            trace.append({"module":"mechanical-ack","hex":ack.hex()})
            assert len(trace)<10000
        parser_state=bytes(session._workspace.raw[:workspace_bytes])
        (out/'parser-workspace.bin.gz').write_bytes(gzip.compress(parser_state,mtime=0))
        output=ctypes.create_string_buffer(output_bytes+16)
        encoded=renderer._invoke_buffers(wire,output,session._workspace,output_bytes,workspace_bytes)
        final_state=bytes(session._workspace.raw[:workspace_bytes])
        (out/'render-workspace.bin.gz').write_bytes(gzip.compress(final_state,mtime=0))
        (out/'trace.json').write_text(json.dumps(trace,sort_keys=True,indent=2)+"\n")
        (out/'workspace-identities.json').write_text(json.dumps({
            "logical_bytes":workspace_bytes,"parser_sha256":SHA(parser_state),"render_sha256":SHA(final_state),
            "scope":"complete owned buffers; gzip is lossless, no sparse fields omitted"},sort_keys=True,indent=2)+"\n")
        return encoded,len(trace)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in("parser","renderer","codec","oracle","output"):ap.add_argument("--"+name,type=Path,required=True)
    args=ap.parse_args();args.output.mkdir(mode=0o700,exist_ok=False);(args.output/'driver.py').write_bytes(Path(__file__).read_bytes());rows=[];start=time.monotonic();report={}
    pins={}
    for name in("parser","renderer","codec"):
        path=getattr(args,name).resolve(strict=True);raw=path.read_bytes();meta=json.loads(raw);source=(path.parent/meta["source"]).read_bytes();image=(path.parent/meta["image"]).read_bytes()
        assert SHA(source)==meta["source_sha256"]and SHA(image)==meta["image_sha256"]
        pins[name]={"manifest":str(path),"manifest_sha256":SHA(raw),"source_sha256":SHA(source),"image_sha256":SHA(image),"compiler_sha256":meta["compiler_sha256"]}
    original=args.oracle.read_bytes();assert SHA(original)=="eb21895135140b6b5d3765da4874e269635a4b26dec27b69c2883c506888fe78"
    (args.output/'identities.json').write_text(json.dumps({"modules":pins,"original_oracle_sha256":SHA(original)},sort_keys=True,indent=2)+"\n")
    cases=fixtures();batch=b"".join(struct.pack("<Q",len(wire))+wire for _,wire in cases)
    (args.output/'original-request-stream.bin').write_bytes(batch)
    try:
        original_run=subprocess.run([str(args.oracle)],input=batch,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
        (args.output/'original.stdout').write_bytes(original_run.stdout);(args.output/'original.stderr').write_bytes(original_run.stderr)
        assert original_run.returncode==0 and not original_run.stderr
        expected=read_frames(original_run.stdout);assert len(expected)==len(cases)
        with NativeModule(args.parser,manifest_sha256=pins["parser"]["manifest_sha256"])as parser,NativeModule(args.renderer,manifest_sha256=pins["renderer"]["manifest_sha256"])as renderer,NativeModule(args.codec,manifest_sha256=pins["codec"]["manifest_sha256"])as codec:
            for index,((label,wire),gold)in enumerate(zip(cases,expected)):
                folder=args.output/f"{index:03}-{label}";folder.mkdir(mode=0o700);(folder/'request.bin').write_bytes(wire);(folder/'original.json').write_bytes(gold)
                t=time.monotonic();actual,calls=execute(parser,renderer,codec,wire,folder);(folder/'native.json').write_bytes(actual)
                assert json.loads(actual)==json.loads(gold),(label,json.loads(actual),json.loads(gold))
                rows.append({"label":label,"seconds":time.monotonic()-t,"native_calls_and_ack_records":calls,"original_sha256":SHA(gold),"native_sha256":SHA(actual),"json_values_and_errors_exact":True})
        for name,pin in pins.items():
            raw=Path(pin["manifest"]).read_bytes();assert SHA(raw)==pin["manifest_sha256"];meta=json.loads(raw);assert SHA((Path(pin["manifest"]).parent/meta["source"]).read_bytes())==pin["source_sha256"];assert SHA((Path(pin["manifest"]).parent/meta["image"]).read_bytes())==pin["image_sha256"]
        assert args.oracle.read_bytes()==original
        report={"status":"ELF_NATIVE_PARSER_SHA_RENDER_20_EXACT","cases":len(rows),"rows":rows,"seconds":time.monotonic()-start,"decompression_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False}
    except BaseException as e:
        report={"status":"FAILED","error":repr(e),"traceback":traceback.format_exc(),"rows":rows,"seconds":time.monotonic()-start,"public_worker_qualified":False};raise
    finally:
        (args.output/'terminal.json').write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)

if __name__=="__main__":main()
