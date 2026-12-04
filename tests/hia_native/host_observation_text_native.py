#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the HIA observation text owner with the complete original read function and CPython decoder."""
from pathlib import Path
import argparse,ast,ctypes,hashlib,io,json,random,struct,sys,time,types,unicodedata
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("runtime","manifest","output"):p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--manifest-sha256",required=True)
    a=p.parse_args();r=a.runtime.resolve(strict=True);a.output.mkdir(parents=True,exist_ok=False)
    sys.path.insert(0,str(r/"scripts"))
    from hia_native_loader import NativeModule
    raw=(r/"src/mcp/runtime/inspect.rs").read_bytes()
    assert hashlib.sha256(raw).hexdigest()=="be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2"
    mark=b'const HARDWARE_CODE: &str = r#"';start=raw.index(mark)+len(mark);end=raw.index(b'"#;',start)
    script=raw[start:end];tree=ast.parse(script)
    original=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="read")
    state={"raw":b"","present":True}
    class RawPath:
        def read_text(self,*,errors):
            if not state["present"]:raise OSError("original read failure")
            return io.TextIOWrapper(io.BytesIO(state["raw"]),encoding="utf-8",errors=errors,newline=None).read()
    env={"pathlib":types.SimpleNamespace(Path=lambda path:RawPath())}
    exec(compile(ast.Module(body=[original],type_ignores=[]),"complete_original_hardware_read","exec"),env)
    original_read=env["read"]
    magic=int.from_bytes(b"HOBTRQ01","little");result=int.from_bytes(b"HOBTRS01","little")
    pack=lambda words:struct.pack("<"+"Q"*len(words),*words)
    def wire(b,mode=1,present=True):
        return pack([magic,1,mode,int(present),len(b),0,0,0])+b
    def expected(b,mode,present):
        state.update(raw=b,present=present)
        if not present:
            assert original_read("/original/fixture") is None
            return pack([result,1,0,0,0,0,0,0])
        if mode==1:
            value=original_read("/original/fixture")
            assert isinstance(value,str)
        else:
            try:value=io.TextIOWrapper(io.BytesIO(b),encoding="utf-8",errors="strict",newline=None).read().strip()
            except UnicodeDecodeError as e:
                reason={"invalid start byte":1,"invalid continuation byte":2,"unexpected end of data":3}[e.reason]
                return pack([result,2,0,e.start,e.end,reason,0,0])
        out=value.encode("utf-8")
        return pack([result,0,len(out),0,0,0,0,0])+out
    source_before=(r/"native/host_observation_text.hepta").read_bytes()
    ih=hashlib.sha256();oh=hashlib.sha256();count=0;wide=[];controls=0;started=time.monotonic()
    inf=(a.output/"inputs.bin").open("xb");outf=(a.output/"results.bin").open("xb")
    module=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256)
    def record(s,code,output,workspace):
        nonlocal count
        ib=struct.pack("<I",len(s))+s
        ob=struct.pack("<QII",code,len(output),len(workspace))+output+workspace
        inf.write(ib);outf.write(ob);ih.update(ib);oh.update(ob);count+=1
    def check(session,b,mode=1,present=True,fill=165):
        want=expected(b,mode,present);s=wire(b,mode,present)
        ctypes.memset(session._output,fill,session.output_capacity)
        ctypes.memset(session._workspace,90,session.workspace_capacity)
        code,output,work=session.invoke_raw(s)
        assert code==len(want),(count,b[:100].hex(),mode,code,len(want))
        assert output==want+bytes([fill])*(session.output_capacity-len(want)),(count,b[:100].hex(),mode,output[:100].hex(),want[:100].hex())
        assert work[16:]==b"\x5a"*(session.workspace_capacity-16)
        record(s,code,output,work)
    try:
        with module.session(output_capacity=256,workspace_capacity=64) as session:
            for mode in (1,2):
                check(session,b"",mode,False);check(session,b"",mode)
                for c in range(256):check(session,bytes([c]),mode)
                for value in range(65536):check(session,value.to_bytes(2,"little"),mode)
                print("EXHAUSTIVE_MODE",mode,count,flush=True)
            white="".join(chr(c) for c in range(0x110000) if chr(c).isspace())
            for mode in (1,2):
                for c in white:
                    for middle in ("a","\x00","汉😀","\r\n","\x1c"):
                        check(session,(c+middle+c).encode(),mode)
                rgen=random.Random(0x484f4254)
                for i in range(4096):
                    b=bytes(rgen.randrange(256) for _ in range(rgen.randrange(0,49)))
                    check(session,b,mode)
                for b in (b"\xed\xa0\x80",b"\xf0\x80\x80\x80",b"\xf4\x90\x80\x80",b"\xe1\x80",b"\xf1\x80\x80",b"\r\r\n\nA\rB\n\r"):
                    check(session,b,mode)
            valid=wire(b" \r\nX\xffY\r\n ")
            for n in range(64):
                s=valid[:n]
                code,out,work=module.invoke_raw(s,output_capacity=128,workspace_capacity=64,output_fill=165,workspace_fill=90)
                assert code==0xffffffff and out==b"\xa5"*128 and work==b"\x5a"*64
                record(s,code,out,work);controls+=1
            for offset,value in ((0,0),(8,0),(8,2),(16,0),(16,3),(24,2),(32,0),(40,1),(48,1),(56,1)):
                s=bytearray(valid);struct.pack_into("<Q",s,offset,value);s=bytes(s)
                code,out,work=module.invoke_raw(s,output_capacity=128,workspace_capacity=64,output_fill=165,workspace_fill=90)
                assert code==0xffffffff and out==b"\xa5"*128 and work==b"\x5a"*64
                record(s,code,out,work);controls+=1
            s=wire(b"field")
            want=expected(b"field",1,True)
            for cap in (0,1,63,len(want)-1,len(want),len(want)+1):
                code,out,work=module.invoke_raw(s,output_capacity=cap,workspace_capacity=64,output_fill=165,workspace_fill=90)
                if cap<len(want):assert code==0xfffffffe and out==b"\xa5"*cap
                else:assert code==len(want) and out==want+b"\xa5"*(cap-len(want))
                assert work[16:]==b"\x5a"*48
                record(s,code,out,work);controls+=1
            for size in (0,1,15,16,17):
                code,out,work=module.invoke_raw(s,output_capacity=128,workspace_capacity=size,output_fill=165,workspace_fill=90)
                if size<16:assert code==0xfffffffe and out==b"\xa5"*128 and work==b"\x5a"*size
                else:assert code==len(want) and out==want+b"\xa5"*(128-len(want))
                record(s,code,out,work);controls+=1
        for label,b in [
            ("old8M-minus",b" "*((8<<20)-1)),("old8M",b" "*(8<<20)),("old8M-plus",b" "*((8<<20)+1)),
            ("sixteenM-trim",b" "*(8<<20)+"\u3000汉字😀\r\nA\x00B\u3000".encode()+b" "*(8<<20)),
            ("twoM-invalid-replacement",b"\xff"*(2<<20))]:
            want=expected(b,1,True)
            with module.session(output_capacity=len(want)+33,workspace_capacity=64) as session:check(session,b)
            wide.append({"name":label,"input_bytes":len(b),"complete_result_bytes":len(want)})
            print("WIDE",label,len(b),len(want),flush=True)
        assert (r/"native/host_observation_text.hepta").read_bytes()==source_before
        report={"status":"PASS","comparisons":count,"exhaustive_original_byte_modes":[1,2],"all_one_and_two_byte_inputs":True,
            "malformed_and_capacity_controls":controls,"wide":wide,"elapsed_seconds":time.monotonic()-started,
            "complete_input_output_workspace_recorded":True,"inputs_sha256":ih.hexdigest(),"results_sha256":oh.hexdigest(),
            "original_complete_inspection_sha256":hashlib.sha256(raw).hexdigest(),"original_hardware_code_sha256":hashlib.sha256(script).hexdigest(),
            "original_read_function_ast_sha256":hashlib.sha256(ast.dump(original,include_attributes=False).encode()).hexdigest(),
            "python":sys.version,"unicode":unicodedata.unidata_version,"manifest_sha256":a.manifest_sha256,
            "hardware_network_public_qualified":False,"command_execution_qualified":False}
        (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        print(json.dumps(report),flush=True)
    finally:
        inf.close();outf.close();module.close()
if __name__=="__main__":main()
