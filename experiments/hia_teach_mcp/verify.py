# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One real local MCP session. Replays a reviewed edit, no generated artifact is executed."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from install import IMAGE, TUTOR, PATCHES, pinned

GUIDE="hia_local_guide"
OPCODE="hia_local_opcode"
ASSEMBLE="hia_local_assemble"
READ="hia_local_read"
DIAGNOSE="hia_local_diagnose"
EXPLAIN="hia_local_explain"
FORMAT="hia_local_format"
DRAFT="de96a369f9f8e0ebbd8f05c6e63c8758167d0664325f954110b4df407ece43fe"
FIXED="74343b16a9e8a7702b954876ce573ebd060ededd6e5376ec67697073e00e1b25"
ARTIFACT="f9a60319b07dc5493de78a93626611a9f7641495dfc6fa9b67dc83fedabc28db"
CASES=(
    ("hia_live_admission_gate_20261221_0b80/source/admission_gate.hepta","HBW1",
     "9ee31c2c1c9125c5104fea04249b54b5df15dbc50117b33bd3a7d4812aa28e13",
     "243add10a0b9841c1bb1f75a46139c30d0465fce18b0b0341419b1e8e5ae9453"),
    ("hia_live_scalar_a_20261221_0b80/selector.hepta","HBW1",
     "b9854aa06387c267f55b202a95b3d403a864e7b004693ff78ddea99f110e5ba8",
     "e75f0c0510c6dca1a29de96b5fccb77b3f7a06c5f55edb750aaa180f553587f5"),
    ("hia_newlp_f64_native_20261221_0b80/source/residual85.hepta","HBF1",
     "fb1ebf6b20c72edef76240dd5058cc603719b0d653cb19fff1688af1e0e720aa",
     "22dde01c209fd59a41ec9eca5b2686caba75d10935fcb3dee03ae21177fccedd"))


def need(ok,message):
    if not ok:
        raise ValueError(message)


def digest(content):
    return sha256(content).hexdigest()


def draft():
    params=",".join(f"channel{i}:u32" for i in range(96))
    lines=["hia-asm.v1 hepta.hia.program.v8 readings","exports(sum96)",
           f"fn sum96({params}) -> (u32) effects() entry(init)",
           f"block init({params})",'  total0:u32 = const() {"value":0}']
    for i in range(96):
        op="int.add.warp" if i==48 else "int.add.wrap"
        lines.append(f"  total{i+1}:u32 = {op}(total{i},channel{i})")
    return "\r\n".join(lines+["  ret(total96)","end",""])


def ticket(meta):
    return dict(generation=meta["generation"],sha256=meta["sha256"],area="artifact",offset=0)


def verify(live,runtime):
    pinned(live/"client.py",PATCHES["client.py"][2])
    sys.path.insert(0,str(live))
    from client import Client

    results=[]
    controls={}
    with Client(live,live) as c:
        def tutor(name,**args):
            result=c.call(name,args)
            need(result["tutor_sha256"]==TUTOR and result["operation"]==name.removeprefix("hia_local_"),
                 "tutor identity")
            need(not result["safety_certificate"] and not result["deployment_authority"],"overclaim")
            return result

        def denied(reason,tool,**kwargs):
            response=c.call(tool,kwargs,True)
            controls[reason]=response["reason"]

        def emit(label,mode,source,reference):
            before=c.pages
            meta,obj,text=c.fetch(dict(mode=mode,source=source))
            header=b"" if mode=="elf" else mode.encode("ascii")
            need(meta["wire_sha256"]==digest(header+source.encode()),"request identity")
            need(text and digest(obj)==reference,"object digest")
            need(c.pages-before==(len(obj)+4095)//4096+(len(text)+4095)//4096,"pages")
            results.append(dict(label=label,mode=mode,generation=meta["generation"],
                                source_sha256=meta["source_sha256"],wire_sha256=meta["wire_sha256"],
                                object_sha256=reference,object_bytes=len(obj),text_bytes=len(text),
                                text_sha256=digest(text),verified_pages=c.pages-before))
            return meta,obj

        need(c.description["assembler_sha256"]==IMAGE and c.description["tutorial_sha256"]==TUTOR,
             "wrong installed components")
        guide=tutor(GUIDE)
        need("int.add.wrap" in guide["opcodes"],"expected guide opcode")
        contract=tutor(OPCODE,word="int.add.wrap")["contract"]
        need(contract["operands"]==["integer","=0"] and contract["semantic_rule"]=="integer_add_wrap"
             and not contract["effects"] and not contract["traps"],"required wrapping arithmetic")
        meta,_=emit("starter","elf",guide["example"],
                    "185c23a98ce94e24bb73fedf49fb1a1ec752bb1a203cd4e75b4b3c22b99ac1fa")
        raw=draft().encode()
        d=tutor(DIAGNOSE,source=raw.decode())
        need(d["accepted"] is False and d["source_sha256"]==digest(raw)==DRAFT
             and d["diagnostic"]["code"]=="E_HIA_OPCODE" and d["diagnostic"]["line"]==54
             and d["advice"]["automatic_edit"] is False,"unexpected diagnostic")
        need(c.read(meta,"artifact"),"diagnostic must not invalidate a good object")
        # Reviewed client edit for this fixed source and purpose only. Do not
        # promote suggestions to a general automatic repair policy.
        candidate,=d["advice"]["candidates"]
        lo,hi=candidate["byte_start"],candidate["byte_end"]
        need((lo,hi)==(5156,5168) and raw[lo:hi]==candidate["expected"].encode()==b"int.add.warp"
             and candidate["replacement"]==contract["name"] and not candidate["intent_verified"],
             "edit differs from reviewed operation")
        corrected=raw[:lo]+contract["name"].encode()+raw[hi:]
        need(candidate["source_sha256"]==digest(corrected)==FIXED,"changed source")
        source=corrected.decode()
        explained=tutor(EXPLAIN,source=source,function="sum96",at=54)
        fn,=explained["lesson"]["functions"]
        row=fn["flow"][0]["instruction"]
        need(row["op"]==contract["name"] and [x["type"] for x in row["operands"]]==["u32","u32"]
             and not fn["effects"] and fn["returns"]==["u32"],"instruction context")
        fmt=tutor(FORMAT,source=source)
        need(fmt["core_sha256"]==explained["core_sha256"]==candidate["validated_core"]
             and fmt["canonical_core_bytes_equal"] and fmt["idempotent"],"Core disagreement")
        denied("no_implicit_wide",ASSEMBLE,mode="elf",source=source)
        denied("attempt_drops_previous",READ,**ticket(meta))
        before,old=emit("sum96-v1","HBW1",source,ARTIFACT)
        after,new=emit("sum96-v2","HBW1",fmt["source"],ARTIFACT)
        need(old==new and before["generation"]!=after["generation"],"native identity")
        denied("same_digest_old_generation",READ,**ticket(before))
        denied("misaligned_offset",READ,**dict(ticket(after),offset=1))
        denied("wrong_area",READ,**dict(ticket(after),area="path"))
        denied("wrong_digest",READ,**dict(ticket(after),sha256="0"*64))
        for rel,mode,identity,reference in CASES:
            data=pinned(runtime/"experiments/weight"/rel,identity).decode()
            emit(Path(rel).stem,mode,data,reference)
            denied("no_implicit_"+Path(rel).stem,ASSEMBLE,mode="elf",source=data)
            other="HBF1" if mode=="HBW1" else "HBW1"
            denied("wrong_"+Path(rel).stem,ASSEMBLE,mode=other,source=data)
        denied("guide_root",GUIDE,root="unused")
        denied("assembly_path",ASSEMBLE,mode="elf",source=source,path="unused")
        denied("tutor_path",DIAGNOSE,source=source,source_path="unused")
        denied("format_assembler",FORMAT,source=source,hia_self="unused")
        denied("bad_line",EXPLAIN,source=source,at=True)
        denied("bad_name",OPCODE,word="--root")
        denied("unknown_opcode",OPCODE,word="operation_missing")
        denied("unknown_profile",ASSEMBLE,mode="auto",source=source)
        denied("raw_build_frame",ASSEMBLE,mode="elf",source="HIABLD02")
        denied("preframed",ASSEMBLE,mode="elf",source="HBW1"+source)
        denied("no_partial_artifact",READ,**ticket(after))
        need(controls["attempt_drops_previous"]==controls["no_partial_artifact"]=="no_artifact"
             and controls["same_digest_old_generation"]=="stale","cache lifecycle")
        need(all(reason=="native_rejected" for k,reason in controls.items()
                 if k.startswith(("no_implicit","wrong_hia","wrong_endpoint","wrong_residual",
                                  "wrong_admission","wrong_selector"))),"unexpected fallback")
        return dict(schema="hepta.runtime.hia.teach-mcp.v1",tools=sorted(c.catalog),
                    assembler_sha256=IMAGE,tutor_sha256=TUTOR,verified_pages=c.pages,
                    transcript=dict(original=DRAFT,diagnostic=d["diagnostic"]["code"],line=54,
                        edit=candidate,core_sha256=fmt["core_sha256"],formatted_sha256=fmt["formatted_sha256"],
                        contract=contract,shortcuts=fmt["shortcuts"]),
                    results=results,rejections=controls,executed_artifacts=False)


if __name__=="__main__":
    if len(sys.argv)!=3:
        raise SystemExit("verify.py INSTALLATION RUNTIME")
    print(json.dumps(verify(*(Path(a).resolve(strict=True) for a in sys.argv[1:])),sort_keys=True,indent=2))
