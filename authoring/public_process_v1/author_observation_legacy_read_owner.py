#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the original direct system/Python read continuation and fixed code."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
from types import ModuleType

HERE=Path(__file__).resolve().parent
PREFIX="public_process_observation_legacy_read_owner_v1"
MATERIAL="public_process_observation_legacy_read_materialize_v1"
P="authoring/public_process_v1/"
REFERENCES={
    "authoring/public_publication_v1/source_support.py":"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/extract_body_adapter.hepta":"eaf02170ba525dcae0be7d6fb6735b8ec78513c8fbf1ff66e9eeca7a016a0964",
    "native/extract_body_adapter_composition.json":"15863e3f24fc01e24071484fc8fff428a622815a1d582768cc5c6c657225a64b",
    "src/mcp/runtime/jobs.rs":"821a8be6322d641021955f6bf12511c53f7c3a9bd2941012a9e3dd36a5a43204",
    "src/mcp/runtime/ssh.rs":"4967d444813acebf1b716713528df63a55e34907041662dfd13e7743b7cea063",
    "src/mcp/runtime/ssh_direct.rs":"3f37ddf55a1b0d643639b630817c1fdba16d1c68dc65d2822a77f09ab1ab93f3",
    "native/public_process_record_v1.hepta":"f0b36c318b3c553f0bd582372d079e7cf901ccd2234b5b43dbb50eaeb8e9dae2",
    "native/public_read_transport_result.hepta":"32f122de6260800de48710d3e25951ce5f92a6b868a5e2723b6d89614ba9f69f",
    "native/public_read_transport_result_composition.json":"2cd4653324610659d8334a532d6dc0a397075703834160f724a804b2fa66468c",
    "authoring/public_read/result.pseudo":"e24309c33481fe39d48b826f21eee7efb9e94e3fe5c53e11abe030c16ab24bc6",
    "native/serde_json_span.hepta":"eb7bf96e7944d8d69fa0ee441ecbf3fc2a79daaa233a3f9706f0fc324eb39f7d",
    "native/serde_error.hepta":"14eea1ebc4bd12cb10e961d61bea58dded9befb15a3c67191fe6301577bc00e9",
    P+"author_observation_legacy_wire.py":"6b2e546eab1750fc51bdda422d6cdc0c45a18665e8bf29f27d1abeaf094afb6c",
    P+"observation_legacy_wire.pseudo":"4692b6f8486ce6aa870a1bd4133fe08c1127a6a4f1a9d8f01ea1b693e5f890b8",
    P+"staged/public_process_observation_legacy_wire_v1.hepta":"cf1bf489ee05dcffedd24cfd141dedef0fae87443c2c1d81f527661c74197b80",
    P+"staged/public_process_observation_legacy_wire_v1_composition.json":"de78652361b7c17d015572e7952ca7ffc9a8be163fb651c13619a8b8583ac2fd",
    P+"author_observation_direct_command.py":"877e4c1b0dfb04a016762352356063cf8b41de571b6e47fd0656341815b67f29",
    P+"observation_direct_command.pseudo":"79cc4ca20783ff163cad320b42b08a70f945c00e46f76a66712c4ff22134412d",
    P+"staged/public_process_observation_direct_command_v1.hepta":"cdc44bea3db6d0b1bea68c9af6456f3df0e66706e5d4e27207142a10b534c978",
    P+"staged/public_process_observation_direct_command_v1_composition.json":"feb8ca4f097edfc3c6d3d8481a8b3a8c01613b78c8f8d4696736609836d59cf9",
}
STANDARD={
    "time.rs":"28a33c12597bbbb33342681696734d83d1a8045c0b6f8d70e7bfb468161eae62",
    "sys/time/unix.rs":"2250ca181d117737d32734c50156a7a9e74852251a17bf70b2a002b8d6fbac43",
    "sys/pal/unix/time.rs":"4f48c25a49fedfba0ac1c33bbe10374c7e31ea0282cb98ef1cc2b9ae52cc345d",
}
ERRORS=(b"SSH deadline exceeds the monotonic clock range",b"job capability failed: ")
CHILDREN=("original-monotonic-clock","original-legacy-wire","fixed-command-and-actual-hub-environment",
          "original-ssh-command","original-direct-capture","original-transport-result",
          "original-Value-parser","original-JSON-diagnostic")

def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def capture(path):
    path=Path(path).absolute();before=path.lstat()
    assert stat.S_ISREG(before.st_mode) and path.resolve(strict=True)==path,path
    raw=path.read_bytes();after=path.lstat()
    fields=("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns")
    assert all(getattr(before,key)==getattr(after,key) for key in fields),path
    return raw,stat.S_IMODE(before.st_mode)

def complete(raw,start,end="\n}"):
    text=raw.decode();assert text.count(start)==1,start
    at=text.index(start);stop=text.index(end,at)+len(end)
    return text[at:stop]

def original_commands(originals):
    jobs=originals["src/mcp/runtime/jobs.rs"][0]
    ssh=originals["src/mcp/runtime/ssh.rs"][0]
    constants={}
    for name in ("PRIVATE_DIRECTORY_CODE","BOUND_OBSERVATION_CODE","READ_CODE"):
        found=list(re.finditer(r"const "+name+r': &str = r(#+)"(.*?)"\1;',jobs.decode(),re.S))
        assert len(found)==1,name
        match=found[0];constants[name]=dict(item=match[0],value=match[2])
    selected={name:complete(jobs,name) for name in (
        "fn private_remote_code(","fn bound_remote_code(","pub async fn read_job(")}
    selected.update({name:complete(ssh,name) for name in (
        "pub fn shell_quote(","fn python_json_command(","pub(crate) fn validate_python_interpreter(",
        "pub async fn run_jobctl(","fn decode_jobctl(","fn decode_remote_json<",
        "pub async fn run_python_json_with_interpreter<","pub fn ssh_base(")})
    assert 'serde_json::to_string(PRIVATE_DIRECTORY_CODE)?' in selected["fn private_remote_code("]
    assert 'private_remote_code(&format!("{BOUND_OBSERVATION_CODE}\\n{code}"))' in selected["fn bound_remote_code("]
    assert '"REMOTE_DIRECTORY_SOURCE = {}\\nexec(REMOTE_DIRECTORY_SOURCE)\\n{}"' in selected["fn private_remote_code("]
    assert '"sudo -n /usr/local/libexec/hepta-runtime-jobctl"' in selected["pub async fn run_jobctl("]
    assert 'data.push(b\'\\n\');' in selected["pub async fn run_jobctl("]
    assert 'Instant::now() + Duration::from_secs(20)' in selected["pub async fn run_jobctl("]
    assert '.checked_add(timeout)' in selected["pub async fn run_python_json_with_interpreter<"]
    assert ERRORS[0] in ssh and b'"job capability failed: {}"' in ssh
    directory=json.dumps(constants["PRIVATE_DIRECTORY_CODE"]["value"],ensure_ascii=False,separators=(",",":"))
    code="REMOTE_DIRECTORY_SOURCE = "+directory+"\nexec(REMOTE_DIRECTORY_SOURCE)\n"
    code+=constants["BOUND_OBSERVATION_CODE"]["value"]+"\n"+constants["READ_CODE"]["value"]
    quote=lambda value:"'"+value.replace("'","'\"'\"'")+"'"
    commands={4:b"sudo -n /usr/local/libexec/hepta-runtime-jobctl",5:(quote("python3")+" -c "+quote(code)).encode()}
    proof=dict(complete_rust_items={name:pin(text.encode()) for name,text in selected.items()},
        complete_rust_constants={name:dict(item=pin(row["item"].encode()),value=pin(row["value"].encode())) for name,row in constants.items()},
        complete_bound_remote_code=pin(code.encode()),fixed_commands={str(k):pin(v) for k,v in commands.items()},
        actual_rust_command_comparison_required=True)
    return commands,proof

def fixed_writer(name,choices):
    sizes=[f"def {name}_size(choice:u64) -> u64:"]
    main=[f"def write_{name}(o:mutbuf,at:u64,choice:u64) -> u64:"]
    fragments=[]
    for choice,raw in choices.items():
        sizes.extend((f"    if choice=={choice}:",f"        return {len(raw)}"))
        main.append(f"    if choice=={choice}:")
        for chunk,begin in enumerate(range(0,len(raw),512)):
            value=raw[begin:begin+512];label=f"{name}_{choice}_{chunk}"
            main.append(f"        {label}(o,at+{begin})")
            lines=[f"def {label}(o:mutbuf,at:u64) -> u64:"]
            whole=len(value)//8*8
            for at in range(0,whole,8):
                lines.append(f"    put(o,at+{at},{int.from_bytes(value[at:at+8],'little')})")
            for at in range(whole,len(value)):
                lines.append(f"    store(o,at+{at},{value[at]})")
            fragments.append("\n".join((*lines,f"    return {len(value)}")))
        main.append(f"        return {len(raw)}")
    return "\n\n".join(("\n".join((*sizes,"    return 0")),"\n".join((*main,"    return 0")),*fragments))+"\n"

def merge_primitives(api,support,adapter,composition,originals):
    document=api[3](adapter).as_dict()
    roots={name:composition["aliases"][name] for name in (
        "load","get","put","child","region","region_capacity","reserve","request_grow",
        "pending_grow","admit_growth","delivery_again")}
    proofs={}
    for source,record,aliases in (
        ("native/public_read_transport_result.hepta","native/public_read_transport_result_composition.json",("lossy_size","lossy_copy")),
        (P+"staged/public_process_observation_legacy_wire_v1.hepta",P+"staged/public_process_observation_legacy_wire_v1_composition.json",("utf8",))):
        raw=originals[source][0];info=json.loads(originals[record][0]);assert info["source"]==pin(raw)
        old=api[3](raw).as_dict();by_name={f["name"]:f for f in old["functions"]}
        selected={name:info["aliases"][name] for name in aliases};pending=list(selected.values());closure=set()
        while pending:
            name=pending.pop()
            if name in closure:continue
            closure.add(name)
            pending += [op["attrs"]["function"] for block in by_name[name]["blocks"] for op in block["ops"] if op["op"]=="call"]
        ordered=sorted(closure,key=lambda name:int(name[1:]));base=len(document["functions"])
        mapping={name:"f"+str(base+i) for i,name in enumerate(ordered)};inverse={v:k for k,v in mapping.items()}
        retained=[]
        for name in ordered:
            fn=copy.deepcopy(by_name[name]);fn["name"]=mapping[name]
            for block in fn["blocks"]:
                for op in block["ops"]:
                    if op["op"]=="call":op["attrs"]["function"]=mapping[op["attrs"]["function"]]
            restored=copy.deepcopy(fn);restored["name"]=inverse[fn["name"]]
            for block in restored["blocks"]:
                for op in block["ops"]:
                    if op["op"]=="call":op["attrs"]["function"]=inverse[op["attrs"]["function"]]
            assert restored==by_name[name],(source,name)
            retained.append(fn)
        document["functions"]+=retained
        roots.update({alias:mapping[name] for alias,name in selected.items()})
        proofs[source]={name:dict(destination=mapping[name],ast_sha256=support.SHA(support.CANON(by_name[name]))) for name in ordered}
    document["module"]="runtime_legacy_read_primitive_imports"
    combined=api[4](document).encode();assert api[3](combined).as_dict()==document
    return combined,roots,proofs

def derive(runtime,hepta,rust_std):
    runtime,hepta,rust_std=(Path(p).resolve(strict=True) for p in (runtime,hepta,rust_std))
    originals={name:capture(runtime/name) for name in REFERENCES}
    standard={name:capture(rust_std/name) for name in STANDARD}
    assert {n:pin(v[0])["sha256"] for n,v in originals.items()}==REFERENCES
    assert {n:pin(v[0])["sha256"] for n,v in standard.items()}==STANDARD
    author=capture(Path(__file__))
    pseudos={name:capture(HERE/(name+".pseudo")) for name in ("observation_legacy_read_owner","observation_legacy_read_materialize")}
    path="authoring/public_publication_v1/source_support.py"
    support=ModuleType("legacy_read_source_support");support.__file__=str(runtime/path)
    exec(compile(originals[path][0],support.__file__,"exec",dont_inherit=True),support.__dict__)
    for name,module in tuple(sys.modules.items()):
        if name=="hepta" or name.startswith("hepta.") or name=="tools" or name.startswith("tools."):
            filename=getattr(module,"__file__",None)
            assert not filename or Path(filename).resolve().is_relative_to(hepta)
    api=support.tools(hepta)
    primitive=originals["native/extract_body_adapter.hepta"][0]
    composition=json.loads(originals["native/extract_body_adapter_composition.json"][0]);assert composition["source"]==pin(primitive)
    renamed,changes=support.renamed(api,primitive,{"HEXACA01":"PJOLRA01"},"legacy_read_continuation_adapter")
    merged,roots,imports=merge_primitives(api,support,renamed,composition,originals)
    commands,command_proof=original_commands(originals)
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,FAULT=0xfffffff9,CANCELLED=0xfffffff7,
        FIRST_ERROR=0xffff0000,CALL=0xfffffff0,GROW=0xffffffd0,WAIT=0xffffffdf,DELIVERY=0xffffffcd,
        MAX_U32=(1<<32)-1,MAXIMUM=(1<<64)-1,ACTION=256,
        DEADLINE_ERROR_SIZE=len(ERRORS[0]),SYSTEM_ERROR_SIZE=len(ERRORS[1]))
    constants.update({name:support.WORD(value) for name,value in {
        "REQUEST":"PJOOQ001","RESPONSE":"PJOOR001","STATE":"PJOLRS01","ACK":"PJOLRA01",
        "PREFLIGHT":"PJOGR001","BINDING":"PJBOR001","PARAMS":"PJOPR001","RECORD":"PJRCR001","PROFILE":"PJBOP001",
        "CLOCK_REQUEST":"PJONC001","CLOCK_RESULT":"PJONCT01","WIRE_REQUEST":"PJLWQ001","WIRE_RESULT":"PJLWR001",
        "MATERIALIZE_REQUEST":"PJOLMQ01","COMMAND_REQUEST":"PJODCQ01","COMMAND_RESULT":"PJODCR01",
        "CAPTURE_REQUEST":"PJODSQ01","CAPTURE":"HRSCAP01","TRANSPORT_REQUEST":"HRTRQ001","TRANSPORT_RESULT":"HRTRR001",
        "VALUE_REQUEST":"HJSVS002","VALUE_RESULT":"HJSVR002","DIAGNOSTIC_REQUEST":"HSJERQ01","DIAGNOSTIC_RESULT":"HSJERR01"}.items()})
    owner_text=pseudos["observation_legacy_read_owner"][0].decode()+"\n"+fixed_writer("error",dict(enumerate(ERRORS,1)))
    own,aliases,proof=support.compile_new(api,merged,roots,owner_text,constants,"runtime_"+PREFIX)
    material_constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,FIRST_ERROR=0xffff0000,MAXIMUM=(1<<64)-1,GROW=0xffffffd0)
    material_constants.update({name:support.WORD(value) for name,value in {
        "REQUEST":"PJOLMI01","RESPONSE":"PJODCQ01","WIRE":"PJLWR001","GROW_MAGIC":"HGRWS002"}.items()})
    material_text=pseudos["observation_legacy_read_materialize"][0].decode()+"\n"+fixed_writer("command",commands)
    mat,mat_aliases,mat_proof=support.compile_new(api,primitive,{name:composition["aliases"][name] for name in ("load","put")},
        material_text,material_constants,"runtime_"+MATERIAL)
    loaded={}
    for name,module in tuple(sys.modules.items()):
        if name=="hepta" or name.startswith("hepta.") or name=="tools" or name.startswith("tools."):
            filename=getattr(module,"__file__",None)
            if filename:
                path=Path(filename).resolve(strict=True);assert path.is_relative_to(hepta)
                loaded[path]=capture(path)
    for name,value in originals.items():assert capture(runtime/name)==value
    for name,value in standard.items():assert capture(rust_std/name)==value
    for path,value in loaded.items():assert capture(path)==value
    for name,value in pseudos.items():assert capture(HERE/(name+".pseudo"))==value
    assert capture(Path(__file__))==author
    common=dict(author=pin(author[0]),runtime_references={n:pin(v[0]) for n,v in originals.items()},
        rust_1_95_sources={n:pin(v[0]) for n,v in standard.items()},
        loaded_compiler_sources={str(p.relative_to(hepta)):pin(v[0]) for p,v in loaded.items()},
        command_source_proof=command_proof,public_route_qualified=False,native_executed=False,rust_executed=False)
    proof.update(**common,schema="hepta.runtime.public-process.observation-legacy-read-owner-author.v1",aliases=aliases,
        pseudo=pin(pseudos["observation_legacy_read_owner"][0]),action_magic_changes=changes,additional_inverse_imports=imports,
        local_children=dict(enumerate(CHILDREN)),only_direct_read_routes=[4,5],absolute_deadline_u128=True,
        system_deadline_seconds=20,system_overflow_is_original_panic_fault=True,python_deadline_seconds=15,
        completed_children_retained_for_delivery=True,wire_and_actual_Value_reused=True,
        pool_native_and_status_not_implemented=True)
    mat_proof.update(**common,schema="hepta.runtime.public-process.observation-legacy-read-materialize-author.v1",aliases=mat_aliases,
        pseudo=pin(pseudos["observation_legacy_read_materialize"][0]),fixed_command_source=pin(material_text.encode()),
        caller_cannot_select_program=True,actual_process_environment_required=True)
    return {PREFIX+".hepta":own,PREFIX+".pseudo":pseudos["observation_legacy_read_owner"][0],
        PREFIX+"_composition.json":support.ENCODE(proof),MATERIAL+".hepta":mat,
        MATERIAL+".pseudo":pseudos["observation_legacy_read_materialize"][0],MATERIAL+"_composition.json":support.ENCODE(mat_proof)}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","rust-std","output"):parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args();result=derive(args.runtime,args.hepta,args.rust_std)
    args.output.mkdir(mode=0o700,parents=False,exist_ok=False)
    for name,raw in result.items():(args.output/name).write_bytes(raw)
    print(json.dumps({name:pin(raw) for name,raw in result.items()},sort_keys=True),flush=True)
if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
