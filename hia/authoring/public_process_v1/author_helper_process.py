#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the original sealed helper's independent HIA process owner."""
import argparse
import hashlib
import json
from pathlib import Path
import re
from types import ModuleType

HERE=Path(__file__).resolve().parent
REFERENCES={
    "authoring/public_publication_v1/source_support.py":"2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "native/canonical_path.hepta":"1299634c825a52dafc3e3561aa673073cbdfaed877497fb848275768a6fa4f16",
    "src/mcp/hia_helper_process.rs":"cb062f12a9f21abbcef52457db6a287023ee2e9cc9dff8f7d0a62bc07b84dba2",
    "src/mcp/hia_helper_process_tests.rs":"5ea140e82481e06fb5fecba1c09702e63e05ffafbcfdc45ae51a3a7455bf0bc4",
}
AUTHORITIES={"rust_release":"1.95.0","rust_commit":"59807616e1fa2540724bfbac14d7976d7e4a3860",
    "rust_std":[
        {"name":"std/src/sys/process/unix/unix.rs","bytes":50224,"sha256":"cabba94153bcdae7674f5743886d518db848710aee0ee20abfecf8bb159d3c4b"},
        {"name":"std/src/sys/process/unix/common.rs","bytes":20660,"sha256":"526cff19f04feca084bbda4f351253579e080f46574087ecf966b55edbb00645"},
        {"name":"std/src/os/fd/owned.rs","bytes":18517,"sha256":"7dfc471fedb90c0ac426845f2fe584216b5d1af27bc846d05fc5631d93f8319d"},
        {"name":"std/src/sys/fd/unix.rs","bytes":21172,"sha256":"2ee7c01303945c9ab29c6d6269b07d7c244f6d6e689e3de2c2acc72cddf3415a"},
        {"name":"std/src/sys/fs/unix.rs","bytes":88655,"sha256":"77c6419ee048c348d9ed4bef226ce6ceb735d6077d0eb9f6bcac0ef46fa7b86d"},
        {"name":"std/src/sys/pipe/unix.rs","bytes":1329,"sha256":"58768a98842b356a37aaf8b0d61b52ffdf66d325f090f70f8eb60b8a4ca919d7"},
        {"name":"std/src/sys/net/connection/socket/unix.rs","bytes":25222,"sha256":"0a196515a392a124277b9d5f13e7585e8d3a79beb223f10192d901440c118fd0"},
        {"name":"std/src/rt.rs","bytes":7538,"sha256":"f435576c645fb30eaca560e819c2a113b556452d79c0303f49ffd4487018c01f"},
    ]}
EFFECTS={name:i+1 for i,name in enumerate(("CLOCK","DUPFD","REGISTER","THREAD","CANCEL","FCNTL",
    "MEMFD","WRITE","MODE","LSEEK","PID","PIPE","NULL","SOCKETPAIR","FORK","CLOSE","DUP2",
    "SETPGID","SIGPIPE","PDEATH","EXEC","SEND","EXIT","RECV","WAITPID","WAITID","KILL",
    "POLL","READ","RESERVE","APPEND","SLEEP","POST","DISCARD","UNREGISTER","REGFREEZE","REGSNAPSHOT","FORMAT","ABORT"))}
SPAWN_WRITE_PANIC=b"fatal runtime error: assertion failed: output.write(&bytes).is_ok(), aborting\n"
MESSAGES={
    1:"HIA helper limits exceed their private protocol bounds",
    2:"HIA helper deadline overflow",
    3:"HIA helper admission is closed",
    4:"HIA helper identity exhausted",
    5:"HIA helper cancelled",
    6:"HIA helper deadline expired",
    7:"HIA helper executable is not fully sealed",
    8:"failed to write whole buffer",
    9:"HIA helper stdout absent",
    10:"HIA helper stream exceeds its byte bound",
    11:"HIA helper child custody lost",
    12:"HIA helper child custody lost; refusing numeric signal",
    13:"; cleanup incomplete, original HIA helper owner retained",
    14:"HIA helper original-child custody was lost",
    15:"HIA helper cleanup is incomplete; original owners remain retained",
    16:"HIA helper owner ended without a confirmed result",
    17:"memory allocation failed because the memory allocator returned an error",
}

def literals(original,role):
    for ident,value in MESSAGES.items():
        if ident not in (8,17) and value not in original:
            raise ValueError("Original helper diagnostic differs: "+str(ident))
    if 'format!("/proc/self/fd/{}", image.as_raw_fd())' not in original:
        raise ValueError("Original exact descriptor path differs")
    lines=["def message(w:mutbuf,at:u64,ident:u64) -> u64:"]
    for ident,value in MESSAGES.items():
        raw=value.encode();lines += [f"    if ident=={ident}:"]
        for i in range(0,len(raw)//8*8,8):
            lines += [f"        put(w,at+{i},{int.from_bytes(raw[i:i+8],'little')})"]
        for i in range(len(raw)//8*8,len(raw)):
            lines += [f"        store(w,at+{i},{raw[i]})"]
        lines += [f"        return at+{len(raw)}"]
    lines += ["    return at","","def path_prefix(w:mutbuf,at:u64) -> u64:"]
    for i,value in enumerate(b"/proc/self/fd/"):
        lines += [f"    store(w,at+{i},{value})"]
    lines += ["    return at+14","","def spawn_write_panic(w:mutbuf,at:u64) -> u64:"]
    for i in range(0,len(SPAWN_WRITE_PANIC)//8*8,8):
        lines += [f"    put(w,at+{i},{int.from_bytes(SPAWN_WRITE_PANIC[i:i+8],'little')})"]
    for i in range(len(SPAWN_WRITE_PANIC)//8*8,len(SPAWN_WRITE_PANIC)):
        lines += [f"    store(w,at+{i},{SPAWN_WRITE_PANIC[i]})"]
    lines += [f"    return {len(SPAWN_WRITE_PANIC)}",""]
    return "\n".join(lines)

def derive(runtime,hepta):
    captured={name:(runtime/name).read_bytes() for name in REFERENCES}
    for name,raw in captured.items():
        if hashlib.sha256(raw).hexdigest()!=REFERENCES[name]:
            raise ValueError("Original helper source differs: "+name)
    support=ModuleType("helper_process_source_support")
    support_name="authoring/public_publication_v1/source_support.py"
    exec(compile(captured[support_name],str(runtime/support_name),"exec"),support.__dict__)
    api=support.tools(hepta)
    base=captured["native/canonical_path.hepta"]
    original=captured["src/mcp/hia_helper_process.rs"].decode()
    results={}
    common_path=HERE/"helper_process_common.pseudo";common=common_path.read_bytes()
    for role in ("registry","owner","shutdown","diagnostic"):
        path=HERE/("helper_process_"+role+".pseudo");pseudo=path.read_bytes()
        imports={"load":"f18","get":"f19","put":"f20"}
        if role=="owner":imports["decimal"]="f22"
        if role=="diagnostic":imports["errno_text"]="f23"
        constants={"INVALID":0xffffffff,"SHORT":0xfffffffe,"RESOURCE":0xfffffffc,"MAXIMUM":(1<<64)-1}
        if role=="registry":
            constants.update({name:support.WORD(value) for name,value in {
                "REQUEST":"PHGRQ001","RESPONSE":"PHGRR001","STATE":"PHGRW001","GROW":"PHGRG001"}.items()})
            extra=""
        else:
            constants.update(EFFECTS,ACK_AT=1024,RESULT_AT=1536,DIAG_AT=2304,READ_AT=4096,PATH_AT=768)
            constants.update({name:support.WORD(value) for name,value in {
                "REQUEST":"PHPRQ001","RESPONSE":"PHPRS001","STATE":"PHPRW001",
                "ACK":"PHPAK001","EFFECT":"PHPEF001","DONE":"PHPDN001",
                "DIAGNOSTIC_REQUEST":"PHERQ001",
                "SHUTDOWN_REQUEST":"PHSDQ001","SHUTDOWN_STATE":"PHSDW001"}.items()})
            if role=="diagnostic":extra="\n"+literals(original,role).split("def path_prefix",1)[0]
            else:
                extra="\n"+common.decode()
                if role=="owner":extra+="\ndef path_prefix"+literals(original,role).split("def path_prefix",1)[1]
        raw,aliases,proof=support.compile_new(api,base,imports,pseudo.decode()+extra,constants,
            "runtime_public_process_helper_process_"+role+"_v1")
        proof.update(schema="hepta.runtime.public-process.helper-process-author.v1",role=role,
            aliases=aliases,references=REFERENCES,authorities=AUTHORITIES,
            author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo),
            common=support.identity(common),
            original_tests=re.findall(r"#\[(?:tokio::)?test\]\n(?:async )?fn ([a-z_][a-z_0-9]*)\(",
                captured["src/mcp/hia_helper_process_tests.rs"].decode()),
            effects=EFFECTS if role in ("owner","shutdown") else {},
            absolute_deadline_before_clone=True,same_original_child=True,
            cancellation_requests_only=True,cleanup_seconds=3,tick_millis=20,
            private_worker_limit=None,public_route_qualified=False)
        results[role]=(raw,support.ENCODE(proof))
        if path.read_bytes()!=pseudo:raise ValueError("Helper author changed during construction")
    if any((runtime/name).read_bytes()!=raw for name,raw in captured.items()):
        raise ValueError("Original helper authority changed during construction")
    if common_path.read_bytes()!=common:raise ValueError("Helper shared source changed during construction")
    return results

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","output"):parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args();results=derive(args.runtime.resolve(strict=True),args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True)
    for role,(raw,proof) in results.items():
        prefix=args.output/("public_process_helper_process_"+role+"_v1")
        prefix.with_suffix(".hepta").write_bytes(raw)
        prefix.with_name(prefix.name+"_composition.json").write_bytes(proof)
        print(json.dumps(dict(role=role,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())),flush=True)
if __name__=="__main__":main()
