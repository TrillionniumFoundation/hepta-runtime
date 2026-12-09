#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Extend the exact accepted-spawn owner with an original post-fork wait proof."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import types

PRIOR = dict(bytes=16640, sha256="54f32b98b35f53a0c460ef3dd54df2e0b5d84aae49e1b0e42e69d281b2799728")
SUPPORT = "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
IMPORT = "1b4d6de0115336311904226c2ed77f8579aaa1bb5515fa904050d42988a8d912"
CHANGES = [
    ("    if length(s)!=143104 or read64(s,0)!=REQUEST:\n", "    if length(s)!=143264 or read64(s,0)!=REQUEST:\n"),
    ("    copy_range(w,s,128,0,143104)\n", "    copy_range(w,s,128,0,143264)\n"),
    ("    put(w,48,143104)\n", "    put(w,48,143264)\n"),
    ("get(w,48)!=143104", "get(w,48)!=143264"),
    ("    i=0\n    while i<143104:\n", "    i=0\n    while i<143264:\n"),
    ("    put(o,224,143104)\n", "    put(o,224,143264)\n"),
    ("    if read64(s,m+184)!=0 or read64(s,e+376)==0:\n",
     "    if read64(s,c+24)!=1 or read64(s,57536)!=0 or read64(s,e+376)==0:\n"
     "        i=143104\n        while i<143264:\n            if byte(s,i)!=0:\n                return 0\n            i=i+1\n"
     "    if read64(s,m+184)!=0 or read64(s,e+376)==0:\n"),
    ("        if read64(s,e+376)!=0:\n            return accepted_spawn_failure_proof(s)\n",
     "        if read64(s,e+376)!=0:\n            if read64(s,c+24)==1:\n                return postfork_spawn_failure_proof(s)\n"
     "            return accepted_spawn_failure_proof(s)\n"),
]

PARTITION_PRIOR = {'bytes': 21076, 'sha256': '5835fcc31adbf8f20f6e9f33e7baa20962b4313cce660656754f828b2f60b338'}
PARTITION_CHANGES = [('    if read64(s,c+24)!=1 or read64(s,57536)!=0 or read64(s,e+376)==0:\n        i=143104\n        while i<143264:\n            if byte(s,i)!=0:\n                return 0\n            i=i+1\n', '    if postfork_tail_proof(s)==0:\n        return 0\n'), ('        if read64(s,e+376)!=0:\n            if read64(s,c+24)==1:\n                return postfork_spawn_failure_proof(s)\n            return accepted_spawn_failure_proof(s)\n', '        if read64(s,e+376)!=0:\n            return admitted_spawn_failure_proof(s)\n'), ('def postfork_spawn_failure_proof(s:readbuf) -> u64:\n    m=140672\n    t=141184\n    p=141440\n    e=141952\n    c=142464\n    v=142560\n    h=142720\n    a=142848\n    f=143040\n    if read64(s,m+184)!=0 or read64(s,m+152)!=0 or read64(s,m+160)!=0 or read64(s,m+192)!=0 or read64(s,m+200)!=0:\n        return 0\n    if read64(s,m+232)!=4 or read64(s,m+312)!=0 or read64(s,m+392)!=0 or read64(s,m+432)!=0:\n        return 0\n    error=read64(s,m+240)\n    if error==0 or error>4095:\n        return 0\n    ticket=read64(s,e+376)\n    if ticket==0 or ticket>read64(s,p+240) or read64(s,e+352)!=ticket:\n        return 0\n    if read64(s,e+72)!=3 or read64(s,e+80)!=read64(s,m+8) or read64(s,e+88)+1!=read64(s,m+24):\n        return 0\n    if read64(s,e+96)!=0 or read64(s,e+104)!=64 or read64(s,e+264)!=2 or read64(s,e+272)!=2:\n        return 0\n    if read64(s,e+296)!=0 or read64(s,e+360)!=2 or read64(s,e+368)!=0:\n        return 0\n    i=0\n    while i<256:\n        if byte(s,t+i)!=0:\n            return 0\n        i=i+1\n    x=143104\n    original=x+64\n    if read64(s,x)!=POSTFORK_WAIT or read64(s,x+8)!=1 or read64(s,x+24)!=96:\n        return 0\n    if read64(s,x+32)!=ticket or read64(s,x+40)!=read64(s,40):\n        return 0\n    if read64(s,x+48)!=read64(s,32) or read64(s,x+56)!=read64(s,e+8):\n        return 0\n    pid=read64(s,original)\n    if pid==0 or pid>2147483647 or read64(s,x+16)!=pid:\n        return 0\n    if read64(s,original+8)!=read64(s,e+8)+250128 or read64(s,original+16)!=read64(s,m+48):\n        return 0\n    if read64(s,original+24)!=1 or read64(s,original+32)!=0 or read64(s,original+40)!=pid:\n        return 0\n    stderr=read64(s,original+48)\n    pidfd=read64(s,original+56)\n    if stderr>2147483647 or pidfd==stderr:\n        return 0\n    if pidfd!=MAXIMUM and pidfd>2147483647:\n        return 0\n    if read64(s,original+64)!=32512 or read64(s,original+72)!=error:\n        return 0\n    if read64(s,original+80)!=0 or read64(s,original+88)!=0:\n        return 0\n    i=0\n    while i<96:\n        expected=read64(s,original+i)\n        if i==0 or i==8 or i==40:\n            expected=0\n        if i==48 or i==56:\n            expected=MAXIMUM\n        if read64(s,c+i)!=expected:\n            return 0\n        i=i+8\n    if read64(s,v)!=SPAWN_RESULT or read64(s,v+8)!=1 or read64(s,v+16)!=0 or read64(s,v+24)!=0:\n        return 0\n    if read64(s,v+32)!=MAXIMUM or read64(s,v+40)!=MAXIMUM or read64(s,v+48)!=error or read64(s,v+56)!=0:\n        return 0\n    if read64(s,h)!=SPAWN_ACCEPTANCE or read64(s,h+8)!=1:\n        return 0\n    if read64(s,h+16)!=read64(s,40) or read64(s,h+24)!=read64(s,32) or read64(s,h+32)!=read64(s,e+8):\n        return 0\n    if read64(s,h+40)!=ticket or read64(s,h+48)!=read64(s,e+88) or read64(s,h+56)!=192:\n        return 0\n    if read64(s,h+64)!=WAIT or read64(s,h+72)!=read64(s,e+360) or read64(s,h+120)!=0:\n        return 0\n    if read64(s,h+80)!=read64(s,m+8) or read64(s,h+88)!=read64(s,m+40):\n        return 0\n    if read64(s,h+96)!=read64(s,m+48) or read64(s,h+104)!=read64(s,m+56) or read64(s,h+112)!=read64(s,m+64):\n        return 0\n    if read64(s,a)!=MASTER_ACK or read64(s,a+8)!=read64(s,m+8) or read64(s,a+16)!=read64(s,h+48):\n        return 0\n    if read64(s,a+24)!=3 or read64(s,a+32)!=0 or read64(s,a+40)!=64:\n        return 0\n    if read64(s,a+56)>=1000000000 or read64(s,a+48)>read64(s,m+88):\n        return 0\n    if read64(s,a+48)==read64(s,m+88) and read64(s,a+56)>read64(s,m+96):\n        return 0\n    flags=read64(s,a+64)\n    if flags>3 or (flags|read64(s,p+232))!=read64(s,p+232):\n        return 0\n    if ((flags&1)|read64(s,m+104))!=read64(s,m+104) or (((flags>>1)&1)|read64(s,m+112))!=read64(s,m+112):\n        return 0\n    i=72\n    while i<128:\n        if read64(s,a+i)!=0:\n            return 0\n        i=i+8\n    i=0\n    while i<64:\n        if byte(s,a+128+i)!=byte(s,v+i):\n            return 0\n        i=i+1\n    if read64(s,f)!=MASTER_EFFECT or read64(s,f+8)!=3 or read64(s,f+16)!=read64(s,a+16):\n        return 0\n    if read64(s,f+24)<68 or read64(s,f+24)>73728 or read64(s,f+32)!=read64(s,m+48):\n        return 0\n    if read64(s,f+40)!=28 or read64(s,f+48)!=read64(s,m+8) or read64(s,f+56)!=0:\n        return 0\n    return 1\n', 'def postfork_spawn_failure_proof(s:readbuf) -> u64:\n    m=140672\n    t=141184\n    p=141440\n    e=141952\n    c=142464\n    v=142560\n    h=142720\n    a=142848\n    f=143040\n    if read64(s,m+184)!=0 or read64(s,m+152)!=0 or read64(s,m+160)!=0 or read64(s,m+192)!=0 or read64(s,m+200)!=0:\n        return 0\n    if read64(s,m+232)!=4 or read64(s,m+312)!=0 or read64(s,m+392)!=0 or read64(s,m+432)!=0:\n        return 0\n    error=read64(s,m+240)\n    if error==0 or error>4095:\n        return 0\n    ticket=read64(s,e+376)\n    if ticket==0 or ticket>read64(s,p+240) or read64(s,e+352)!=ticket:\n        return 0\n    if read64(s,e+72)!=3 or read64(s,e+80)!=read64(s,m+8) or read64(s,e+88)+1!=read64(s,m+24):\n        return 0\n    if read64(s,e+96)!=0 or read64(s,e+104)!=64 or read64(s,e+264)!=2 or read64(s,e+272)!=2:\n        return 0\n    if read64(s,e+296)!=0 or read64(s,e+360)!=2 or read64(s,e+368)!=0:\n        return 0\n    i=0\n    while i<256:\n        if byte(s,t+i)!=0:\n            return 0\n        i=i+1\n    x=143104\n    original=x+64\n    if read64(s,x)!=POSTFORK_WAIT or read64(s,x+8)!=1 or read64(s,x+24)!=96:\n        return 0\n    if read64(s,x+32)!=ticket or read64(s,x+40)!=read64(s,40):\n        return 0\n    if read64(s,x+48)!=read64(s,32) or read64(s,x+56)!=read64(s,e+8):\n        return 0\n    pid=read64(s,original)\n    if pid==0 or pid>2147483647 or read64(s,x+16)!=pid:\n        return 0\n    if read64(s,original+8)!=read64(s,e+8)+250128 or read64(s,original+16)!=read64(s,m+48):\n        return 0\n    if read64(s,original+24)!=1 or read64(s,original+32)!=0 or read64(s,original+40)!=pid:\n        return 0\n    stderr=read64(s,original+48)\n    pidfd=read64(s,original+56)\n    if stderr>2147483647 or pidfd==stderr:\n        return 0\n    if pidfd!=MAXIMUM and pidfd>2147483647:\n        return 0\n    if read64(s,original+64)!=32512 or read64(s,original+72)!=error:\n        return 0\n    if read64(s,original+80)!=0 or read64(s,original+88)!=0:\n        return 0\n    i=0\n    while i<96:\n        expected=read64(s,original+i)\n        if i==0 or i==8 or i==40:\n            expected=0\n        if i==48 or i==56:\n            expected=MAXIMUM\n        if read64(s,c+i)!=expected:\n            return 0\n        i=i+8\n    return postfork_spawn_failure_finish(s,error,ticket)\n\ndef postfork_spawn_failure_finish(s:readbuf,error:u64,ticket:u64) -> u64:\n    m=140672\n    t=141184\n    p=141440\n    e=141952\n    c=142464\n    v=142560\n    h=142720\n    a=142848\n    f=143040\n    if read64(s,v)!=SPAWN_RESULT or read64(s,v+8)!=1 or read64(s,v+16)!=0 or read64(s,v+24)!=0:\n        return 0\n    if read64(s,v+32)!=MAXIMUM or read64(s,v+40)!=MAXIMUM or read64(s,v+48)!=error or read64(s,v+56)!=0:\n        return 0\n    if read64(s,h)!=SPAWN_ACCEPTANCE or read64(s,h+8)!=1:\n        return 0\n    if read64(s,h+16)!=read64(s,40) or read64(s,h+24)!=read64(s,32) or read64(s,h+32)!=read64(s,e+8):\n        return 0\n    if read64(s,h+40)!=ticket or read64(s,h+48)!=read64(s,e+88) or read64(s,h+56)!=192:\n        return 0\n    if read64(s,h+64)!=WAIT or read64(s,h+72)!=read64(s,e+360) or read64(s,h+120)!=0:\n        return 0\n    if read64(s,h+80)!=read64(s,m+8) or read64(s,h+88)!=read64(s,m+40):\n        return 0\n    if read64(s,h+96)!=read64(s,m+48) or read64(s,h+104)!=read64(s,m+56) or read64(s,h+112)!=read64(s,m+64):\n        return 0\n    if read64(s,a)!=MASTER_ACK or read64(s,a+8)!=read64(s,m+8) or read64(s,a+16)!=read64(s,h+48):\n        return 0\n    if read64(s,a+24)!=3 or read64(s,a+32)!=0 or read64(s,a+40)!=64:\n        return 0\n    if read64(s,a+56)>=1000000000 or read64(s,a+48)>read64(s,m+88):\n        return 0\n    if read64(s,a+48)==read64(s,m+88) and read64(s,a+56)>read64(s,m+96):\n        return 0\n    flags=read64(s,a+64)\n    if flags>3 or (flags|read64(s,p+232))!=read64(s,p+232):\n        return 0\n    if ((flags&1)|read64(s,m+104))!=read64(s,m+104) or (((flags>>1)&1)|read64(s,m+112))!=read64(s,m+112):\n        return 0\n    i=72\n    while i<128:\n        if read64(s,a+i)!=0:\n            return 0\n        i=i+8\n    i=0\n    while i<64:\n        if byte(s,a+128+i)!=byte(s,v+i):\n            return 0\n        i=i+1\n    if read64(s,f)!=MASTER_EFFECT or read64(s,f+8)!=3 or read64(s,f+16)!=read64(s,a+16):\n        return 0\n    if read64(s,f+24)<68 or read64(s,f+24)>73728 or read64(s,f+32)!=read64(s,m+48):\n        return 0\n    if read64(s,f+40)!=28 or read64(s,f+48)!=read64(s,m+8) or read64(s,f+56)!=0:\n        return 0\n    return 1\n\ndef postfork_tail_proof(s:readbuf) -> u64:\n    c=142464\n    e=141952\n    if read64(s,c+24)!=1 or read64(s,57536)!=0 or read64(s,e+376)==0:\n        i=143104\n        while i<143264:\n            if byte(s,i)!=0:\n                return 0\n            i=i+1\n    return 1\n\ndef admitted_spawn_failure_proof(s:readbuf) -> u64:\n    c=142464\n    if read64(s,c+24)==1:\n        return postfork_spawn_failure_proof(s)\n    return accepted_spawn_failure_proof(s)\n')]
NATIVE_VALUE_LIMIT = 2048


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())



def partition_predecessor(raw):
    text = raw.decode()
    inverse = text
    for before, after in reversed(PARTITION_CHANGES):
        assert before != after and inverse.count(after) == 1
        inverse = inverse.replace(after, before, 1)
    previous = inverse.encode()
    assert pin(previous) == PARTITION_PRIOR
    forward = inverse
    for before, after in PARTITION_CHANGES:
        assert forward.count(before) == 1 and after not in forward
        forward = forward.replace(before, after, 1)
    assert forward.encode() == raw
    return previous, dict(original=PARTITION_PRIOR, current=pin(raw),
        changes=[dict(before=a, after=b, count=1) for a, b in PARTITION_CHANGES],
        complete_previous_postfork_inverse_exact=True, read_only_helper_partition=True,
        original_input_domain_unchanged=True, original_guard_order_unchanged=True)

def value_capacity(document):
    counts = {}
    for function in document['functions']:
        names = {p['name'] for p in function['params']}
        for block in function['blocks']:
            names.update(p['name'] for p in block['params'])
            for op in block['ops']:
                names.update(p['name'] for p in op['out'])
        assert function['name'] not in counts
        assert len(names) <= NATIVE_VALUE_LIMIT, ('original compiler SSA capacity', function['name'], len(names))
        counts[function['name']] = len(names)
    return counts

def relation(folder):
    original = (folder / "spawn_error_custody.pseudo").read_bytes()
    assert pin(original) == PRIOR
    actual = (folder / "postfork_custody.pseudo").read_bytes()
    previous, partition = partition_predecessor(actual)
    text = original.decode()
    records = []
    for before, after in CHANGES:
        assert before != after and text.count(before) == 1 and after not in text, before
        text = text.replace(before, after, 1)
        records.append(dict(before=before, after=after, count=1))
    assert previous.decode().startswith(text + "\ndef postfork_spawn_failure_proof(")
    extra = previous.decode()[len(text):]
    nodes = ast.parse(extra).body
    assert len(nodes) == 1 and isinstance(nodes[0], ast.FunctionDef)
    assert nodes[0].name == "postfork_spawn_failure_proof"
    inverse = text
    for before, after in reversed(CHANGES):
        assert inverse.count(after) == 1
        inverse = inverse.replace(after, before, 1)
    assert inverse.encode() == original
    old = next(n for n in ast.parse(original).body if isinstance(n, ast.FunctionDef)
               and n.name == "accepted_spawn_failure_proof")
    kept = next(n for n in ast.parse(actual).body if isinstance(n, ast.FunctionDef)
                and n.name == "accepted_spawn_failure_proof")
    assert ast.dump(old, include_attributes=False) == ast.dump(kept, include_attributes=False)
    return actual, dict(original=PRIOR, changes=records, helper=pin(extra.encode()),
                       derived=pin(actual), complete_prior_inverse_exact=True,
                       original_pre_fork_proof_body_unchanged=True, partition=partition)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    folder = root / "authoring/ssh_master_lifecycle"
    args.output = args.output.absolute()
    args.output.mkdir(parents=True, exist_ok=False)
    source = (root / "native/ssh_capture_future.hepta").read_bytes()
    assert pin(source)["sha256"] == IMPORT
    support_raw = (root / "authoring/public_publication_v1/source_support.py").read_bytes()
    assert pin(support_raw)["sha256"] == SUPPORT
    support = types.ModuleType("postfork_source_support")
    exec(compile(support_raw, "source_support.py", "exec", dont_inherit=True), support.__dict__)
    pseudo, source_relation = relation(folder)
    constants = dict(SHORT=0xFFFFFFFE, INVALID=0xFFFFFFFF, MAXIMUM=0xFFFFFFFFFFFFFFFF,
                     WAIT=0xFFFFFFDF)
    magic = dict(REQUEST="HRCUQ001", RESULT="HRCUR001", STATE="HRCU0001", ROOT_NATIVE="HSRA0001",
                 ROOT_TRANSFERRED="HRACT001", ROOT_STATE="HSMR0001", ROOT_RESULT="HSMRR001",
                 PARENT_RESULT="HSMOR001", SPAWN_RESULT="HSMPS001", SPAWN_ACCEPTANCE="HSPFA001",
                 MASTER_ACK="HSMOA001", MASTER_EFFECT="HSMOE001", POSTFORK_WAIT="HSPFW001")
    constants.update({key: int.from_bytes(value.encode(), "little") for key, value in magic.items()})
    api = support.tools(args.hepta)
    raw, aliases, proof = support.compile_new(api, source,
        dict(read64="f4", get="f5", put="f6"), pseudo.decode(), constants, "runtime_postfork_spawn_custody")
    value_counts = value_capacity(api[3](raw).as_dict())
    proof.update(schema="hepta.runtime.postfork-spawn-custody-author.v1", aliases=aliases,
        native_value_limit=NATIVE_VALUE_LIMIT, actual_function_value_counts=value_counts,
        constants=constants, author=pin(Path(__file__).read_bytes()), pseudo=pin(pseudo),
        source_relation=source_relation, source_support=pin(support_raw), input_bytes=143264,
        workspace_bytes=147456, output_bytes=256, accepted_parent_witness_bytes=384,
        actual_postfork_wait_witness_bytes=160, complete_original_child_record_bytes=96,
        original_pre_fork_and_live_child_domains_preserved=True,
        original_pid_wait_return_and_complete_child_bound=True,
        no_signal_or_reap_policy_added=True, runtime_python_required=False, runtime_c_required=False,
        runtime_rust_required=False, actual_native_qualified=False,
        post_fork_exec_failure_qualified=False, public_hub_integrated=False, production_activated=False)
    (args.output / "postfork_custody.hepta").write_bytes(raw)
    (args.output / "postfork_custody_composition.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")}), flush=True)


if __name__ == "__main__":
    os.umask(0o022)
    main()
