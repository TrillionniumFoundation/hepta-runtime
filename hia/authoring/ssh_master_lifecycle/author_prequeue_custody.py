#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive custody for an original root whose SSH child was never admitted."""
import ast,hashlib,json,types
from pathlib import Path
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
AUTHOR=dict(bytes=2726,sha256="d4d7a397c9427e017d339efcf8279852c95733ed214ed351a9673d18998d1900")
PSEUDO=dict(bytes=5594,sha256="8e7d108c2bd6d4f87ff4c955620378cafc3cfbf81b12277a397b3a99928b172e")
BEFORE="    if read64(s,57520)!=read64(s,432) or read64(s,57536)==0:\n        return 0\n    if read64(s,57544)!=1 or read64(s,57552)!=1 or read64(s,57560)!=2:\n        return 0\n"
AFTER="    if read64(s,57520)!=read64(s,432) or read64(s,57560)!=2:\n        return 0\n    pid=read64(s,57536)\n    child=read64(s,57528)\n    if pid==0:\n        if child!=0 or read64(s,57544)!=0 or read64(s,57552)!=0:\n            return 0\n    else:\n        if pid>2147483647 or child==0 or read64(s,57544)!=1 or read64(s,57552)!=1:\n            return 0\n"
def relation(folder):
    folder=Path(folder);old=(folder/"root_custody.pseudo").read_bytes();assert pin(old)==PSEUDO
    actual=(folder/"prequeue_custody.pseudo").read_bytes()
    text=old.decode();pseudo_changes=[]
    def edit(before,after):
        nonlocal text
        count=text.count(before);assert count>0 and before!=after and after not in text
        text=text.replace(before,after);pseudo_changes.append(dict(before=before,after=after,count=count))
    edit(BEFORE,AFTER)
    edit("140672","142720")
    edit("    return 1\n\ndef accept(s:readbuf,o:mutbuf,w:mutbuf) -> u32:",
         "    if prequeue_custody_physical(s,moved)==0:\n        return 0\n    return 1\n\ndef accept(s:readbuf,o:mutbuf,w:mutbuf) -> u32:")
    edit("        change=choose((i>=8 and i<16) or (i>=128 and i<136) or (i>=296 and i<312),1,0)\n",
         "        change=choose((i>=8 and i<16) or (i>=128 and i<136) or (i>=296 and i<312),1,0)\n"
         "        physical_change=choose((i>=141528 and i<141536) or (i>=141648 and i<141664) or (i>=141672 and i<141680) or (i>=141864 and i<141872) or (i>=141928 and i<141944),1,0)\n"
         "        change=change|physical_change\n")
    edit("    i=0\n    while i<142720:\n",
         "    if (read64(s,141528)|get(w,141656))!=read64(s,141528):\n        return INVALID\n"
         "    if (read64(s,141672)|get(w,141800))!=read64(s,141672):\n        return INVALID\n"
         "    i=0\n    while i<142720:\n")
    assert actual.decode().startswith(text+"\ndef prequeue_custody_physical(")
    extra=actual.decode()[len(text):]
    tree=ast.parse(extra)
    assert all(isinstance(n,ast.FunctionDef) for n in tree.body)
    assert [n.name for n in tree.body]==["prequeue_custody_physical","prequeue_unspawned_proof"]
    inverse=text
    for row in reversed(pseudo_changes):
        assert inverse.count(row["after"])==row["count"]
        inverse=inverse.replace(row["after"],row["before"])
    assert inverse.encode()==old
    raw=(folder/"author_custody.py").read_bytes();assert pin(raw)==AUTHOR
    text=raw.decode();changes=[]
    pairs=[('with_name("root_custody.pseudo")','with_name("prequeue_custody.pseudo")'),
        ('"runtime_root_custody"','"runtime_prequeue_custody"'),
        ('schema="hepta.runtime.root-custody-author.v1",aliases=aliases,',
         'schema="hepta.runtime.prequeue-custody-author.v1",source_relation=PREQUEUE_RELATION,aliases=aliases,'),
        ('input_bytes=140672','input_bytes=142720'),
        ('a.output/"root_custody.hepta"','a.output/"prequeue_custody.hepta"'),
        ('a.output/"root_custody_composition.json"','a.output/"prequeue_custody_composition.json"')]
    for before,after in pairs:
        assert text.count(before)==1 and after not in text
        text=text.replace(before,after,1);changes.append(dict(before=before,after=after,count=1))
    inverse=text
    for row in reversed(changes):inverse=inverse.replace(row["after"],row["before"],1)
    assert inverse.encode()==raw
    return text,dict(schema="hepta.runtime.prequeue-custody-full-source-relation.v2",
        original_author=AUTHOR,original_pseudo=PSEUDO,pseudo_changes=pseudo_changes,pseudo_helpers=pin(extra.encode()),
        pseudo=pin(actual),author_changes=changes,derived_author=pin(text.encode()),
        complete_original_author_and_pseudo_inverse_exact=True,
        old_reaped_released_child_conditions_retained=True,
        never_spawned_child_requires_actual_hia_cancellation_receipt=True,
        original_master_scalar_work_and_physical_parent_worker_effect_headers_captured=True,
        original_child_and_spawn_receipt_bytes_captured=True,
        gate_parity_and_last_ticket_and_all_accepted_delivered_counters_agree=True,
        spawn_admitted_ticket_must_be_zero=True,
        original_cleanup_attempt_and_root_error_requirements_unchanged=True,
        input_bytes=142720,workspace_bytes=147456,original_complete_root_bytes=57344,
        actual_native_qualified=False,public_hub_integrated=False,production_activated=False)
if __name__=="__main__":
    text,proof=relation(Path(__file__).parent)
    m=types.ModuleType("whole_inverse_original_custody_author");m.__file__=__file__;m.PREQUEUE_RELATION=proof
    exec(compile(text,"derived_original_custody_author.py","exec",dont_inherit=True),m.__dict__)
    m.os.umask(0o022);m.main()
