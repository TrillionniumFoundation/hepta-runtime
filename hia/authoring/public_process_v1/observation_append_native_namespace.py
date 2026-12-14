#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind the retained append graph without shadowing the original public graph.

Only assembler identifiers are renamed. Strings, comments, instructions,
numeric constants and directives remain byte-for-byte intact after inversion.
The native worker keeps its public private-capability ABI and redirects only
references to definitions in this exact complete retained append assembly.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re

APPEND={'bytes':52323,'sha256':'ba92b2bf0a014d32145b24e957f2fb0833ef02a3ffa1ddf27b81a968bedf3a22'}
WORKER={'bytes':25525,'sha256':'78c901907600c2119e72587981e3e2ef04a2edfc9be717cbbb84f231e64c1c32'}
PREFIX='observation_append_'
TOKEN=re.compile(r'[A-Za-z_.$][A-Za-z0-9_.$]*')
def identity(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

def identifiers(text,mapping):
    """Transform complete GNU assembler tokens outside strings and comments."""
    output=[];counts={};at=0
    while at<len(text):
        if text.startswith('/*',at):
            end=text.find('*/',at+2)
            if end<0:raise ValueError('Unterminated assembler comment')
            output.append(text[at:end+2]);at=end+2;continue
        if text[at]=='#' or text.startswith('//',at):
            end=text.find('\n',at)
            if end<0:end=len(text)
            output.append(text[at:end]);at=end;continue
        if text[at] in ('"',"'"):
            quote=text[at];end=at+1
            while end<len(text):
                if text[end]=='\\':end+=2;continue
                if text[end]==quote:break
                end+=1
            if end>=len(text):raise ValueError('Unterminated assembler string')
            output.append(text[at:end+1]);at=end+1;continue
        match=TOKEN.match(text,at)
        if match:
            old=match[0];new=mapping.get(old,old);output.append(new)
            if old in mapping:counts[old]=counts.get(old,0)+1
            at=match.end();continue
        output.append(text[at]);at+=1
    return ''.join(output),counts

def definitions(text):
    # Definitions are anchored to whole assembler statements. The exact fixed
    # input has no C preprocessor or quoted dynamic symbol definitions.
    labels=re.findall(r'^\s*([A-Za-z_.$][A-Za-z0-9_.$]*):',text,re.M)
    constants=re.findall(r'^\s*\.(?:equ|set)\s+([A-Za-z_.$][A-Za-z0-9_.$]*)\s*,',text,re.M)
    macros=re.findall(r'^\s*\.macro\s+([A-Za-z_.$][A-Za-z0-9_.$]*)\b',text,re.M)
    names=labels+constants+macros
    if len(names)!=len(set(names)):raise ValueError('Repeated complete append definition')
    if any(name.startswith(PREFIX) for name in names):raise ValueError('Input already namespaced')
    return sorted(names)

def derive(append,worker):
    if identity(append)!=APPEND or identity(worker)!=WORKER:
        raise ValueError('Complete admitted append or native worker source differs')
    old=append.decode('ascii');original_worker=worker.decode('ascii')
    names=definitions(old)
    if not {'jobs_audit_create','jobs_audit_destroy','jobs_audit_bind_observation_metadata_native'}<=set(names):
        raise ValueError('Complete retained append entry inventory differs')
    mapping={name:PREFIX+name for name in names}
    new,counts=identifiers(old,mapping)
    changed_worker,worker_counts=identifiers(original_worker,mapping)
    inverse={v:k for k,v in mapping.items()}
    if len(inverse)!=len(mapping):raise ValueError('Noninjective native namespace')
    if identifiers(new,inverse)[0]!=old or identifiers(changed_worker,inverse)[0]!=original_worker:
        raise ValueError('Whole native source inverse differs')
    if set(counts)!=set(mapping):raise ValueError('A complete append definition was not transformed')
    if not worker_counts or any(name not in mapping for name in worker_counts):
        raise ValueError('Native worker did not consume the retained append graph')
    result=new.encode('ascii');worker_result=changed_worker.encode('ascii')
    return result,worker_result,dict(schema='hepta.runtime.observation-append-native-namespace.v1',
        original_append=APPEND,original_worker=WORKER,append=identity(result),worker=identity(worker_result),
        symbols=mapping,append_identifier_counts=counts,worker_identifier_counts=worker_counts,
        whole_original_append_inverse_exact=True,whole_original_worker_inverse_exact=True,
        assembler_strings_and_comments_unchanged=True,original_hia_owners_unchanged=True,
        public_route_qualified=False)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('append','worker','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();a.output.mkdir()
    append,worker,proof=derive(a.append.read_bytes(),a.worker.read_bytes())
    (a.output/'append-namespaced.S').write_bytes(append)
    (a.output/'worker-namespaced.S').write_bytes(worker)
    (a.output/'PROJECTION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
    print(json.dumps({key:proof[key] for key in ('append','worker','public_route_qualified')}))
if __name__=='__main__':main()
