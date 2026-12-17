# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Attest exact commit, complete Git index, and every tracked source byte."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from source_byte_boundary import read_indexed_file

HEAD='c6e41dde28bf828823ee10dca7d09a13af836209'
TREE='b2f74989afa59b530c616415ab2c0ccdb759f019'


def need(ok,label):
    if not ok:raise RuntimeError(label)


def inspect(source):
    source=Path(source);need(source.is_absolute() and source.resolve(strict=True)==source,'real_fresh_source_root')
    def git(*args):
        env={k:os.environ[k] for k in ('HOME','USER','LOGNAME','LANG','PATH') if k in os.environ}
        env.update(GIT_CONFIG_GLOBAL='/dev/null',GIT_CONFIG_NOSYSTEM='1',GIT_NO_REPLACE_OBJECTS='1',GIT_OPTIONAL_LOCKS='0',GIT_TERMINAL_PROMPT='0')
        p=subprocess.run(['/usr/bin/git','-c','core.hooksPath=/dev/null',*args],cwd=source,env=env,
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20,check=False)
        need(p.returncode==0 and len(p.stdout)<=8388608 and len(p.stderr)<=65536,'bounded_passive_Git_read')
        return p.stdout
    need(git('rev-parse','HEAD').strip()==HEAD.encode() and git('rev-parse','HEAD^{tree}').strip()==TREE.encode(),'exact_public_commit_and_tree')
    need(git('rev-parse','--show-object-format').strip()==b'sha1','original_SHA1_repository')
    need(not (source/'.git/objects/info/alternates').exists() and not (source/'.git/info/grafts').exists(),'no_alternate_objects_or_grafts')
    entries={}
    for item in git('ls-tree','-r','--full-tree','-z','HEAD').split(b'\0'):
        if not item:continue
        meta,name=item.split(b'\t',1);mode,kind,digest=meta.split(b' ')
        need(kind==b'blob' and mode in (b'100644',b'100755') and name not in entries,'closed_regular_source_tree')
        entries[name]=(mode,digest)
    need(0<len(entries)<=30000,'bounded_complete_source_inventory')
    need(all(not item or item.startswith(b'H ') for item in git('ls-files','-v','-z').split(b'\0')),'ordinary_tracked_index_flags')
    seen=set();rows=[];total=0
    for item in git('ls-files','--stage','-z').split(b'\0'):
        if not item:continue
        meta,name=item.split(b'\t',1);mode,digest,stage=meta.split(b' ')
        need(stage==b'0' and entries.get(name)==(mode,digest) and name not in seen,'index_equals_committed_source_tree')
        raw,observed_mode=read_indexed_file(source,name)
        need(bool(observed_mode&0o111)==(mode==b'100755'),'committed_executable_mode')
        actual=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest().encode()
        need(actual==digest,'complete_tracked_source_bytes_equal_Git_blob')
        total+=len(raw);need(total<=1073741824,'bounded_complete_source_bytes')
        rows.append({'path':os.fsdecode(name),'mode':mode.decode(),'git_blob':digest.decode(),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()})
        seen.add(name)
    need(seen==set(entries),'complete_index_member_set')
    need(not git('ls-files','--others','--exclude-standard','-z'),'no_untracked_unignored_source_inputs')
    manifest=json.dumps(rows,sort_keys=True,separators=(',',':')).encode()
    return {'source_commit':HEAD,'source_tree':TREE,'files':len(rows),'bytes':total,'manifest_sha256':hashlib.sha256(manifest).hexdigest(),'tracked_files':rows}


if __name__=='__main__':
    need(len(sys.argv)==2,'one_fixed_source_root')
    print(json.dumps(inspect(Path(sys.argv[1])),sort_keys=True,separators=(',',':')))
