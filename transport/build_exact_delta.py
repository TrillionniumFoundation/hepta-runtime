# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build exact Git objects; the original receiver still reads every source byte.

The actual complete CI inventory is an independent expected receiver binding.
This transport does not claim a complete local or Mac working-tree FD readback.
"""
from pathlib import Path, PurePosixPath
import datetime
import hashlib
import importlib.util
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import time
import traceback

ROOT=Path(__file__).resolve().parent
NATIVE_REPO=ROOT.parent.parent/'receiver-base'
BASE_SOURCE=ROOT/'source'
BASE_MANIFEST=ROOT/'base-manifest.json'
CURRENT_SOURCE=ROOT/'source'
CURRENT_MANIFEST=ROOT/'current-manifest.json'
HELPER=ROOT/'export_hia_exact_source.py'
NATIVE='24ddfd69abe1e7376a5790c1946f90f78ff4e549'
NATIVE_TREE='2f5544efbba685878c01031ba7224161bbee4e62'
BASE='24ddfd69abe1e7376a5790c1946f90f78ff4e549'
BASE_TREE='2f5544efbba685878c01031ba7224161bbee4e62'
HEAD='564ed860ddb3cd8561ce3255b3bc26050bbf7a12'
TREE='0990e794f31d498b961ec57f283923fbbed9caf1'
REPOSITORY=ROOT/'objects.git'
EXPECTED_FILES=29896
EXPECTED_BYTES=1185951116
EXPECTED_INVENTORY='0cb4eba98d74c0434ef51e9a4daeb74be2e89fc0b0981f01d58530ace9e230ef'


def need(ok,message):
    if not ok:raise ValueError(message)


def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def oid(kind,raw):
    return hashlib.sha1(kind.encode()+b' '+str(len(raw)).encode()+b'\0'+raw).hexdigest()


def encoded(value):
    return (json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()


def identity(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)


def held(path,maximum=4<<20):
    # All inputs are named immutable files within the two owned, reviewed source
    # packages or fixed Git API metadata snapshots. Leaf aliases are refused.
    before=path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size<=maximum,'nonordinary bounded input: '+str(path))
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        need(identity(os.fstat(stream.fileno()))==identity(before),'input changed before read')
        raw=stream.read(maximum+1)
        need(len(raw)==before.st_size and identity(os.fstat(stream.fileno()))==identity(before),'input changed during read')
    need(identity(path.lstat())==identity(before),'input path changed after read')
    return raw,stat.S_IMODE(before.st_mode)


def commit_bytes(value,expected):
    # The public API normalizes author/committer dates to UTC. Both actual
    # unsigned commits encode -0500. This exact header is accepted only when
    # the complete raw commit hashes to its independently fetched public SHA.
    need(value['sha']==expected and value['verification']['signature'] is None,'unexpected actual Git commit schema')
    lines=['tree '+value['tree']['sha']]+['parent '+row['sha'] for row in value['parents']]
    for key in ['author','committer']:
        row=value[key]
        need(all(c not in row['name']+row['email'] for c in '\r\n<>'),'invalid Git identity header')
        date=datetime.datetime.fromisoformat(row['date'].replace('Z','+00:00'))
        need(date.utcoffset()==datetime.timedelta(0),'Git API identity timestamp is not UTC')
        lines.append(key+' '+row['name']+' <'+row['email']+'> '+str(int(date.timestamp()))+' -0500')
    prefix=('\n'.join(lines)+'\n\n').encode()
    variants=[prefix+value['message'].encode(),prefix+value['message'].encode()+b'\n']
    matched=[raw for raw in variants if oid('commit',raw)==expected]
    need(len(matched)==1,'complete actual Git commit does not reconstruct to its public object name')
    return matched[0]


def safe_name(name):
    need(isinstance(name,str) and not PurePosixPath(name).is_absolute()
         and all(p not in ('','.','..') for p in name.split('/'))
         and '\\' not in name and '\0' not in name,'invalid tracked source path')


def tree_graph(paths):
    root={}
    for name,row in sorted(paths.items()):
        safe_name(name);current=root;parts=name.split('/')
        for part in parts[:-1]:
            child=current.setdefault(part,{})
            need(isinstance(child,dict),'file and directory collide')
            current=child
        need(parts[-1] not in current,'duplicate tracked path')
        need(row['mode'] in (0o644,0o755),'nonordinary tracked mode')
        current[parts[-1]]=(row['mode'],row['git_blob'])
    bodies={}
    def walk(directory):
        rows=[]
        for name,value in directory.items():
            if isinstance(value,dict):mode,kind,sha='40000','tree',walk(value)
            else:mode,kind,sha=format(0o100000|value[0],'o'),'blob',value[1]
            rows.append((name.encode()+(b'/' if kind=='tree' else b''),mode,name,sha))
        raw=b''.join((mode+' '+name).encode()+b'\0'+bytes.fromhex(sha) for _,mode,name,sha in sorted(rows))
        name=oid('tree',raw)
        need(name not in bodies or bodies[name]==raw,'tree object collision')
        bodies[name]=raw
        return name
    return walk(root),bodies


def main():
    os.umask(0o077)
    start=time.monotonic();deadline=start+180
    report={'schema':'hepta.runtime.api-bound-git-delta-transport.v1','status':'HOLD',
            'source_head':HEAD,'source_tree':TREE,'base_head':BASE,'base_tree':BASE_TREE,
            'original_transport_budget_seconds':180,'whole_local_source_fd_readback':False,
            'whole_mac_source_fd_readback':False,'whole_runtime_qualified':False,'production_activated':False}
    inputs={}
    def remaining():
        seconds=deadline-time.monotonic()
        if seconds<=0:raise TimeoutError('original 180-second delta transport deadline exhausted')
        return seconds
    def read_input(path,expected=None):
        remaining();raw,mode=held(path);row={**pin(raw),'git_blob':oid('blob',raw),'mode':mode}
        if expected is not None:need(row==expected,'complete frozen source input differs: '+str(path))
        inputs[str(path)]=row;remaining();return raw
    def durable(path,raw):
        temporary=path.with_name(path.name+'.new')
        with temporary.open('xb') as out:out.write(raw);out.flush();os.fsync(out.fileno())
        temporary.replace(path)
        fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    def save():
        report['seconds']=time.monotonic()-start
        raw=json.dumps(report,sort_keys=True,indent=2).encode()+b'\n'
        durable(ROOT/'report.json',raw)
        return raw
    try:
        need(not REPOSITORY.exists() and not (ROOT/'changed.objects.pack').exists(),'transport output already exists')
        helper=read_input(HELPER)
        need(pin(helper)=={'bytes':14492,'sha256':'2442f9cf2276cceabaf9c0c077257e29cef7220feb19b8b97f2b66a0410a1943'},'original exporter helper changed')
        spec=importlib.util.spec_from_file_location('unchanged_exact_source_exporter',HELPER)
        reader=importlib.util.module_from_spec(spec)
        exec(compile(helper,str(HELPER),'exec'),reader.__dict__)
        reader.ENV={**reader.ENV,'GIT_NO_LAZY_FETCH':'1','GIT_OPTIONAL_LOCKS':'0',
                    'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_CONFIG_SYSTEM':'/dev/null'}
        original_git=reader.git
        def git(where,*arguments,stdin=None,timeout=60):
            result=original_git(where,*arguments,stdin=stdin,timeout=min(timeout,remaining()))
            remaining();return result
        reader.git=git
        base_commit=json.loads(read_input(ROOT/'base_commit.json'))
        head_commit=json.loads(read_input(ROOT/'head_commit.json'))
        base_compare=json.loads(read_input(ROOT/'base_compare.json'))
        head_compare=json.loads(read_input(ROOT/'head_compare.json'))
        ci=json.loads(read_input(ROOT/'actual-ci-source.json'))
        need(base_commit['tree']['sha']==BASE_TREE and head_commit['tree']['sha']==TREE,'Git API tree identity differs')
        need([p['sha'] for p in head_commit['parents']]==['609417c61240343eea39b2a96f82eb2a77113962','15878b433087e2a5163dd56d5508c1c135e060a8'],'ordered final parents differ')
        need(ci['runtime']=={'bytes':EXPECTED_BYTES,'commit':HEAD,'files':EXPECTED_FILES,
              'full_gitblob_sha256_mode_readback':True,'inventory_sha256':EXPECTED_INVENTORY,'tree':TREE},'actual complete CI binding differs')
        need(base_compare['merge_base']==head_compare['merge_base']==NATIVE
             and len(base_compare['files'])==0 and len(head_compare['files'])==13,'actual complete Git compare scopes differ')
        baseline_manifest=json.loads(read_input(BASE_MANIFEST))['control_source_inventory']
        current_manifest=json.loads(read_input(CURRENT_MANIFEST))['control_source_inventory']
        native={}
        native_wire=git(NATIVE_REPO,'ls-tree','-r','-z',NATIVE)
        for record in native_wire.split(b'\0'):
            if not record:continue
            meta,name=record.split(b'\t',1);mode,kind,name_oid=meta.decode().split();name=name.decode()
            safe_name(name);need(kind=='blob' and mode in ('100644','100755'),'native tree has unsupported kind or mode')
            need(name not in native,'duplicate native path')
            native[name]={'mode':int(mode,8)&0o777,'git_blob':name_oid}
        need(len(native)==29895,'actual native tree file count differs')
        native_root,_=tree_graph(native)
        need(native_root==NATIVE_TREE and git(NATIVE_REPO,'rev-parse',NATIVE+'^{tree}').decode().strip()==NATIVE_TREE,'complete native Git tree differs')
        raw_objects={}
        def selected_paths(comparison,source,manifest):
            result=dict(native)
            for row in comparison['files']:
                name=row['filename'];safe_name(name)
                need(row['status'] in ('added','modified'),'unexpected deletion or rename')
                need((name not in native)==(row['status']=='added'),'actual addition scope differs')
                raw=read_input(source/name,manifest[name])
                need(oid('blob',raw)==row['sha'],'complete actual source and Git compare blob differ')
                result[name]={'mode':manifest[name]['mode'],'git_blob':row['sha']}
                raw_objects[row['sha']]=('blob',raw)
            return result
        base_paths=selected_paths(base_compare,BASE_SOURCE,baseline_manifest)
        current_paths=selected_paths(head_compare,CURRENT_SOURCE,current_manifest)
        base_root,base_trees=tree_graph(base_paths)
        current_root,current_trees=tree_graph(current_paths)
        need(base_root==BASE_TREE and current_root==TREE,'reconstructed complete Git tree differs from actual public tree')
        need(len(base_paths)==29895 and len(current_paths)==EXPECTED_FILES,'complete source tree count differs')
        current_commit_raw=commit_bytes(head_commit,HEAD)
        baseline_commit_raw=commit_bytes(base_commit,BASE)
        raw_objects[HEAD]=('commit',current_commit_raw);raw_objects[BASE]=('commit',baseline_commit_raw)
        for name,raw in {**base_trees,**current_trees}.items():raw_objects[name]=('tree',raw)
        git(ROOT,'init','--bare','--template=',str(REPOSITORY))
        for name,(kind,raw) in sorted(raw_objects.items()):
            need(oid(kind,raw)==name,'complete object preimage differs')
            need(git(REPOSITORY,'hash-object','-t',kind,'-w','--stdin',stdin=raw).decode().strip()==name,'actual Git object import differs')
        actual_current_paths,current_objects=reader.tree_inventory(REPOSITORY,HEAD)
        actual_base_paths,base_objects=reader.tree_inventory(REPOSITORY,BASE)
        need(actual_current_paths==current_paths and actual_base_paths==base_paths,'unchanged complete Git tree reader differs')
        shared=set(current_objects)&set(base_objects)
        need(all(current_objects[n]==base_objects[n] for n in shared),'shared Git object type changed')
        delta={n:k for n,k in current_objects.items() if n not in base_objects}
        need(delta.get(HEAD)=='commit' and delta.get(TREE)=='tree' and 0<len(delta)<512,'exact delta object scope differs')
        for name,kind in delta.items():
            if name not in raw_objects:
                need(kind=='blob','unavailable nonblob delta object')
                raw=git(NATIVE_REPO,'cat-file','blob',name)
                need(oid('blob',raw)==name,'restored native blob differs')
                need(git(REPOSITORY,'hash-object','-w','--stdin',stdin=raw).decode().strip()==name,'native delta import differs')
        before=reader.object_readback(REPOSITORY,delta,deadline)
        pack=ROOT/'changed.objects.pack'
        argv=['git','-C',str(REPOSITORY),'pack-objects','--stdout','--no-reuse-delta','--window=0']
        with pack.open('xb') as out:
            process=subprocess.run(argv,input=('\n'.join(sorted(delta))+'\n').encode(),stdout=out,stderr=subprocess.PIPE,env=reader.ENV,timeout=remaining())
        remaining();need(process.returncode==0,'exact standalone pack creation failed')
        packed,_=held(pack,32<<20)
        need(32<len(packed)<=32<<20 and packed[:4]==b'PACK','pack header or byte bound differs')
        version,count=struct.unpack('>II',packed[4:12]);need(version in (2,3) and count==len(delta),'exact pack member count differs')
        need(hashlib.sha1(packed[:-20]).digest()==packed[-20:],'pack trailer differs')
        with tempfile.TemporaryDirectory(prefix='independent-pack-',dir=ROOT) as temporary:
            independent=Path(temporary);git(independent,'init','--bare','--template=','.')
            with pack.open('rb') as stream:
                imported=subprocess.run(['git','-C',str(independent),'index-pack','--stdin'],stdin=stream,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=reader.ENV,timeout=remaining())
            remaining();need(imported.returncode==0,'independent nonthin pack import failed')
            actual=git(independent,'cat-file','--batch-all-objects','--batch-check=%(objectname)').decode().splitlines()
            need(len(actual)==len(delta) and set(actual)==set(delta),'independent pack has omitted or extra objects')
            need(reader.object_readback(independent,delta,deadline)==before,'independent complete object bytes differ')
        need(reader.object_readback(REPOSITORY,delta,deadline)==before and held(pack,32<<20)[0]==packed,'delta changed after full independent import')
        for path,expected in inputs.items():
            raw,mode=held(Path(path));need({**pin(raw),'git_blob':oid('blob',raw),'mode':mode}==expected,'transport input changed after use')
        manifest={'source_head':HEAD,'source_tree':TREE,'base_head':BASE,'base_tree':BASE_TREE,'objects':before,'parent_history_exported':False}
        durable(ROOT/'changed-objects.json',encoded(manifest))
        durable(ROOT/'actual-git-commit.bin',current_commit_raw)
        report.update(status='EXACT_GIT_DELTA_OBJECTS_BOUND_TO_ACTUAL_CI_SOURCE',
            exact_current_Git_tree_reconstructed=True,exact_receiver_base_Git_tree_reconstructed=True,
            native_tree_files=len(native),git_graph_baseline_head=NATIVE,git_graph_baseline_tree=NATIVE_TREE,
            git_graph_baseline_role='actual R5 receiver base; not original native491 qualification',
            expected_full_source_files=EXPECTED_FILES,
            expected_full_source_bytes=EXPECTED_BYTES,source_inventory_sha256=EXPECTED_INVENTORY,
            actual_ci=ci,full_current_objects=len(current_objects),baseline_objects=len(base_objects),
            shared_objects=len(shared),delta_objects=len(delta),ordered_parents=[p['sha'] for p in head_commit['parents']],
            actual_original_commit=pin(current_commit_raw),raw_commit_timezone='-0500',
            public_API_timestamp_normalization_does_not_change_raw_Git_identity=True,pack={'path':str(pack),**pin(packed)},
            pack_header={'version':version,'object_count':count,'trailer_sha1':packed[-20:].hex()},
            delta_manifest=pin((ROOT/'changed-objects.json').read_bytes()),
            original_helper=pin(helper),independent_empty_repository_readback=True,
            standalone_delta_has_no_external_delta_dependencies=True,input_files=len(inputs),
            all_input_bytes_modes_before_after_equal=True,pack_argv=argv,
            complete_receiver_900_second_full_FD_Git_mode_inventory_still_required=True,
            local_observation_scope='Git metadata plus complete changed objects; unchanged working-tree bytes are independently bound by actual CI and must be reread by the receiver.')
        remaining()
    except BaseException as error:
        report['error']={'type':type(error).__name__,'message':str(error)}
        durable(ROOT/'failure.traceback',traceback.format_exc().encode())
    finally:
        first=save()
        if report['status']=='EXACT_GIT_DELTA_OBJECTS_BOUND_TO_ACTUAL_CI_SOURCE' and time.monotonic()>=deadline:
            durable(ROOT/'report-before-late-finalization.json',first)
            report['status']='HOLD';report['error']={'type':'TimeoutError','message':'final durable publication exceeded original 180-second deadline'}
            report['late_report_preserved']=pin(first);save()
        print(json.dumps(report,sort_keys=True),flush=True)
    if report['status']=='EXACT_GIT_DELTA_OBJECTS_BOUND_TO_ACTUAL_CI_SOURCE' and time.monotonic()>=deadline:
        durable(ROOT/'report-before-late-output.json',first)
        report['status']='HOLD';report['error']={'type':'TimeoutError','message':'flushed output exceeded original 180-second deadline'}
        report['late_report_preserved']=pin(first);save()
        return 1
    return 0 if report['status']=='EXACT_GIT_DELTA_OBJECTS_BOUND_TO_ACTUAL_CI_SOURCE' else 1


if __name__=='__main__':raise SystemExit(main())
