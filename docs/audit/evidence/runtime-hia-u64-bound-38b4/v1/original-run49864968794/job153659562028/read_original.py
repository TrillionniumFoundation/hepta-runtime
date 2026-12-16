"""Read the unchanged original formatting-failure artifact; no product imports."""
from pathlib import Path, PurePosixPath
import gzip, hashlib, json, stat, time, zipfile

ROOT = Path(__file__).resolve().parent
SOURCE = 'dc0e3bce92f418fc200d835afae9ddc140505b67'
TREE = '307f368dc49af1aa19c69395e587ab72a14aabdd'
ZIP_BYTES = 1609172
ZIP_SHA = '0db9404ff5820b236a2a77f0f78ffbe96db3c2f56c06706b027e883037f9ec3a'
ZIP_GIT = '757be63c4ac911908d2b0a1938e332e31928e994'

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}

def tree_hash(rows):
    top = {}
    for row in rows:
        parts = PurePosixPath(row['path']).parts
        assert parts and not PurePosixPath(row['path']).is_absolute() and '..' not in parts
        node = top
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        assert parts[-1] not in node
        node[parts[-1]] = (row['mode'], row['git'])
    def emit(node):
        entries=[]
        for name, value in node.items():
            if isinstance(value, dict): mode, sha, key = '40000', emit(value), name+'/'
            else: mode, sha, key = value[0], value[1], name
            entries.append((key.encode(), mode.encode()+b' '+name.encode()+b'\0'+bytes.fromhex(sha)))
        raw=b''.join(item for _,item in sorted(entries))
        return hashlib.sha1(b'tree '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
    return emit(top)

def main():
    started=time.monotonic_ns()
    p=ROOT/'original.zip'
    before=p.stat()
    raw=p.read_bytes()
    assert pin(raw)=={'bytes':ZIP_BYTES,'sha256':ZIP_SHA,'git_blob':ZIP_GIT}
    expect={'before-source.json.gz','after-source.json.gz','before-source-summary.json',
            'after-source-summary.json','source-commit.txt','source-tree.txt','rustc.txt',
            'cargo.txt','format.log','scope.txt'}
    members={}; manifest=[]
    with zipfile.ZipFile(p) as z:
        infos=z.infolist()
        assert len(infos)==len(expect) and {i.filename for i in infos}==expect
        for info in infos:
            assert not info.is_dir() and stat.S_ISREG(info.external_attr>>16)
            data=z.read(info)  # full CRC verification by ZipFile
            assert len(data)==info.file_size
            members[info.filename]=data
            manifest.append({'path':info.filename,'archive_mode':info.external_attr>>16,
                             'crc32':info.CRC,'compressed_bytes':info.compress_size,**pin(data)})
    assert members['source-commit.txt'].decode()==SOURCE+'\n'
    assert members['source-tree.txt'].decode()==TREE+'\n'
    expanded=[gzip.decompress(members[x+'-source.json.gz']) for x in ('before','after')]
    assert expanded[0]==expanded[1]
    rows=json.loads(expanded[0]); assert isinstance(rows,list) and len(rows)==9753
    assert len({r['path'] for r in rows})==9753
    assert sum(r['bytes'] for r in rows)==407280021
    integer_fields=('bytes','ctime_ns','device','inode','mtime_ns','nlink')
    for row in rows:
        assert set(row)=={'bytes','ctime_ns','device','git','inode','mode','mtime_ns','nlink','path','sha256'}
        assert all(type(row[k]) is int and row[k]>=0 for k in integer_fields)
        assert row['nlink']==1 and row['mode'] in ('100644','100755')
        assert len(bytes.fromhex(row['git']))==20 and len(bytes.fromhex(row['sha256']))==32
    assert tree_hash(rows)==TREE
    summaries={}
    for phase,expanded_raw in zip(('before','after'),expanded):
        s=json.loads(members[phase+'-source-summary.json'])
        assert s['commit']==SOURCE and s['tree']==TREE
        assert s['files']==9753 and s['bytes']==407280021 and s['phase']==phase
        assert s['source_map_git']==pin(expanded_raw)['git_blob']
        assert s['source_map_sha256']==pin(expanded_raw)['sha256']
        assert s['physical_comparison']==('BEFORE_ONLY' if phase=='before' else 'IDENTICAL')
        assert type(s['elapsed_ns']) is int and s['elapsed_ns']>0
        summaries[phase]=s
    fmt=members['format.log'].decode()
    assert fmt.startswith('Diff in /home/runner/work/hepta-runtime/hepta-runtime/source/src/mcp/hia_contract_tests.rs:1072:\n')
    removed=[x[1:] for x in fmt.splitlines() if x.startswith('-')]
    added=[x[1:] for x in fmt.splitlines() if x.startswith('+')]
    assert removed==['\t\tassert!(check(schema, &value, "in_flight_leases", 0).is_err(), "{text}");']
    assert added==['\t\tassert!(','\t\t\tcheck(schema, &value, "in_flight_leases", 0).is_err(),','\t\t\t"{text}"','\t\t);']
    assert ''.join(''.join(removed).split())==''.join(''.join(added).split())
    assert members['rustc.txt'].decode().startswith('rustc 1.95.0 ')
    assert members['cargo.txt'].decode().startswith('cargo 1.95.0 ')
    jobs=json.loads((ROOT/'JOBS_API.json').read_bytes())
    if 'structuredContent' in jobs: jobs=jobs['structuredContent']
    if 'content' in jobs and isinstance(jobs['content'],str): jobs=json.loads(jobs['content'])
    job=next(j for j in jobs['jobs'] if j['id']==153659562028)
    assert job['conclusion']=='failure'
    steps={s['name']:s for s in job['steps']}
    assert steps['Check original source formatting']['conclusion']=='failure'
    assert steps['Install pinned nextest runner']['conclusion']=='skipped'
    assert steps['HIA provider, catalog and native job controls for selected mode']['conclusion']=='skipped'
    assert steps['Confirm tested source remains unchanged']['conclusion']=='success'
    after=p.stat()
    assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
    out=ROOT/'members';out.mkdir(exist_ok=False)
    for name,data in members.items():
        (out/name).write_bytes(data);assert (out/name).read_bytes()==data
    (ROOT/'MANIFEST.json').write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
    result={'schema':'runtime.u64.original-format-failure-readback.v1','status':'READBACK_PASS_ORIGINAL_FORMAT_FAILURE',
            'run_id':49864968794,'job_id':153659562028,'attempt':1,'artifact_id':17033506275,
            'source_head':SOURCE,'source_tree':TREE,'archive':pin(raw),'members':len(manifest),
            'expanded_member_bytes':sum(x['bytes'] for x in manifest),'all_crc_sha256_git_checked':True,
            'source_count':len(rows),'source_bytes':407280021,'source_physical_before_after_identical':True,
            'source_tree_recomputed':TREE,'source_maps':summaries,
            'formatting_only':True,'format_removed_lines':removed,'format_added_lines':added,
            'nextest_executed':False,'rust_tests_executed':False,'rust_qualification':False,
            'elapsed_ns':time.monotonic_ns()-started}
    (ROOT/'READBACK.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps(result,sort_keys=True))

if __name__=='__main__': main()
