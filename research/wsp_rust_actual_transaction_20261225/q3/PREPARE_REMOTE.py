"""Create a fresh closed121 dependency tree from retained qualified evidence."""
from pathlib import Path,PurePosixPath
import ast
import hashlib
import io
import json
import os
import stat
import zipfile

BASE=Path('/home/qian-qi/hepta-wsp-3b67/native_route_v1')
ARCHIVE=BASE/'E044_RUST_TRANSACTION_V3_PAYLOAD.zip'
ROOT=BASE/'e044_rust_transaction_v3'
EXPECTED='e93073dab40e6552b4c95de48f95fd6c460f88b60c9380dfa7633042cefe6b1d'
PROTOCOL='5ed3187cd6ea6c22ae9c871fc399f0380a679849175b2a0b2c5a5e5fbf23c8ff'
os.umask(0o077)
assert ROOT.parent.resolve(strict=True)==ROOT.parent and not ROOT.exists()
raw=ARCHIVE.read_bytes();assert len(raw)==94029 and hashlib.sha256(raw).hexdigest()==EXPECTED
with zipfile.ZipFile(io.BytesIO(raw)) as archive:
    names=archive.namelist();assert len(names)==len(set(names))==17
    assert sum(info.file_size for info in archive.infolist())<2*1024*1024
    for info in archive.infolist():
        path=PurePosixPath(info.filename)
        assert not info.is_dir() and not path.is_absolute() and '..' not in path.parts
        assert not stat.S_ISLNK(info.external_attr>>16)
    protocol=json.loads(archive.read('PROTOCOL.json'))
    assert hashlib.sha256(archive.read('PROTOCOL.json')).hexdigest()==PROTOCOL
    assert set(names)==set(protocol['implementation_files'])|{'PROTOCOL.json'}
    evidence=protocol['dependency_provenance']['evidence_archive']
    evidence_raw=Path(evidence['path']).read_bytes()
    assert len(evidence_raw)==evidence['bytes'] and hashlib.sha256(evidence_raw).hexdigest()==evidence['sha256']
    tree=ast.parse(archive.read('worker/worker_transaction.py'))
    node=next(n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='DEPENDENCIES' for t in n.targets))
    expected=json.loads(ast.literal_eval(node.value.args[0]))
    with zipfile.ZipFile(io.BytesIO(evidence_raw)) as source:
        manifest=json.loads(source.read('MANIFEST.private.json'))
        assert len(source.namelist())==len(set(source.namelist()))==1667
        assert set(source.namelist())==set(manifest)|{'MANIFEST.private.json'}
        for name,identity in manifest.items():
            data=source.read(name)
            assert len(data)==identity['bytes'] and hashlib.sha256(data).hexdigest()==identity['sha256']
        selected={name.removeprefix('dependencies/'):identity for name,identity in manifest.items() if name.startswith('dependencies/')}
        assert set(selected)==set(expected) and len(selected)==121
        for name,identity in selected.items():
            relative=PurePosixPath(name)
            assert not relative.is_absolute() and '..' not in relative.parts
            assert {key:identity[key] for key in ('bytes','sha256')}==expected[name]
        recovered=protocol['runtime_provenance']['recovered_source']
        recovered_path=Path(recovered['path'])
        assert recovered_path.resolve(strict=True)==recovered_path and not recovered_path.is_symlink()
        fd=os.open(recovered_path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        with os.fdopen(fd,'rb') as stream:
            before=os.fstat(stream.fileno())
            assert stat.S_ISREG(before.st_mode) and before.st_size==recovered['bytes']
            executable=stream.read(recovered['bytes']+1)
            after=os.fstat(stream.fileno())
            assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
        assert len(executable)==recovered['bytes'] and hashlib.sha256(executable).hexdigest()==recovered['sha256']
        assert {k:protocol['runtime_binary'][k] for k in ('bytes','sha256')}=={k:recovered[k] for k in ('bytes','sha256')}
        ROOT.mkdir(mode=0o700)
        private_runtime=ROOT/'runtime';private_runtime.mkdir(mode=0o700)
        target=private_runtime/'hepta-runtime'
        assert str(target)==protocol['runtime_binary']['path']
        with target.open('xb') as stream:stream.write(executable);stream.flush();os.fsync(stream.fileno())
        target.chmod(0o500)
        runtime_bytes=target.read_bytes()
        assert len(runtime_bytes)==recovered['bytes'] and hashlib.sha256(runtime_bytes).hexdigest()==recovered['sha256']
        del runtime_bytes,executable
        for name in names:
            target=ROOT/name;target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            content=archive.read(name)
            with target.open('xb') as stream:stream.write(content);stream.flush();os.fsync(stream.fileno())
            if name=='worker/python_isolated':target.chmod(0o700)
            if name!='PROTOCOL.json':
                desc=protocol['implementation_files'][name]
                assert desc['path']==str(target) and desc['bytes']==len(content) and desc['sha256']==hashlib.sha256(content).hexdigest()
        deps=ROOT/'dependencies';deps.mkdir(mode=0o700)
        for name in sorted(selected):
            target=deps/name;target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            content=source.read('dependencies/'+name)
            with target.open('xb') as stream:stream.write(content);stream.flush();os.fsync(stream.fileno())
        assert sorted(str(path.relative_to(deps)) for path in deps.rglob('*') if path.is_file())==sorted(expected)
        for name,identity in expected.items():
            data=(deps/name).read_bytes();assert len(data)==identity['bytes'] and hashlib.sha256(data).hexdigest()==identity['sha256']
assert not Path(protocol['output']).exists() and not Path(protocol['sessions_root']).exists()
result={'prepared':True,'root':str(ROOT),'payload_files':len(names),'protocol_sha256':PROTOCOL,
        'evidence_archive':evidence,'all_original_manifest_entries_verified':len(manifest),
        'loaded_dependency_files':121,'loaded_dependency_root':str(deps),'dependency_files':expected,
        'historical_dependency_directory_modified':False,'runtime_source':recovered,'private_runtime':protocol['runtime_binary'],'historical_frozen_runtime_modified':False,'Core_calls':0,'native_calls':0,'Actor_calls':0}
with (ROOT/'DEPENDENCY_RECONSTRUCTION.json').open('x') as stream:json.dump(result,stream,sort_keys=True);stream.write('\n');stream.flush();os.fsync(stream.fileno())
print(json.dumps({k:value for k,value in result.items() if k!='dependency_files'},sort_keys=True))
