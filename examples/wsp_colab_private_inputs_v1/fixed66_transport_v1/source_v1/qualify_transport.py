# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One bounded qualification: tiny synthetic bytes only, no child or provider."""
import ast,base64,hashlib,importlib.util,io,json,os,resource,signal,sys,tarfile,tempfile,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
def load(name):
    spec=importlib.util.spec_from_file_location(name,HERE/(name+".py"))
    module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module);return module
def main():
    os.umask(0o077);resource.setrlimit(resource.RLIMIT_AS,(512<<20,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(10,10));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))});signal.alarm(15);began=time.monotonic()
    seal_raw=(HERE/"TRANSPORT_SOURCE_SEAL.json").read_bytes()
    assert hashlib.sha256(seal_raw).hexdigest()==sys.argv[1]
    seal=json.loads(seal_raw);results=[]
    for n,r in seal["files"].items():
        raw=(HERE/n).read_bytes();assert len(raw)==r["bytes"] and hashlib.sha256(raw).hexdigest()==r["sha256"]
        if n.endswith(".py"):ast.parse(raw,filename=n)
    b=load("private_bundle");s=load("original_shards");prep=load("prepare_thin")
    def refused(fn):
        try:fn()
        except (ValueError,OSError):return
        raise AssertionError("expected rejection")
    with tempfile.TemporaryDirectory(prefix="wsp66-transport-toy-") as td:
        root=Path(td);src=root/"src";src.mkdir()
        originals={"a.bin":b"\x00\xffhello","nested/empty.bin":b""}
        paths={};rows={}
        for n,raw in originals.items():
            p=src/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
            paths[n]=str(p);rows[n]={"bytes":len(raw),"sha256":b.sha(raw)}
        packed=b.pack(paths,rows,root/"one.tar")
        b.extract(root/"one.tar",packed,rows,root/"extracted")
        assert all((root/"extracted"/n).read_bytes()==raw for n,raw in originals.items())
        results.append("tiny_binary_and_empty_roundtrip")
        second=b.pack(paths,rows,root/"two.tar")
        assert packed==second and (root/"one.tar").read_bytes()==(root/"two.tar").read_bytes()
        results.append("deterministic_original_byte_archive")
        bad=dict(packed,sha256="0"*64);refused(lambda:b.extract(root/"one.tar",bad,rows,root/"bad"))
        assert not (root/"bad").exists();results.append("bad_whole_identity_before_extract")
        def bad_tar(kind,dest):
            out=io.BytesIO()
            with tarfile.open(fileobj=out,mode="w",format=tarfile.USTAR_FORMAT) as tf:
                if kind=="symlink":
                    m=b.metadata("a.bin",0);m.type=tarfile.SYMTYPE;m.linkname="/unread";tf.addfile(m)
                else:
                    for _ in range(2):tf.addfile(b.metadata("a.bin",1),io.BytesIO(b"x"))
            raw=out.getvalue();p=root/(dest+".tar");p.write_bytes(raw)
            one={"a.bin":{"bytes":1,"sha256":b.sha(b"x")}}
            refused(lambda:b.extract(p,{"bytes":len(raw),"sha256":b.sha(raw)},one,root/dest))
            assert not (root/dest).exists()
        bad_tar("duplicate","duplicate");results.append("duplicate_member_refused")
        bad_tar("symlink","symlink");results.append("nonregular_member_refused")
        for badname in ("../x","/x","a//b","a/./b"):refused(lambda n=badname:b.clean(n))
        results.append("unsafe_member_paths_refused")
        link=root/"link";link.symlink_to(src/"a.bin")
        refused(lambda:b.read(link,rows["a.bin"],32));results.append("local_source_symlink_refused")
        refused(lambda:b.check_rows({"x":{"bytes":(32<<20)+1,"sha256":"0"*64}}))
        results.append("input_byte_cap_refused_without_large_fixture")
        old=(s.CHUNK,s.COUNT);s.CHUNK=64;s.COUNT=3
        try:
            shardroot=root/"short";shardroot.mkdir();w=s.Shards(shardroot)
            class Partial:
                def __init__(self,f):self.f=f
                @property
                def closed(self):return self.f.closed
                def write(self,data):return self.f.write(data[:3])
                def flush(self):return self.f.flush()
                def fileno(self):return self.f.fileno()
                def close(self):return self.f.close()
            w.files=[Partial(f) for f in w.files];raw=bytes(range(150));assert w.write(raw)==150
            w.close();receipt=w.receipt()
            assert receipt["writer_accounting_matches"] and receipt["whole_tar_bytes"]==150
            assert b"".join((shardroot/r["name"]).read_bytes() for r in receipt["parts"])==raw
            results.append("partial_writes_and_cross_shard_accounting")
            caproot=root/"cap";caproot.mkdir();w=s.Shards(caproot)
            refused(lambda:w.write(b"x"*193));w.close();assert w.receipt()["whole_tar_bytes"]==0
            results.append("shard_total_cap_refused_before_write")
        finally:s.CHUNK,s.COUNT=old
        ar=root/"archive";ar.mkdir();w=s.Shards(ar)
        archived=s.archive({"science":root/"extracted"},w);w.close();rr=w.receipt()
        raw=b"".join((ar/r["name"]).read_bytes() for r in rr["parts"])
        with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as tf:
            got={m.name:tf.extractfile(m).read() for m in tf.getmembers()}
        assert got=={"science/"+n:raw for n,raw in originals.items()}
        assert archived["tar_complete"] and rr["writer_accounting_matches"]
        results.append("original_output_archive_member_bytes")
        modules={n:(HERE/(n+".py")).read_bytes() for n in prep.MODULE_ORDER}
        code=prep.assemble({"toy_metadata_only":True},modules);tree=ast.parse(code)
        assignments={node.targets[0].id:node.value for node in tree.body if isinstance(node,ast.Assign) and isinstance(node.targets[0],ast.Name)}
        embedded=ast.literal_eval(assignments["_modules"])
        assert set(embedded)==set(modules)
        for n,r in embedded.items():
            assert base64.b64decode(r["base64"],validate=True)==modules[n]
            assert len(modules[n])==r["bytes"] and hashlib.sha256(modules[n]).hexdigest()==r["sha256"]
        results.append("assembled_code_AST_and_exact_embedded_modules")
    assert len(results)==12
    report={"schema":"fixed66-thin-transport-tiny-qualification-v1","status":"PASS","checks":results,
        "check_count":12,"source_sha256":hashlib.sha256(seal_raw).hexdigest(),
        "elapsed_seconds":time.monotonic()-began,"private_real_input_reads":0,
        "owner_run_calls":0,"Popen_calls":0,"provider_calls":0,"model_solver_native_DP_calls":0,
        "test_only_shard_override":{"chunk_bytes":64,"count":3,"restored":True}}
    print(json.dumps(report,sort_keys=True),flush=True);return 0
if __name__=="__main__":raise SystemExit(main())
