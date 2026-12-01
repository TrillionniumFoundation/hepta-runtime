from pathlib import Path
import base64,hashlib,json,os,shlex,subprocess,time,traceback
B=Path("/Users/qianqi/work/hia-runtime-durable-requests-20261128-2ac5");S=B/"source"
O=B/"qualification/rea-failure-wire-result-type-fix-v1"
H=Path("/Users/qianqi/work/hia-runtime-final-integration-20261128-2ac5/pinned-hepta-d3e2")
SHA=lambda b:hashlib.sha256(b).hexdigest()
O.mkdir(mode=0o700,exist_ok=False);(O/"driver.py").write_bytes(Path(__file__).read_bytes())
started=time.monotonic();result={}
REMOTE=r'''
from pathlib import Path
import base64,hashlib,json,os,stat,tarfile,tomllib
W=Path("/home/qian-qi/hia-runtime-rea-wire-session-original-v2-20261128-2ac5")
I=lambda s:[s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
SHA=lambda b:hashlib.sha256(b).hexdigest()
T=json.loads((W/"qualification/terminal.json").read_bytes())
assert T["state"]=="PASS"
ledger=json.loads((W/"qualification/source-before.json").read_bytes())
assert (W/"qualification/source-before.json").read_bytes()==(W/"qualification/source-after.json").read_bytes()
lock=(W/"original-project/Cargo.lock").read_bytes();pin=ledger["Cargo.lock"]
assert len(lock)==pin["bytes"] and SHA(lock)==pin["sha256"]
package=next(p for p in tomllib.loads(lock.decode())["package"] if p["name"]=="rmcp")
assert package["version"]=="3.9.0"
cache=W/"original-cargo-home/registry/cache/index.crates.io-1949cf8c6b5b557f/rmcp-3.9.0.crate"
first=cache.lstat();assert stat.S_ISREG(first.st_mode)
raw=cache.read_bytes();assert SHA(raw)==package["checksum"] and I(cache.lstat())==I(first)
source=W/"original-cargo-home/registry/src/index.crates.io-1949cf8c6b5b557f/rmcp-3.9.0/src/model.rs"
before=source.lstat();data=source.read_bytes();assert I(source.lstat())==I(before)
with tarfile.open(cache,"r:gz") as tf:
 item=tf.getmember("rmcp-3.9.0/src/model.rs");assert item.isfile()
 assert tf.extractfile(item).read()==data
assert b'pub struct CallToolResult' in data
print(json.dumps({"source":str(source),"source_identity":I(before),"bytes":len(data),"sha256":SHA(data),
 "source_base64":base64.b64encode(data).decode(),"crate":str(cache),"crate_bytes":len(raw),"crate_sha256":SHA(raw),
 "cargo_lock":pin,"actual_original_binary":"6c5de9e4050d3622668180a3ed3bd4da2225544b737ec64790ab37e171b5d71e",
 "actual_original_stdout":"44e609e090883cac64ee1e7bd6d4a669d832d5137fa360cab98096630d07cd8c"}),flush=True)
'''
try:
    assert subprocess.check_output(["git","rev-parse","HEAD"],cwd=S,text=True).strip()=="eea49a56289d5526ad357a637e677a61750badb6"
    (O/"remote-capture.py").write_text(REMOTE)
    argv=["ssh","-o","BatchMode=yes","-o","ConnectTimeout=15","desktop",shlex.join(["/usr/bin/python3","-I","-S","-B","-c",REMOTE])]
    p=subprocess.run(argv,capture_output=True,timeout=30)
    (O/"capture.stdout").write_bytes(p.stdout);(O/"capture.stderr").write_bytes(p.stderr)
    assert p.returncode==0,(p.returncode,p.stderr.decode(errors="replace"))
    captured=json.loads(p.stdout);data=base64.b64decode(captured.pop("source_base64"),validate=True)
    assert len(data)==captured["bytes"] and SHA(data)==captured["sha256"]
    (O/"rmcp-3.9.0-model.rs").write_bytes(data)
    (O/"rmcp-provenance.json").write_text(json.dumps(captured,sort_keys=True,indent=2)+"\n")
    lines=data.decode().splitlines()
    for i,line in enumerate(lines):
        if "pub struct CallToolResult" in line:
            excerpt="\n".join(lines[max(0,i-22):i+90])+"\n"
            (O/"call-tool-result.txt").write_text(excerpt)
            print(excerpt,flush=True)
            break
    else:raise AssertionError("missing source definition")
    targets=[
      "scripts/rea_failure_wire_literals.json","native/rea_failure_wire_abi.md",
      "authoring/rea_failure_wire_v1/originals/source-manifest.json",
      "native/rea_failure_wire.hepta","native/rea_failure_wire_composition.json",
      "scripts/qualify_rea_failure_wire.py"]
    originals={}
    for name in targets:
        raw=(S/name).read_bytes();originals[name]=raw
        old=O/"before"/name;old.parent.mkdir(parents=True,exist_ok=True);old.write_bytes(raw)
    literal=originals[targets[0]]
    assert SHA(literal)=="a11cbfc19628ba3c1aafe07a1b0e8055ccd2f07c50d17c6830f1da19800b7128"
    value=json.loads(literal)
    assert value["L_OUTER_PREFIX"]=='{"content":[{"type":"text","text":"'
    new_prefix='{"resultType":"complete","content":[{"type":"text","text":"'
    value["L_OUTER_PREFIX"]=new_prefix
    generated=(json.dumps(value,ensure_ascii=False,indent=2)+"\n").encode()
    inverse=json.loads(generated);inverse["L_OUTER_PREFIX"]='{"content":[{"type":"text","text":"'
    assert (json.dumps(inverse,ensure_ascii=False,indent=2)+"\n").encode()==literal
    (S/targets[0]).write_bytes(generated)
    manifest=json.loads(originals[targets[2]])
    model_rel="authoring/rea_failure_wire_v1/originals/rmcp-3.9.0-model.rs.txt"
    assert not (S/model_rel).exists()
    (S/model_rel).write_bytes(data)
    manifest["files"].append({"path":model_rel,"bytes":len(data),"sha256":SHA(data),"upstream_source":captured["source"]})
    manifest["original_call_tool_result"]={"crate":"rmcp","version":"3.9.0","crate_sha256":captured["crate_sha256"],
      "cargo_lock_sha256":captured["cargo_lock"]["sha256"],"serialized_discriminator":{"resultType":"complete"},
      "observer_adds_no_wire_fields":True,"original_binary_sha256":captured["actual_original_binary"],
      "original_1440_stdout_sha256":captured["actual_original_stdout"]}
    (S/targets[2]).write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
    abi=originals[targets[1]].decode()
    old="The emitted JSON is one complete CallToolResult with a single text ContentBlock, isError=true,"
    new="The emitted JSON is one complete CallToolResult with resultType=complete, a single text ContentBlock, isError=true,"
    assert abi.count(old)==1
    abi=abi.replace(old,new)
    marker="## Ownership and flat ABI"
    note=("The complete discriminator is the actual rmcp 3.9.0 CallToolResult serialization field, including for errors. "
      "It is not added by the reference observer. The original locked crate archive and its complete model.rs are retained "
      "and matched byte for byte. This field does not alter the separately defined original response measurement algorithm.\n\n")
    assert abi.count(marker)==1
    (S/targets[1]).write_text(abi.replace(marker,note+marker,1))
    author=[str(Path("/opt/homebrew/bin/python3.14")),"-I","-B",str(S/"scripts/author_rea_failure_wire.py"),
      "--hepta",str(H),"--runtime",str(S),"--output",str(O/"author")]
    begin=time.monotonic();a=subprocess.run(author,capture_output=True,timeout=120)
    (O/"author.stdout").write_bytes(a.stdout);(O/"author.stderr").write_bytes(a.stderr)
    assert a.returncode==0,(a.returncode,a.stderr.decode(errors="replace"))
    terminal=json.loads((O/"author/terminal.json").read_bytes());assert terminal["status"]=="PASS_SOURCE_AUTHOR_ONLY"
    source=(S/"native/rea_failure_wire.hepta").read_bytes()
    qa=originals[targets[5]].decode()
    assert qa.count('SOURCE_SHA="2ff44cb62a21e32aa4026063a0494b3d8b7994fe4e37815d28b889899431a704"')==1
    qa=qa.replace('SOURCE_SHA="2ff44cb62a21e32aa4026063a0494b3d8b7994fe4e37815d28b889899431a704"','SOURCE_SHA="'+SHA(source)+'"')
    line='assert set(actual)=={"content","isError","_meta"}'
    assert qa.count(line)==1
    qa=qa.replace(line,'assert set(actual)=={"resultType","content","isError","_meta"} and actual["resultType"]=="complete"')
    compile(qa,str(S/targets[5]),"exec")
    (S/targets[5]).write_text(qa)
    changes={}
    for name in targets:
      raw=(S/name).read_bytes();changes[name]={"before":{"bytes":len(originals[name]),"sha256":SHA(originals[name])},
       "after":{"bytes":len(raw),"sha256":SHA(raw)}}
    result={"state":"PASS_SOURCE_AUTHOR_ONLY","source_fix":"one literal prefix adds actual serialized resultType complete",
      "literal_inverse_exact":True,"product_body_unchanged":True,"original_crate_provenance":captured,
      "author":terminal,"author_seconds":time.monotonic()-begin,"changes":changes,"native_execution":False,
      "native_hia_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False,
      "paused_btree_v3_included":False,"seconds":time.monotonic()-started}
except BaseException:
    result={"state":"FAIL","traceback":traceback.format_exc(),"native_execution":False,"seconds":time.monotonic()-started}
    raise
finally:
    (O/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
