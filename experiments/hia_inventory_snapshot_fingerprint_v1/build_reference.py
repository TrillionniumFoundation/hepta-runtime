#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build private original fingerprint, random token and selected owner-prefix oracle."""
import argparse,hashlib,json,os,shutil,subprocess,tomllib,sys,types
from pathlib import Path
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def require(ok,msg):
 if not ok:raise ValueError(msg)
def loadmod(path):
 m=types.ModuleType('fingerprint_author');m.__file__=str(path);exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),m.__dict__);return m
def build(r,out,toolchain,registry):
 a=loadmod(Path(__file__).with_name('author.py'))
 require(a.git(r,'rev-parse','HEAD').decode().strip()==a.RUNTIME and not a.git(r,'status','--porcelain'),'exact current Runtime')
 jobs=a.capture(r,a.JOBS);cache=a.capture(r,a.CACHE);config=a.capture(r,a.CONFIG);source=a.capture(r,'src/mcp/runtime/jobs_inventory_source.rs')
 lock=a.capture(r,'Cargo.lock');manifest=a.capture(r,'Cargo.toml')
 actual=tomllib.loads(manifest.decode());locked=tomllib.loads(lock.decode())['package']
 def dversion(n):
  candidates=[p for p in locked if p['name']==n];require(len(candidates)==1,'ambiguous direct dependency '+n);return candidates[0]['version']
 require(dversion('serde')=='1.0.229' and dversion('serde_json')=='1.0.151' and dversion('sha2')=='0.11.0' and dversion('ring')=='0.17.14','current direct versions differ')
 require(actual['dependencies']['serde']['features']==['derive'] and actual['dependencies']['serde_json']['features']==['float_roundtrip','raw_value'],'original serde features differ')
 pkg=b'''[package]\nname="hia-inventory-fingerprint-reference"\nversion="0.0.0"\nedition="2024"\n[dependencies]\nserde={version="=1.0.229",features=["derive"]}\nserde_json={version="=1.0.151",features=["float_roundtrip","raw_value"]}\nsha2="=0.11.0"\nring="=0.17.14"\n'''
 template=Path(__file__).with_name('reference.rs.in').read_bytes();t=template.decode()
 texts={a.JOBS:jobs.decode(),a.CACHE:cache.decode(),a.CONFIG:config.decode(),'source':source.decode()}
 defs={}
 for n,key,marker in [('MODE',a.CONFIG,'pub enum ExecutionMode'),('ROW',a.JOBS,'struct InventoryRow'),('DIGEST',a.JOBS,'fn inventory_snapshot_digest<T: Serialize>('),('TOKEN',a.CACHE,'fn random_token('),('CURSOR_BODY',a.CACHE,"enum Cursor<'a>"),('VALID_TOKEN',a.CACHE,'fn valid_token('),('CHECKED_CURSOR',a.CACHE,'fn checked_cursor('),('VALID_NAME',a.CONFIG,'pub fn valid_name('),('SOURCE_INVALIDATED','source','fn invalidated(&self)'),('MEMBERSHIP_CAPTURE','source','fn membership_capture(&self)'),('LEASE',a.CACHE,'struct Lease'),('EXPIRED',a.CACHE,'fn expired(&self'),('SNAPSHOT_CACHE',a.CACHE,'struct SnapshotCache'),('PRUNE',a.CACHE,'fn prune('),('LOOKUP',a.CACHE,'fn lookup(')]:
  raw=a.block(texts[key],marker)
  if n=='CURSOR_BODY':raw=raw[raw.index('{'):]
  defs[n]=raw
 req=texts[a.CACHE];start=req.index('\tif let Some(Cursor::Page {',req.index('fn request_at('));end=req.index('\n\t\treturn pending::start_validation(',start);defs['PAGE_PREFIX']=req[start:end]
 # Exact prefix stops before delegated original pending state/work authority.
 for n,raw in defs.items():
  tag='__'+n+'__';require(t.count(tag)==1,'reference marker differs '+n);t=t.replace(tag,raw)
 require('__' not in t,'unresolved original reference marker')
 out.mkdir(mode=0o700,parents=True,exist_ok=False);p=out/'reference';(p/'src').mkdir(parents=True);(p/'Cargo.toml').write_bytes(pkg);(p/'src/main.rs').write_text(t)
 home=out/'cargo-home';reg=home/'registry';reg.mkdir(parents=True);shutil.copytree(registry/'index',reg/'index')
 caches=list((registry/'cache').iterdir());require(len(caches)==1,'local registry ambiguity');src=caches[0];dest=reg/'cache'/src.name;dest.mkdir(parents=True)
 available={}
 for d in locked:
  if 'checksum' not in d:continue
  name=d['name']+'-'+d['version']+'.crate';f=src/name
  if not f.is_file():continue
  raw=f.read_bytes();require(pin(raw)['sha256']==d['checksum'],'local archive checksum mismatch '+name)
  (dest/name).write_bytes(raw);available[name]=pin(raw)
 rust=toolchain/'rustc';cargo=toolchain/'cargo';version=subprocess.check_output([str(rust),'--version']).decode().strip();require(version.startswith('rustc 1.95.0 '),'original Rust version')
 env=os.environ.copy();env.update(CARGO_HOME=str(home),CARGO_TARGET_DIR=str(out/'target'),RUSTC=str(rust),PATH=str(toolchain)+os.pathsep+env.get('PATH',''),CARGO_INCREMENTAL='0',CARGO_PROFILE_DEV_DEBUG='0',CARGO_BUILD_JOBS='2')
 # The actual repository lock intentionally retains yanked serde 1.0.229.
 # Seed the disposable root package from that existing exact lock rather
 # than resolving a new version. Cargo may prune inactive records only.
 chunks=lock.split(b'[[package]]')
 root=[i for i,v in enumerate(chunks) if v.startswith(b'\nname = "hepta-runtime"\n')]
 require(len(root)==1,'original lock root ambiguous')
 chunks[root[0]]=b'\nname = "hia-inventory-fingerprint-reference"\nversion = "0.0.0"\ndependencies = [\n "ring",\n "serde",\n "serde_json",\n "sha2",\n]\n\n'
 (p/'Cargo.lock').write_bytes(b'[[package]]'.join(chunks))
 result=subprocess.run([str(cargo),'metadata','--offline','--format-version=1','--filter-platform','x86_64-unknown-linux-gnu','--manifest-path',str(p/'Cargo.toml')],env=env,capture_output=True,timeout=90)
 (out/'metadata.stderr').write_bytes(result.stderr)
 require(result.returncode==0,'isolated original lock projection failed '+result.stderr.decode(errors='replace')[-3000:])
 own_lock=(p/'Cargo.lock').read_bytes()
 def key(v):return tuple(v.get(n) for n in ('name','version','source','checksum'))
 upstream={key(v) for v in locked};selected=[v for v in tomllib.loads(own_lock.decode())['package'] if v['name']!='hia-inventory-fingerprint-reference']
 require(all(key(v) in upstream for v in selected),'private selected lock has nonoriginal dependencies '+str([key(v) for v in selected if key(v) not in upstream]))
 # Delete only not-selected copies from independent cache before compilation.
 needed={v['name']+'-'+v['version']+'.crate' for v in selected}
 for f in dest.iterdir():
  if f.name not in needed:f.unlink()
 result=subprocess.run([str(cargo),'build','--locked','--offline','--manifest-path',str(p/'Cargo.toml')],env=env,capture_output=True,timeout=300)
 (out/'rust-build.stdout').write_bytes(result.stdout);(out/'rust-build.stderr').write_bytes(result.stderr)
 require(result.returncode==0,'actual original oracle compile failed: '+result.stderr.decode(errors='replace')[-4000:])
 require((p/'Cargo.lock').read_bytes()==own_lock,'private exact lock changed')
 exe=out/'reference-rust';shutil.copy2(out/'target/debug/hia-inventory-fingerprint-reference',exe)
 receipt={'runtime':a.RUNTIME,'rustc':version,'source':pin(t.encode()),'binary':pin(exe.read_bytes()),'manifest':pin(pkg),'lock':pin(own_lock),'original_lock':pin(lock),'original_manifest':pin(manifest),'selected_dependencies':len(selected),'all_identities_match_original_runtime_lock':True,'verified_archives':{n:available[n] for n in sorted(needed&available.keys())},'unused_missing_archives':sorted(needed-available.keys()),'original_source_definitions':{n:pin(v.encode()) for n,v in defs.items()},'original_inputs':{a.JOBS:pin(jobs),a.CONFIG:pin(config),a.CACHE:pin(cache),'src/mcp/runtime/jobs_inventory_source.rs':pin(source)},'template':pin(template),'fixture_scope':'pure selected digest and random original token; exact observed cache prune/lookup and continuation-prefix with explicit liveness/membership input facts; pending collection uninhabited/empty, no actual source custody or lease mutation'}
 (out/'RECEIPT.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
 shutil.rmtree(out/'target');shutil.rmtree(home)
 print(json.dumps({'source':receipt['source'],'binary':receipt['binary'],'selected_dependencies':len(selected),'verified_archives':len(receipt['verified_archives']),'missing_inactive':receipt['unused_missing_archives']},sort_keys=True))
if __name__=='__main__':
 require(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use python3 -I -B')
 p=argparse.ArgumentParser()
 for n in ('runtime','output','toolchain','registry'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();build(x.runtime.resolve(strict=True),x.output.absolute(),x.toolchain.resolve(strict=True),x.registry.resolve(strict=True))
