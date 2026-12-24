#!/usr/bin/env python3
"""Original exact descriptor functions over explicit inherited live private fixture FDs."""
import argparse,hashlib,json,os,shutil,subprocess,tomllib,sys,types
from pathlib import Path
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def main():
 p=argparse.ArgumentParser()
 for n in ('runtime','output','toolchain','registry'):p.add_argument('--'+n,type=Path,required=True)
 q=p.parse_args();r=q.runtime.resolve();out=q.output.resolve();tc=q.toolchain.resolve();registry=q.registry.resolve()
 module=types.ModuleType('author');f=Path(__file__).with_name('author.py');exec(compile(f.read_bytes(),str(f),'exec'),module.__dict__);a=module
 capture=a.capture(r,a.SOURCE);src=a.capture(r,a.INVENTORY);names_raw=a.capture(r,a.NAMES);jobs=a.capture(r,a.JOBS);lock=a.capture(r,'Cargo.lock')
 assert a.git(r,'rev-parse','HEAD').decode().strip()==a.RUNTIME
 t=Path(__file__).with_name('reference.rs.in').read_text()
 defs={n:a.block(src.decode(),marker) for n,marker in [('BUDGET','pub(super) struct Budget'),('BUDGET_DISPLAY','impl std::fmt::Display for SourceTimeBudgetExceeded'),('BUDGET_IMPL','impl Budget'),('OPEN_AT','fn open_at('),('VISIT','fn visit_entries('),('ENTRIES','fn entries(')]}
 defs['LIMITS']=a.block(jobs.decode(),'struct InventoryLimits');defs['LIMITS_DEFAULT']=a.block(jobs.decode(),'impl Default for InventoryLimits')
 defs['MEMBER_STRUCT']=a.block(capture.decode(),'struct MemberWatch');defs['MEMBER_IMPL']=a.block(capture.decode(),'impl MemberWatch');defs['PARSER']=a.block(a.block(capture.decode(),'fn check(&mut self, names:'),'while offset < count')
 for n,v in defs.items():assert t.count('__'+n+'__')==1;t=t.replace('__'+n+'__',v)
 out.mkdir(mode=0o700);p=out/'reference';(p/'src').mkdir(parents=True);(p/'src/main.rs').write_text('mod inventory; fn main()->anyhow::Result<()>{inventory::run()}\n');(p/'src/inventory.rs').write_text(t);(p/'src/names.rs').write_bytes(names_raw)
 manifest=b'[package]\nname="capture-watch-reference"\nversion="0.0.0"\nedition="2024"\n[dependencies]\nanyhow="=1.0.104"\nlibc="=0.2.189"\n'
 (p/'Cargo.toml').write_bytes(manifest)
 chunks=lock.split(b'[[package]]');idx=[i for i,v in enumerate(chunks) if v.startswith(b'\nname = "hepta-runtime"\n')];assert len(idx)==1
 chunks[idx[0]]=b'\nname = "capture-watch-reference"\nversion = "0.0.0"\ndependencies = [\n "anyhow",\n "libc",\n]\n\n';(p/'Cargo.lock').write_bytes(b'[[package]]'.join(chunks))
 home=out/'cargo-home';reg=home/'registry';reg.mkdir(parents=True);shutil.copytree(registry/'index',reg/'index')
 cache=next((registry/'cache').iterdir());dest=reg/'cache'/cache.name;dest.mkdir(parents=True)
 locked=tomllib.loads(lock.decode())['package']
 names={'anyhow','libc'};arch={}
 for d in locked:
  if 'checksum' not in d or d['name'] not in names:continue
  n=d['name']+'-'+d['version']+'.crate';f=cache/n
  if f.is_file():
   raw=f.read_bytes();assert pin(raw)['sha256']==d['checksum'];(dest/n).write_bytes(raw);arch[n]=pin(raw)
 env=os.environ.copy();env.update(CARGO_HOME=str(home),CARGO_TARGET_DIR=str(out/'target'),RUSTC=str(tc/'rustc'),PATH=str(tc)+os.pathsep+env['PATH'],CARGO_INCREMENTAL='0',CARGO_PROFILE_DEV_DEBUG='0',CARGO_BUILD_JOBS='2')
 cargo=str(tc/'cargo')
 subprocess.run([cargo,'metadata','--offline','--format-version=1','--filter-platform','x86_64-unknown-linux-gnu','--manifest-path',str(p/'Cargo.toml')],env=env,check=True,stdout=subprocess.DEVNULL,timeout=60)
 selected=tomllib.loads((p/'Cargo.lock').read_text())['package'];key=lambda v:tuple(v.get(n) for n in ('name','version','source','checksum'));assert all(key(x) in {key(v) for v in locked} for x in selected if x['name']!='capture-watch-reference')
 subprocess.run([cargo,'build','--locked','--offline','--manifest-path',str(p/'Cargo.toml')],env=env,check=True,timeout=300)
 exe=out/'reference-rust';shutil.copy2(out/'target/debug/capture-watch-reference',exe)
 receipt={'runtime':a.RUNTIME,'binary':pin(exe.read_bytes()),'source':pin(t.encode()),'original_inputs':{a.SOURCE:pin(capture),a.INVENTORY:pin(src),a.NAMES:pin(names_raw),a.JOBS:pin(jobs),'Cargo.lock':pin(lock)},'definitions':{n:pin(x.encode()) for n,x in defs.items()},'lock':pin((p/'Cargo.lock').read_bytes()),'original_lock_identities':True,'selected_dependencies':len(selected)-1,'verified_archives':arch}
 (out/'RECEIPT.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');shutil.rmtree(home);shutil.rmtree(out/'target')
 print(json.dumps({'binary':receipt['binary'],'selected_dependencies':receipt['selected_dependencies']}))
if __name__=='__main__':main()
