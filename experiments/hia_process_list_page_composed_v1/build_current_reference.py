#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile original current renderer/SDK, only from isolated exact locked dependencies."""
import argparse,hashlib,json,os,shutil,subprocess,tomllib,types
from pathlib import Path
RUNTIME='a18a0db39a02c1d2ab79e27168cd7b43bcb520d4'
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def require(ok,msg):
 if not ok:raise ValueError(msg)
def git(root,*args):return subprocess.check_output(['git','-C',str(root),*args])
def build(runtime,out,toolchain,registry):
 require(git(runtime,'rev-parse','HEAD').decode().strip()==RUNTIME and not git(runtime,'status','--porcelain'),'Runtime exact source required')
 hia=runtime/'hia'; base=hia/'authoring/public_process_list_page_render_v1'
 original_ref=base/'reference.py'; source=original_ref.read_bytes()
 require(source==git(runtime,'show','HEAD:'+str(original_ref.relative_to(runtime))),'reference helper differs')
 old=types.ModuleType('current_original_page_reference');old.__file__=str(original_ref);exec(compile(source,str(original_ref),'exec',dont_inherit=True),old.__dict__)
 originals={}
 for name in old.ORIGINALS:
  raw=(runtime/name).read_bytes();require(raw==git(runtime,'show','HEAD:'+name),'current original source differs '+name);originals[name]=raw
 require(hashlib.sha1(b'blob '+str(len(originals['src/mcp/runtime/jobs_inventory_cache.rs'])).encode()+b'\0'+originals['src/mcp/runtime/jobs_inventory_cache.rs']).hexdigest()==old.ORIGINALS['src/mcp/runtime/jobs_inventory_cache.rs'],'complete original renderer source changed')
 package_dir=hia/'authoring/public_process_list_page_v1/wire_reference'
 package={n:(package_dir/n).read_bytes() for n in ('Cargo.toml','Cargo.lock')}
 require(pin(package['Cargo.toml'])['sha256']=='6f0f82f56d72afe612262e27ac5695caed272fc8775a183634937091de2ce591','original SDK reference manifest differs')
 require(pin(package['Cargo.lock'])['sha256']=='532f4ada3efcf49b00af0e4284297050df2a6ce2dd09550b6751a38c1ac38245','original SDK reference lock differs')
 actual=tomllib.loads(originals['Cargo.toml'].decode());selected=tomllib.loads(package['Cargo.toml'].decode())
 for name in ('serde','serde_json','rmcp'):
  expected=actual['dependencies'][name];loc=selected['dependencies'][name]
  require(loc['version']=='='+expected['version'] and loc.get('features',[])==expected.get('features',[]) and loc.get('default-features',True)==expected.get('default-features',True),'original SDK dependency config differs '+name)
 def key(v):return tuple(v.get(n) for n in ('name','version','source','checksum'))
 upstream={key(v) for v in tomllib.loads(originals['Cargo.lock'].decode())['package']}
 deps=[v for v in tomllib.loads(package['Cargo.lock'].decode())['package'] if v['name']!='hia-page-wire-reference']
 require(len(deps)==102 and all(key(v) in upstream for v in deps),'original locked SDK dependency identities differ')
 # The original exact template and unchanged extraction helper produce an
 # ordinary Rust reference, not an emulation of the renderer or SDK.
 template=(base/'reference.rs.in').read_bytes()
 require(template==git(runtime,'show','HEAD:'+str((base/'reference.rs.in').relative_to(runtime))),'original reference template changed')
 definitions={}
 for label,name,marker in [('EXECUTION_MODE','config.rs','pub enum ExecutionMode'),('INVENTORY_ROW','jobs.rs','struct InventoryRow'),('OBSERVATION','jobs_inventory_cache.rs','struct ObservationInterval'),('CONTENT','jobs_inventory_source.rs','struct ContentObservation'),('CAPTURE','jobs_inventory_capture.rs','struct CaptureInterval'),('RENDER_WITH_LEASE','jobs_inventory_cache.rs','fn render_with_lease(')]:
  definitions[label]=old.block(originals['src/mcp/runtime/'+name].decode(),marker)
 compiled=template.decode()
 for label,definition in definitions.items():
  marker='__ORIGINAL_'+label+'__';require(compiled.count(marker)==1,'source extraction anchor');compiled=compiled.replace(marker,definition)
 require('__ORIGINAL_' not in compiled,'unresolved original source')
 compiled=compiled.encode();out.mkdir(mode=0o700,parents=True,exist_ok=False)
 oracle=out/'rust-reference';(oracle/'src').mkdir(parents=True)
 for name,raw in package.items():(oracle/name).write_bytes(raw)
 (oracle/'src/main.rs').write_bytes(compiled)
 # Copy only local archive/index bytes into an independent Cargo home; never
 # install or write into the shared source registry or build cache.
 home=out/'cargo-home';reg=home/'registry';reg.mkdir(parents=True)
 shutil.copytree(registry/'index',reg/'index')
 cache_src=next((registry/'cache').iterdir());cache_dst=reg/'cache'/cache_src.name;cache_dst.mkdir(parents=True)
 archives=[];missing=[]
 for d in deps:
  n=d['name']+'-'+d['version']+'.crate';p=cache_src/n
  if not p.is_file():missing.append(n);continue
  raw=p.read_bytes();require(hashlib.sha256(raw).hexdigest()==d['checksum'],'archive checksum differs '+n);(cache_dst/n).write_bytes(raw);archives.append((n,pin(raw)))
 rust=toolchain/'rustc';cargo=toolchain/'cargo'
 version=subprocess.check_output([str(rust),'--version']).decode().strip();require(version.startswith('rustc 1.95.0 '),'wrong Rust')
 env=os.environ.copy();env.update(CARGO_HOME=str(home),CARGO_TARGET_DIR=str(out/'target'),RUSTC=str(rust),PATH=str(toolchain)+os.pathsep+env.get('PATH',''),CARGO_INCREMENTAL='0',CARGO_PROFILE_DEV_DEBUG='0',CARGO_BUILD_JOBS='2')
 result=subprocess.run([str(cargo),'build','--locked','--offline','--manifest-path',str(oracle/'Cargo.toml')],env=env,capture_output=True,timeout=300)
 (out/'rust-build.stdout').write_bytes(result.stdout);(out/'rust-build.stderr').write_bytes(result.stderr)
 require(result.returncode==0,'original SDK compile failed: '+result.stderr.decode(errors='replace')[-4000:])
 require((oracle/'Cargo.lock').read_bytes()==package['Cargo.lock'],'original lock changed')
 binary=out/'reference-rust';shutil.copy2(out/'target/debug/hia-page-wire-reference',binary)
 receipt={'source':pin(compiled),'binary':pin(binary.read_bytes()),'rustc':version,'dependencies':len(deps),'missing_inactive_archives':missing,'actual_archive_checksums':dict(archives),'original_source_files':{n:pin(raw) for n,raw in originals.items()},'definitions':{n:pin(raw.encode()) for n,raw in definitions.items()},'package':{n:pin(raw) for n,raw in package.items()},'original_source_helper':pin(source),'template':pin(template),'original_runtime':RUNTIME,'complete_original_render_file_equal_historical':True,'original_locked_dependency_identities_equal':True,'separate_cargo_home_target':True}
 (out/'RECEIPT.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
 # Retain exact source, lock, logs and executable, remove only disposable own target/cache.
 shutil.rmtree(out/'target');shutil.rmtree(home)
 print(json.dumps({'source':receipt['source'],'binary':receipt['binary'],'dependencies':len(deps),'checked_archives':len(archives),'inactive_missing':missing,'rustc':version},sort_keys=True))
if __name__=='__main__':
 import sys
 require(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use python3 -I -B')
 p=argparse.ArgumentParser()
 for n in ('runtime','output','toolchain','registry'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();build(a.runtime.resolve(strict=True),a.output.absolute(),a.toolchain.resolve(strict=True),a.registry.resolve(strict=True))
