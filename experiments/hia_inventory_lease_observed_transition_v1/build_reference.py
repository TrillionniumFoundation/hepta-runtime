#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile unchanged original stateful lease methods with actual observed monotonic clock."""
import argparse,hashlib,json,os,shutil,subprocess,sys,tomllib,types
from pathlib import Path
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def require(ok,msg):
 if not ok:raise ValueError(msg)
def run(r,prior,out,toolchain,registry):
 a=types.ModuleType('lease_author');a.__file__=str(Path(__file__).with_name('author.py'));exec(compile(Path(a.__file__).read_bytes(),a.__file__,'exec',dont_inherit=True),a.__dict__)
 require(a.git(r,'rev-parse','HEAD').decode().strip()==a.RUNTIME and not a.git(r,'status','--porcelain'),'exact Runtime')
 cache=a.capture(r,a.CACHE);source=a.capture(r,a.SOURCE);jobs=a.capture(r,a.JOBS);original_lock=a.capture(r,'Cargo.lock')
 defs={}
 for n,text,marker in [('INVENTORY_LIMITS',jobs,'struct InventoryLimits'),('INVENTORY_DEFAULT',jobs,'impl Default for InventoryLimits'),('LEASE',cache,'struct Lease'),('OBSERVATION',cache,'struct ObservationInterval'),('SOURCE_INVALIDATED',source,'fn invalidated(&self)'),('MEMBERSHIP_CAPTURE',source,'fn membership_capture(&self)'),('WITH_LEASE_FENCE',source,'fn with_lease_fence<T>('),('BUDGET_STRUCT',source,'struct Budget'),('BUDGET_DISPLAY',source,'impl std::fmt::Display for SourceTimeBudgetExceeded'),('BUDGET_CHECK',source,'fn check(&self)'),('EXPIRED',cache,'fn expired(&self'),('LEASE_STATUS',cache,'fn lease_status('),('LEASE_VALUE',cache,'fn lease_value('),('CONSUME',cache,'fn consume_validation<T>(')]:
  defs[n]=a.block(text.decode(),marker)
 template=Path(__file__).with_name('reference.rs.in').read_bytes();compiled=template.decode()
 for n,v in defs.items():
  marker='__'+n+'__';require(compiled.count(marker)==1,'marker mismatch '+n);compiled=compiled.replace(marker,v)
 require('__' not in compiled,'unresolved source')
 pbase=prior/'reference';receipt=json.loads((prior/'RECEIPT.json').read_bytes())
 package={n:(pbase/n).read_bytes() for n in ('Cargo.toml','Cargo.lock')}
 require(receipt['runtime']==a.RUNTIME and receipt['all_identities_match_original_runtime_lock'] and pin(package['Cargo.toml'])==receipt['manifest'] and pin(package['Cargo.lock'])==receipt['lock'],'prior exact isolated lock mismatch')
 def key(v):return tuple(v.get(n) for n in ('name','version','source','checksum'))
 old={key(v) for v in tomllib.loads(original_lock.decode())['package']};deps=[v for v in tomllib.loads(package['Cargo.lock'].decode())['package'] if v['name']!='hia-inventory-fingerprint-reference'];require(len(deps)==38 and all(key(v) in old for v in deps),'original package lock identity mismatch')
 out.mkdir(mode=0o700,parents=True,exist_ok=False);p=out/'reference';(p/'src').mkdir(parents=True)
 for n,b in package.items():(p/n).write_bytes(b)
 (p/'src/main.rs').write_text(compiled)
 home=out/'cargo-home';reg=home/'registry';reg.mkdir(parents=True);shutil.copytree(registry/'index',reg/'index');src=next((registry/'cache').iterdir());dest=reg/'cache'/src.name;dest.mkdir(parents=True)
 archives={};missing=[]
 for d in deps:
  name=d['name']+'-'+d['version']+'.crate';f=src/name
  if not f.is_file():missing.append(name);continue
  raw=f.read_bytes();require(pin(raw)['sha256']==d['checksum'],'archive checksum mismatch '+name);(dest/name).write_bytes(raw);archives[name]=pin(raw)
 rust=toolchain/'rustc';cargo=toolchain/'cargo';version=subprocess.check_output([str(rust),'--version']).decode().strip();require(version.startswith('rustc 1.95.0 '),'wrong Rust')
 env=os.environ.copy();env.update(CARGO_HOME=str(home),CARGO_TARGET_DIR=str(out/'target'),RUSTC=str(rust),PATH=str(toolchain)+os.pathsep+env.get('PATH',''),CARGO_INCREMENTAL='0',CARGO_PROFILE_DEV_DEBUG='0',CARGO_BUILD_JOBS='2')
 result=subprocess.run([str(cargo),'build','--locked','--offline','--manifest-path',str(p/'Cargo.toml')],env=env,capture_output=True,timeout=300)
 (out/'rust-build.stdout').write_bytes(result.stdout);(out/'rust-build.stderr').write_bytes(result.stderr)
 require(result.returncode==0,'exact original lease oracle compile failed '+result.stderr.decode(errors='replace')[-4000:])
 require((p/'Cargo.lock').read_bytes()==package['Cargo.lock'],'exact derived lock changed')
 exe=out/'reference-rust';shutil.copy2(out/'target/debug/hia-inventory-fingerprint-reference',exe)
 rec={'runtime':a.RUNTIME,'rustc':version,'source':pin(compiled.encode()),'binary':pin(exe.read_bytes()),'original_inputs':{a.CACHE:pin(cache),a.SOURCE:pin(source),a.JOBS:pin(jobs)},'original_definitions':{n:pin(v.encode()) for n,v in defs.items()},'template':pin(template),'derived_exact_lock':pin(package['Cargo.lock']),'original_lock':pin(original_lock),'selected_dependencies':len(deps),'verified_archives':archives,'unused_missing_archives':missing,'all_dependencies_match_original_lock':True,'scope':'unchanged actual original lease consumption, expiry, status/value, with_lease_fence sequence and budget on real Mutex/AtomicBool, observation-only real std monotonic clock; physical gate/directory/source proof return facts explicitly projected'}
 (out/'RECEIPT.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n')
 shutil.rmtree(out/'target');shutil.rmtree(home);print(json.dumps({'source':rec['source'],'binary':rec['binary'],'dependencies':len(deps),'checked_archives':len(archives)},sort_keys=True))
if __name__=='__main__':
 require(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use python3 -I -B')
 p=argparse.ArgumentParser()
 for n in ('runtime','prior','output','toolchain','registry'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();run(x.runtime.resolve(strict=True),x.prior.resolve(strict=True),x.output.absolute(),x.toolchain.resolve(strict=True),x.registry.resolve(strict=True))
