#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile actual original private pending worker/cache/claim lifecycle on projected work."""
import argparse,hashlib,json,os,shutil,subprocess,sys,tomllib,types
from pathlib import Path
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def require(ok,msg):
 if not ok:raise ValueError(msg)
def run(r,prior,out,toolchain,registry):
 a=types.ModuleType('pending_author');a.__file__=str(Path(__file__).with_name('author.py'));exec(compile(Path(a.__file__).read_bytes(),a.__file__,'exec',dont_inherit=True),a.__dict__)
 require(a.git(r,'rev-parse','HEAD').decode().strip()==a.RUNTIME and not a.git(r,'status','--porcelain'),'exact Runtime')
 paths={'pending':a.PENDING,'cache':a.CACHE,'source':'src/mcp/runtime/jobs_inventory_source.rs','jobs':'src/mcp/runtime/jobs.rs','config':'src/mcp/runtime/config.rs','capture':'src/mcp/runtime/jobs_inventory_capture.rs'}
 sources={k:a.capture(r,v) for k,v in paths.items()};old_lock=a.capture(r,'Cargo.lock')
 defs={}
 selections={
 'jobs': [('INVENTORY_LIMITS','struct InventoryLimits'),('INVENTORY_DEFAULT','impl Default for InventoryLimits'),('INVENTORY_ROW','struct InventoryRow'),('NOW_MS','fn now_ms()'),('INVENTORY_DIGEST','fn inventory_snapshot_digest<T: Serialize>(')],
 'config':[('EXECUTION_MODE','pub enum ExecutionMode')],
 'cache':[('OBSERVATION','struct ObservationInterval'),('OBSERVATION_FINISH','fn finish(started_unix_ms'),('LEASE','struct Lease'),('SNAPSHOT','struct Snapshot'),('EXPIRED','fn expired(&self'),('LEASE_STATUS','fn lease_status('),('LEASE_VALUE','fn lease_value('),('CONSUME_VALIDATION','fn consume_validation<T>('),('SNAPSHOT_BYTES','fn bytes(&self)'),('SNAPSHOT_CACHE','struct SnapshotCache'),('PRUNE','fn prune('),('LOOKUP','fn lookup('),('INSERT','fn insert('),('RANDOM_TOKEN','fn random_token('),('SNAPSHOT_FROM_ROWS','fn snapshot_from_rows('),('RENDER','fn render('),('PREPARE_VALIDATION','fn prepare_validation_page(')],
 'source':[('CONTENT_OBSERVATION','struct ContentObservation'),('SOURCE_INVALIDATED','fn invalidated(&self)'),('MEMBERSHIP_CAPTURE','fn membership_capture(&self)'),('CONTENT_METHOD','fn content_observation(&self)'),('RECORD_COUNT','fn record_count(&self)'),('WITH_LEASE_FENCE','fn with_lease_fence<T>('),('BUDGET_STRUCT','struct Budget'),('BUDGET_DISPLAY','impl std::fmt::Display for SourceTimeBudgetExceeded'),('BUDGET_CHECK','fn check(&self)')],
 'capture':[('CAPTURE_INTERVAL','struct CaptureInterval')],
 'pending':[('WORK','enum Work'),('COMPLETED','enum Completed'),('DEADLINE','fn deadline(&self)'),('STATE','enum State'),('PENDING','struct Pending'),('FINISHED','fn finished('),('PENDING_EXPIRED','fn expired('),('RESERVED_BYTES','fn reserved_bytes('),('PENDING_NEW','fn new('),('PENDING_RESPONSE','fn response('),('REMOVE_IDLE','fn remove_idle_entry('),('ADMIT','fn admit('),('RESERVE','fn reserve('),('SHRINK','fn shrink_after_drop('),('RETIRE','fn retire('),('WORKER_BODY','fn worker_body('),('START','fn start('),('START_OBSERVATION','fn start_observation('),('START_VALIDATION','fn start_validation('),('CONSUME_OBSERVATION','fn consume_observation('),('RESUME','fn resume(')]
 }
 for k,rows in selections.items():
  text=sources[k].decode()
  for label,marker in rows:defs[label]=a.block(text,marker)
 # Preserve the actual original start-once/deadline prefix of physical run_work,
 # then stop before actual source scanning. Explicit barrier fixture supplies
 # already-observed typed completion only; source ownership remains unproved.
 text=sources['pending'].decode();i=text.index('\tlet started = Instant::now();',text.index('fn run_work('));j=text.index('\n\tloop {',i);defs['WORK_PREFIX']=text[i:j]
 template=Path(__file__).with_name('reference.rs.in').read_bytes();compiled=template.decode()
 for n,v in defs.items():
  marker='__'+n+'__';require(compiled.count(marker)==1,'marker mismatch '+n);compiled=compiled.replace(marker,v)
 require('__' not in compiled,'unresolved marker')
 pbase=prior/'reference';receipt=json.loads((prior/'RECEIPT.json').read_bytes())
 package={n:(pbase/n).read_bytes() for n in ('Cargo.toml','Cargo.lock')}
 require(receipt['runtime']==a.RUNTIME and receipt['all_dependencies_match_original_lock'] and pin(package['Cargo.lock'])==receipt['derived_exact_lock'],'prior exact lock mismatch')
 def key(v):return tuple(v.get(n) for n in ('name','version','source','checksum'))
 original={key(v) for v in tomllib.loads(old_lock.decode())['package']};deps=[v for v in tomllib.loads(package['Cargo.lock'].decode())['package'] if v['name']!='hia-inventory-fingerprint-reference'];require(len(deps)==38 and all(key(v) in original for v in deps),'original lock identity mismatch')
 out.mkdir(mode=0o700,parents=True,exist_ok=False);p=out/'reference';(p/'src').mkdir(parents=True)
 for n,b in package.items():(p/n).write_bytes(b)
 (p/'src/main.rs').write_text(compiled)
 home=out/'cargo-home';reg=home/'registry';reg.mkdir(parents=True);shutil.copytree(registry/'index',reg/'index');src=next((registry/'cache').iterdir());dest=reg/'cache'/src.name;dest.mkdir(parents=True)
 archives={};missing=[]
 for d in deps:
  n=d['name']+'-'+d['version']+'.crate';f=src/n
  if not f.is_file():missing.append(n);continue
  raw=f.read_bytes();require(pin(raw)['sha256']==d['checksum'],'archive checksum mismatch '+n);(dest/n).write_bytes(raw);archives[n]=pin(raw)
 rust=toolchain/'rustc';cargo=toolchain/'cargo';version=subprocess.check_output([str(rust),'--version']).decode().strip();require(version.startswith('rustc 1.95.0 '),'wrong Rust')
 env=os.environ.copy();env.update(CARGO_HOME=str(home),CARGO_TARGET_DIR=str(out/'target'),RUSTC=str(rust),PATH=str(toolchain)+os.pathsep+env.get('PATH',''),CARGO_INCREMENTAL='0',CARGO_PROFILE_DEV_DEBUG='0',CARGO_BUILD_JOBS='2')
 proc=subprocess.run([str(cargo),'build','--locked','--offline','--manifest-path',str(p/'Cargo.toml')],env=env,capture_output=True,timeout=300)
 (out/'rust-build.stdout').write_bytes(proc.stdout);(out/'rust-build.stderr').write_bytes(proc.stderr)
 require(proc.returncode==0,'actual original private pending oracle compile failed '+proc.stderr.decode(errors='replace')[-4000:])
 require((p/'Cargo.lock').read_bytes()==package['Cargo.lock'],'exact projected lock changed')
 exe=out/'reference-rust';shutil.copy2(out/'target/debug/hia-inventory-fingerprint-reference',exe)
 rec={'runtime':a.RUNTIME,'rustc':version,'source':pin(compiled.encode()),'binary':pin(exe.read_bytes()),'original_inputs':{paths[k]:pin(v) for k,v in sources.items()},'original_definitions':{n:pin(v.encode()) for n,v in defs.items()},'template':pin(template),'derived_exact_lock':pin(package['Cargo.lock']),'original_lock':pin(old_lock),'selected_dependencies':len(deps),'verified_archives':archives,'unused_missing_archives':missing,'all_dependencies_match_original_lock':True,'scope':'actual unchanged original pending/cache/lease lifecycle on real private background thread JoinHandle, mutex and Arc state; explicit source-work fixture adapter; actual externally compiled original typed renderer SDK adapter; no physical source custody or user job mutation'}
 (out/'RECEIPT.json').write_text(json.dumps(rec,sort_keys=True,indent=2)+'\n');shutil.rmtree(out/'target');shutil.rmtree(home)
 print(json.dumps({'source':rec['source'],'binary':rec['binary'],'dependencies':len(deps),'verified_archives':len(archives),'original_definitions':len(defs)},sort_keys=True))
if __name__=='__main__':
 require(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use python3 -I -B');p=argparse.ArgumentParser()
 for n in ('runtime','prior','output','toolchain','registry'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();run(x.runtime.resolve(strict=True),x.prior.resolve(strict=True),x.output.absolute(),x.toolchain.resolve(strict=True),x.registry.resolve(strict=True))
