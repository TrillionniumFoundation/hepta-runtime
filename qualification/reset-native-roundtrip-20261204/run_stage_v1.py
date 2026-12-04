from pathlib import Path
import os,json,hashlib,subprocess,time,tarfile,shutil,platform
old=Path('/home/qian-qi/work/wsp-reset-native-guard-20261204-v1')
root=Path('/home/qian-qi/work/wsp-reset-roundtrip-20261204-v1')
archive=Path('/home/qian-qi/work/wsp-reset-roundtrip-stage-20261204-v1.tar.gz')
expected={"qualification/reset-native-roundtrip-20261204/PLAN.md":{"bytes":4457,"sha256":"25f42faf4d63a910ddf4b5a277a3a7581db4592c499b84d752aa4c4d8e95b48b"},"src/mcp/runtime/effect_owner_fence_tests.rs":{"bytes":35567,"sha256":"edfb1158686a6922f8e70fa6b5b3c1b8d3b248c14e05e46c0035f7dd908ebec8"},"src/mcp/server.rs":{"bytes":197229,"sha256":"76a4f021ee1b36cc1cea74ce9b12bd514023f6639e4fb532464c698efae5c9f3"},"src/mcp/weight_artifact_reset.rs":{"bytes":7443,"sha256":"41ce7f3341aaf02d702bbcebeb0790fbf741680f53b4039f55b979c04f855d09"},"src/mcp/weight_artifact_reset_roundtrip.rs":{"bytes":6485,"sha256":"90469815ef7cc282e0bbad298b01216598e73f8d6749c65957c8a2a11dfda503"},"src/mcp/weight_guard_journal.rs":{"bytes":31242,"sha256":"07635ae392135f16e414bea794310106b9ea7b61c4398bef80552f3b00d6178c"},"src/mcp/weight_reset.rs":{"bytes":8039,"sha256":"90b852a2c64c99b0e0bdd1fde9a2073f2874c7ce5688c3af16059e72fa32c18a"},"src/mcp/weight_reset_roundtrip.rs":{"bytes":6736,"sha256":"f025ce5fd02c1fc688551da63241b69a4aa96439e06519a28bcda09d6dfd0a23"},"src/mcp/weight_reset_roundtrip_crash_tests.rs":{"bytes":9544,"sha256":"3704c2677e220d2c7d7171dd1bc37c5fb2b4f781790b8a2ae00ffd57fc42f4f1"},"src/mcp/weight_reset_roundtrip_tests.rs":{"bytes":12787,"sha256":"1184445715ed4090b1c05ba71058d864c48f096795284cb95edfcdce8d7ffa8a"},"src/mcp/weight_reset_tests.rs":{"bytes":8990,"sha256":"354b02c49375a66cd5b294e2653eb8bd59518dff3ebd27e574c95255d6907e12"},"src/mcp/weight_reset_transaction.rs":{"bytes":9916,"sha256":"e07927a06f5b4c252d29631eda436e6b35ffd5d3da3adf064f0d59c93d0e8566"},"src/mcp/weight_reset_transaction_records.rs":{"bytes":5926,"sha256":"b166685a253a433768ecace283adb7c59fe9439e3dea75ea9fa3f2466a0f7922"}}
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def manifest(base):return {str(p.relative_to(base)):{'bytes':p.stat().st_size,'sha256':digest(p)} for p in sorted(base.rglob('*')) if p.is_file()}
assert digest(archive)=='34570fa684dbd94cb4036b2876c81434e89606d26149f6f1bc52f4f75e057c4e'
assert digest(old/'SOURCE_MANIFEST_V4.json')=='6f99ee0b353ecbe43b1a429c91581b600674cc5bcec5c57a354ac13f976f769b'
assert manifest(old/'source')==json.loads((old/'SOURCE_MANIFEST_V4.json').read_text())
assert not root.exists()
started=time.perf_counter()
root.mkdir(mode=0o700)
(root/'tmp').mkdir(mode=0o700)
shutil.copytree(old/'source',root/'source',symlinks=True)
source=root/'source'
assert not any(p.is_symlink() for p in source.rglob('*'))
with tarfile.open(archive,'r:gz') as t:
 assert set(t.getnames())==set(expected) and all(m.isfile() for m in t.getmembers())
 t.extractall(source,filter='data')
assert all({'bytes':(source/n).stat().st_size,'sha256':digest(source/n)}==v for n,v in expected.items())
before=manifest(source)
env=dict(os.environ,TMPDIR=str(root/'tmp'))
env['PATH']='/home/qian-qi/.cargo/bin:'+env.get('PATH','')
fmt=subprocess.run(['/home/qian-qi/.cargo/bin/cargo','+1.95.0','fmt','--all'],cwd=source,env=env,capture_output=True,timeout=60)
(root/'format-v1.stdout').write_bytes(fmt.stdout)
(root/'format-v1.stderr').write_bytes(fmt.stderr)
assert fmt.returncode==0,fmt.stderr.decode()[-6000:]
after=manifest(source)
assert set(after)==set(before)
assert all(after[n]==v for n,v in before.items() if n not in expected)
(root/'SOURCE_MANIFEST_V1.json').write_text(json.dumps(after,sort_keys=True,indent=2)+'\n')
with tarfile.open(root/'formatted-changes-v1.tar.gz','w:gz') as t:
 for n in sorted(expected):t.add(source/n,arcname=n,recursive=False)
copy=subprocess.run(['/usr/bin/cp','--reflink=auto','-a',str(old/'target'),str(root/'target')],capture_output=True,timeout=160)
(root/'cache-copy-v1.stderr').write_bytes(copy.stderr)
assert copy.returncode==0,copy.stderr.decode()[-2000:]
receipt={'schema':'hepta.reset-roundtrip.stage.v1','status':'PASS','elapsed_seconds':time.perf_counter()-started,
 'source_manifest_sha256':digest(root/'SOURCE_MANIFEST_V1.json'),'source_files':len(after),
 'input_archive_sha256':digest(archive),'formatted_changes_sha256':digest(root/'formatted-changes-v1.tar.gz'),
 'formatted_changes_bytes':(root/'formatted-changes-v1.tar.gz').stat().st_size,
 'base_commit':'050d736c409bb09147ec37cbcc2b3728fd7a2501','old_source_unchanged':manifest(old/'source')==json.loads((old/'SOURCE_MANIFEST_V4.json').read_text()),
 'old_qualified_binary_sha256':digest(old/'qualified-cli-v1/hepta-runtime'),'target_private_copy_not_hardlinked_to_old':(root/'target/debug/hepta-runtime').stat().st_ino != (old/'target/debug/hepta-runtime').stat().st_ino,
 'hostname':platform.node(),'live_services_modified':False}
(root/'STAGE_V1.json').write_text(json.dumps(receipt,indent=2)+'\n')
print(json.dumps(receipt))
