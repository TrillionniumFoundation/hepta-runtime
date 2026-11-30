from pathlib import Path
import hashlib,json,os,shutil,stat,sys,time
R=Path("/Users/qianqi/work/hia-runtime-final-integration-20261128-2ac5");S=R/"source-public-file3";C=R/"runtime-rea-mechanical-complete-custody-v1";Q=S/"qualification/runtime-rea-evidence-flow-engine-20261128-2ac5/native-v1"
Q.mkdir(mode=0o700,parents=True);os.umask(0o022);selected=json.loads(sys.argv[1]);start=time.monotonic()
def digest(p):
 h=hashlib.sha256()
 with p.open("rb")as f:
  while b:=f.read(1048576):h.update(b)
 return h.hexdigest()
def read(p):return json.loads(p.read_bytes())
custody=read(C/"terminal.json");assert custody["state"]=="PASS";index=read(C/"index.json");entries={x["path"]:x for x in index["entries"]}
for source,name in((C/"driver.py","capture_complete_originals.py"),(C/"terminal.json","custody-terminal.json"),(C/"index.json","index.json"),(R/"rea-mechanical-source-proof-v1/verify_complete_originals.py","verify_complete_originals.py")):
 target=Q/name;shutil.copyfile(source,target);target.chmod(0o644);assert digest(source)==digest(target)
(Q/"parts").mkdir(mode=0o700)
for row in custody["parts"]:
 source=C/"parts"/row["path"];target=Q/"parts"/row["path"];shutil.copyfile(source,target);target.chmod(0o644)
 assert target.stat().st_size==row["bytes"]and digest(target)==row["sha256"]
sources=[]
for name in selected:
 p=S/name;row=entries["source-public-file3/"+name];assert p.stat().st_size==row["bytes"]and digest(p)==row["sha256"]and stat.S_IMODE(p.stat().st_mode)==row["mode"]
 sources.append({"path":name,"bytes":row["bytes"],"sha256":row["sha256"],"observed_mode":row["mode"],"git_mode":"100644"})
build=read(R/"rea-evidence-flow-engine-native-v1/native-terminal.json");native=read(R/"rea-evidence-flow-engine-qualification-v4/actual/terminal.json");full=read(R/"rea-mechanical-v4-complete-readback-v3/terminal.json")
assert build["passed"]and build["control_count"]==16 and native["state"]==full["state"]=="PASS"
assert native["commands"][0]["exit_code"]==full["reader_wait"]["exit_code"]==0
assert native["commands"][0]["deadline_seconds"]==full["reader_wait"]["deadline_seconds"]==120
assert native["native"]["original_observations"]==full["readback"]["main_observations_recompared"]==200
assert native["native"]["exact_original_success_records"]==full["readback"]["main_success_records_recompared"]==165
assert full["readback"]["frames"]==native["native"]["frames"]==231912
result=dict(schema="hepta.runtime.actual-evidence-mechanical-owner.qualification.v1",scope="private_actual_hia_emitted_closed_fresh_evidence_mechanical_owner",native_construction_qualified=True,native_behavior_qualified=True,mandatory_complete_frame_readback_qualified=True,portable_cas_readback_pending=True,public_qualified=False,default_runtime_qualified=False,whole_runtime_qualified=False,sources=sources,source_compiler_dependency={"commit":"d3e2c90173cf733e42b299d0c4274df4b593a12f","B3_sha256":"bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0","matching_source_cold_qualified":False,"qualification":"development_fixed_point"},mechanical_image=build["result"],native_wait=native["commands"][0],native_summary=native["native"],mandatory_wait=full["reader_wait"],mandatory_summary=full["readback"],cas={"bytes":custody["archive_bytes"],"sha256":custody["archive_sha256"],"files":custody["source_files"],"objects":custody["unique_objects"],"complete_source_bytes":custody["complete_source_bytes"]},evidence_roots={"construction":"rea-evidence-flow-engine-native-v1","actual_v4":"rea-evidence-flow-engine-qualification-v4","mandatory_successor":"rea-mechanical-v4-complete-readback-v3","paircache_equivalence":"rea-mechanical-frame-paircache-equivalence-v1","immutable_reader_equivalence":"rea-mechanical-readback-immutable-equivalence-v1"},preserved_failures=[{"root":"rea-evidence-flow-engine-qualification-v1","scope":"new QA lease marker expectation failed after actual begin"},{"root":"rea-evidence-flow-engine-qualification-v2","scope":"original 120-second product observer timeout; real adopted child was killed and reaped"},{"root":"rea-evidence-flow-engine-qualification-v3","scope":"unchanged product and gzip observer original 120-second timeout"},{"root":"rea-evidence-flow-engine-qualification-v4","scope":"original Linux product PASS; initial mandatory Mac reader timed out under original 120 seconds"},{"root":"rea-mechanical-v4-complete-readback-v2","scope":"new inverse-text quote preflight failed before reader execution"}],semantics={"actual_owned_value":True,"one_time_transfer":True,"actual_edit_and_mremap":True,"copied_private_table":True,"all_images_private_and_held":True,"python_fixture_is_product_worker":False,"default_route_installed":False,"observer_optimizations_have_complete_byte_equivalence":True},original_metadata_not_rewritten=True)
(Q/"qualification.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");(Q/"qualification.json").chmod(0o644)
readme="""# Actual fresh Evidence mechanical owner

This packet qualifies the private HIA-emitted mechanical capability against the unchanged complete 200-observation / 165-success-record scope, a real capacity-growth/moved-mapping case and 45 custody controls. The Linux gate completed in 116.602280 seconds under its original 120-second limit. A separate data-only mandatory reader completed in 115.478801 seconds under its original 120-second limit and reconstructed every one of the 231,912 frames. Original failures remain failures in the archive.

The packet contains every original in the closed source index, including all previous failures, constructor output and workspace, borrowed dependencies, complete native captures and observation-equivalence controls. The private owner performs real acquisition, edit begin/reserve/commit, cleanup and one-time transfer. Its fixture child is explicitly a qualification fixture. Public/default delivery and whole-runtime qualification remain open.

The portable verifier reconstructs the archive from all Git-safe parts and reads every complete CAS object. The index preserves each original path, bytes, mode, SHA256 and original file identity. The qualification file provides exact native and mandatory wait receipts and the current source/image bindings. Original construction metadata is preserved unchanged.
"""
(Q/"README.md").write_text(readme);(Q/"README.md").chmod(0o644)
summary=dict(state="PREPARED",files=6+len(custody["parts"]),part_count=len(custody["parts"]),source_count=len(sources),bytes=custody["archive_bytes"],portable_verifier_sha256=digest(Q/"verify_complete_originals.py"),seconds=time.monotonic()-start)
(C/"package-prepared.json").write_text(json.dumps(summary,sort_keys=True,indent=2)+"\n");print(json.dumps(summary),flush=True)
