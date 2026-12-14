"""Assemble review files and offline suites, without modifying any installation."""
from pathlib import Path
import hashlib,json,shutil,subprocess,sys,types
ROOT=Path(__file__).resolve().parent
subprocess.run([sys.executable,str(ROOT/"prepare_forward_port.py")],check=True,stdout=subprocess.DEVNULL)
sha=lambda data:hashlib.sha256(data).hexdigest()
old=json.loads((ROOT/"release-map-observed.json").read_text())
new_name="research-work-file-d5be5529-20261214"
new_control="research-work-file-control-d5be5529"
new_router="v13-colab-work-file-d5be5529"
home=Path("/home/qian-qi")
jobdir=home/".hepta-colab-releases/20261214-work-file-d5be5529"
controldir=home/".hepta-colab-releases/20261214-work-file-control-d5be5529"
previous=old["job_registry"]["releases"][old["job_registry"]["current"]]
job=ROOT/"bundle/colab"
control=ROOT/"bundle/control"
router=ROOT/"bundle/router"
for target in (control,router):target.mkdir(parents=True,exist_ok=True)
bound=("account_launcher.py","authorize_colab.py","hepta_colab.py","launch_authorization.py","remote_runner.py","resource_profiles.py")
for name in bound:shutil.copyfile(job/name,control/name)
shutil.copyfile(ROOT/"forward_port_candidate/manage_colab.py",control/"manage_colab.py")
new_release={"directory":str(jobdir),"python":previous["python"],"python_sha256":previous["python_sha256"],
             "runner_sha256":sha((job/"remote_runner.py").read_bytes()),
             "files":{p.name:sha(p.read_bytes()) for p in sorted(job.glob("*.py"))}}
def identity(domain,value):
 return sha(domain.encode("ascii")+b"\0"+json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode())
closure={"schema":"hepta-colab-control-release-v1","label":new_control,"base_job_release":new_name,
 "base_job_release_sha256":identity("hepta.colab.job-release.v1",new_release),"directory":str(controldir),
 "python":previous["python"],"python_sha256":previous["python_sha256"],
 "runner_sha256":new_release["runner_sha256"],"files":{p.name:sha(p.read_bytes()) for p in sorted(control.glob("*.py"))}}
closure["sha256"]=identity("hepta.colab.control-closure.v1",closure)
staged=json.loads(json.dumps(old));staged["job_registry"]["releases"][new_name]=new_release
activated=json.loads(json.dumps(staged));activated["job_registry"]["current"]=new_name;activated["control"]=closure
rollback=json.loads(json.dumps(staged))
dispatcher=types.ModuleType("reviewed_dispatcher");sys.modules[dispatcher.__name__]=dispatcher
exec(compile((ROOT/"live_sources/release_dispatcher.py").read_bytes(),"<verified-current-dispatcher>","exec"),dispatcher.__dict__)
for value in (old,staged,activated,rollback):dispatcher._routing_map(value)
proposals=ROOT/"proposals";proposals.mkdir(exist_ok=True)
for name,value in (("stage-registry.json",staged),("activate-registry.json",activated),("rollback-registry.json",rollback)):
 (proposals/name).write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
runtime=json.loads((ROOT/"live_sources/router-runtime-files.json").read_text())
for name,expected in runtime["files"].items():
 source=ROOT/"live_sources"/name
 assert sha(source.read_bytes())==expected,name
 destination=router/name;destination.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(source,destination)
for name in ("hepta_compute_base.py","hepta_compute_adoption.py"):shutil.copyfile(ROOT/"forward_port_candidate"/name,router/name)
bootstrap=(ROOT/"live_sources/bootstrap_fixed.py").read_text()
assert bootstrap.count("v12-colab-live-capacity-6660")==1
bootstrap=bootstrap.replace("v12-colab-live-capacity-6660",new_router)
(router/"bootstrap_fixed.py").write_text(bootstrap)
runtime["files"]={name:sha((router/name).read_bytes()) for name in runtime["files"]}
(router/"runtime-files.json").write_text(json.dumps(runtime,sort_keys=True,indent=2)+"\n")
wrapper=(ROOT/"live_sources/hepta-compute.entrypoint").read_text()
assert wrapper.count("v12-colab-live-capacity-6660")==1
(proposals/"hepta-compute.entrypoint").write_text(wrapper.replace("v12-colab-live-capacity-6660",new_router))
gates={"schema":"pft.r7.release-proposal-preconditions.v1","source_commit":"d5be552929fbb9ddda63ab69c304a4c6596992f8",
 "source_tree":"996e693bd3854d7fcdcbd2bae16d98f89a018284",
 "observed_release_map_sha256":sha((ROOT/"release-map-observed.json").read_bytes()),
 "observed_router_entrypoint_sha256":sha((ROOT/"live_sources/hepta-compute.entrypoint").read_bytes()),
 "unchanged_colab_dispatcher_sha256":sha((ROOT/"live_sources/release_dispatcher.py").read_bytes()),
 "unchanged_colab_entrypoint_sha256":"86ed8ff29df8c3362ec6fd9f014032675d672e7259a9ce9987a55bcd0c8b61c8",
 "new_job_directory":str(jobdir),"new_control_directory":str(controldir),
 "new_router_directory":str(home/".hepta-kaggle-adoption-releases"/new_router),
 "all_registry_structural_and_binding_checks_passed":True,"old_releases_preserved":True,
 "old_jobs_unchanged":True,"unrelated_unknown_runner_preserved_as_independent_debt":True,
 "no_full_history_zero_unknown_gate_added":True,"installed":False,"activated":False,"cloud_dispatched":False,
 "rollback_registry_proposal_condition":"Only before any v2 provisioning/effect exists. Retain the new job-runner mapping even when restoring the old default. Existing v2 effects require a v2-capable control/router and original-identity reconciliation; old resource modules cannot parse them.",
 "rollback_requires_no_v2_effects":True}
(proposals/"preconditions.json").write_text(json.dumps(gates,indent=2)+"\n")
suites=ROOT/"offline_suites";suites.mkdir(exist_ok=True)
for name,origin in (("candidate_colab",job),("baseline_colab",ROOT.parent/"runtime_workfile_patch/base/tools/cloud-compute/colab")):
 dest=suites/name;dest.mkdir(exist_ok=True)
 for source in origin.iterdir():
  if source.is_file():shutil.copyfile(source,dest/source.name)
 shutil.copyfile(ROOT/("forward_port_candidate" if name=="candidate_colab" else "live_sources")/"manage_colab.py",dest/"manage_colab.py")
# The component suites remain exact published tests; only actual live manager is overlaid.
for side,origin in (("router",router),("baseline_router",ROOT/"live_sources")):
 dest=suites/side;dest.mkdir(exist_ok=True)
 for name in runtime["files"]:
  if name.endswith(".py"):
   target=dest/name;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(origin/name,target)
 (dest/"hepta_compute.py").write_text("from hepta_compute_base import *\n")
source_tests=ROOT.parent/"runtime_workfile_patch/candidate/tools/cloud-compute/router"
for name in ("test_hepta_compute.py","test_resource_profiles.py","test_work_file_budget.py"):shutil.copyfile(source_tests/name,suites/"router"/name)
resources=suites/"colab";resources.mkdir(exist_ok=True);shutil.copyfile(job/"resource_profiles.py",resources/"resource_profiles.py")
shutil.copyfile(ROOT/"live_sources/release_dispatcher.py",suites/"dispatcher_current.py")
file_manifest={}
for directory in ("colab","control","router"):
 for p in sorted((ROOT/"bundle"/directory).rglob("*")):
  if p.is_file():
   file_manifest[p.relative_to(ROOT/"bundle").as_posix()]={"bytes":p.stat().st_size,"sha256":sha(p.read_bytes()),"mode":"0600"}
(ROOT/"bundle_manifest.json").write_text(json.dumps({"schema":"pft.r7.reviewable-release-bundle.v1","files":file_manifest,"installed":False},indent=2)+"\n")
print(json.dumps({"source_and_proposal_files":len(file_manifest),"registry_binding_valid":True,"new_release":new_name,"new_control":new_control,"new_router":new_router,"installed":False}))
