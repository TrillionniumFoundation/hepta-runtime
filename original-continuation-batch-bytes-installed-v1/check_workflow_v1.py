"""Mechanically compare the concrete continuation with its exact original workflow."""
from pathlib import Path
import hashlib
import json
import subprocess
import tempfile
import time
import yaml

ROOT=Path(__file__).absolute().parent
VALUES={
 "inputs.runtime-sha":"6f91f697f1025281f428267b1a871d46bc71fdec",
 "inputs.invocation":"47239181793-1",
 "inputs.native-sha256":"8874e133ecdfaa1fa6a49d6c64a0c8f21dc2cf37aba52df1261d039a5cbfb0c0",
 "inputs.native-transport-sha256":"ac9b7ef7a23b7e0912764f4817337b4dd1332f84cb6d1b75c0a0629aabbfc53c",
 "inputs.prepared-sha256":"2f0350629f5c91a614d5b2c96c3858503a790f386219c84d38c52a47c450b425",
 "inputs.prepared-source-sha256":"5845dbf1f45382cbb368bb3d7c112dbb692197ea07caa0316768b1198404d9df",
 "inputs.toolchain-sha256":"81cdf7a629ef29bfa6e3f2510a82c052d82be386ef4042a1362feb0fa8beec58"}
NATIVE={
 "needs.native_collect.outputs.invocation":VALUES["inputs.invocation"],
 "needs.native_collect.outputs.native_sha256":VALUES["inputs.native-sha256"],
 "needs.native_collect.outputs.transport_sha256":VALUES["inputs.native-transport-sha256"],
 "needs.native_collect.outputs.prepared_sha256":VALUES["inputs.prepared-sha256"],
 "needs.native_collect.outputs.prepared_source_sha256":VALUES["inputs.prepared-source-sha256"],
 "needs.native_collect.outputs.toolchain_sha256":VALUES["inputs.toolchain-sha256"]}
SIX={
 "config":"61ad8bac76327b85714bbbd8181d002a28b558721f92bd5b811e5e7df90f99bf",
 "state":"754430630dad81a47be6fdc8e754c8f56e79a8ae59b63554488a8060ff44388d",
 "system":"070237bf87454acd7574d9b410192481c0ab59632a59eab1ce7a130db4180c4b",
 "json":"c6edeeb02ba4072478acb54fe34570c768baed31f7d0891748990b3eb28f8303",
 "storage":"8b94d791a205feeb12b2196d4e786e59fbdda1e51191a1170abdbbf8f1cf2265",
 "services":"44a570a1e4cf4ceadc27ecc282f329da58f690ecf444c9cebd0214668de1ca62"}

def pin(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
         "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def resolve(text,values):
 for key,value in values.items():text=text.replace("${{ "+key+" }}",value)
 return text

def by_name(job):
 result={}
 for step in job["steps"]:
  name=step.get("name",step.get("uses"))
  assert name not in result,name
  result[name]=step
 return result

def strip_selected(run):
 lines=[]
 for line in run.splitlines(keepends=True):
  if any(part in line for part in ("--original-continuation-profile ","--continuation-proof-root ",
                                    "--continuation-job-name ","--continuation-checkout ")):
   continue
  line=line.replace('"$RUNNER_TEMP/hia-continuation-control/hia_native_observer_pipeline.py"',
                    "runtime/.github/scripts/hia_native_observer_pipeline.py")
  lines.append(line)
 return "".join(lines)

def compare_steps(old,new,*,selected=None,installed=False):
 selected=set(selected or ())
 right=by_name(new);records=[]
 for name,before in by_name(old).items():
  after=right[name]
  if name in selected:
   actual=dict(after)
   actual["env"]={k:v for k,v in actual["env"].items() if k!="CONTINUATION_ACTIONS_TOKEN"}
   actual["run"]=strip_selected(actual["run"])
   assert actual==before,("selected original step differs",name)
  elif installed and name=="Run fresh current distribution and both original installed consumers on one SSH owner":
   actual=dict(after);actual["env"]={k:v for k,v in actual["env"].items() if k!="CONTINUATION_ACTIONS_TOKEN"}
   run=actual["run"];first=run.index('python -I -B "$RUNNER_TEMP/hia-continuation-control/hia_native_installed_continuation.py"')
   last=run.index('            --control-source ',first)
   actual["run"]=run[:first]+"python -I -B runtime/.github/scripts/hia_current_native_run.py \\\n"+run[last:]
   assert actual==before,("original installed arguments differ",name)
  elif installed and name=="Retain complete execution archive and original capture outcomes":
   actual=dict(after);actual["with"]=dict(actual["with"])
   for extra in ("${{ runner.temp }}/hia-continuation-deployment.json\n",
                 "${{ runner.temp }}/hia-continuation-control/\n",
                 "${{ runner.temp }}/hia-installed-continuation-private/\n"):
    actual["with"]["path"]=actual["with"]["path"].replace(extra,"")
   assert actual==before,("original installed capture differs",name)
  else:
   assert after==before,("original step changed",name)
  records.append({"name":name,"original_step_sha256":hashlib.sha256(json.dumps(before,sort_keys=True).encode()).hexdigest(),
                  "complete_original_fields_equal_after_explicit_adapter_inverse":True})
 return records

def main():
 started=time.monotonic_ns()
 raw=(ROOT/"candidate-workflow.yml").read_bytes()
 oldraw=(ROOT/"original900-workflow-before.yml").read_bytes()
 reused=(ROOT/"original-group-workflow-before.yml").read_text()
 diff=json.loads((ROOT/"workflow-exact-diff.json").read_text())
 text=oldraw.decode()
 for change in diff["whole_edits"]:
  assert text.count(change["before"])==1;text=text.replace(change["before"],change["after"])
 assert text.encode()==raw
 for change in reversed(diff["whole_edits"]):
  assert text.count(change["after"])==1;text=text.replace(change["after"],change["before"])
 assert text.encode()==oldraw
 actual=yaml.safe_load(raw);original=yaml.safe_load(oldraw)
 jobs=actual["jobs"]
 expected={"transport_controls":5,"transport":10,"archive_controls":5,"original_batch":45,
           "original_bytes":45,"qualify":60,"current_installed":360,"continuation_summary":5}
 assert set(jobs)==set(expected)
 for name,minutes in expected.items():assert jobs[name]["timeout-minutes"]==minutes,(name,minutes)
 assert jobs["archive_controls"]==original["jobs"]["archive_controls"]
 rows={}
 for group in ("batch","bytes"):
  job=yaml.safe_load(resolve(reused,{**VALUES,"inputs.group":group}))["jobs"]["original"]
  job["steps"][0]["if"]="${{ '"+group+"' == 'batch' || '"+group+"' == 'config' }}"
  rows[group]=compare_steps(job,jobs["original_"+group],
      selected={"Execute every complete original recipe in this group"})
  assert jobs["original_"+group]["needs"]=="transport"
 aggregate=yaml.safe_load(resolve(oldraw.decode(),{**NATIVE,**{
      "needs.original_"+k+".outputs.sha256":v for k,v in SIX.items()}}))["jobs"]["qualify"]
 rows["aggregate"]=compare_steps(aggregate,jobs["qualify"],
      selected={"Verify every original group and run quiescent evidence controls"})
 installed=yaml.safe_load(resolve(oldraw.decode(),NATIVE))["jobs"]["current_installed"]
 rows["installed"]=compare_steps(installed,jobs["current_installed"],installed=True)
 manifest=json.loads((ROOT/"transport/manifest.json").read_text())
 assert len(manifest["artifacts"])==23
 assert jobs["transport"]["strategy"]["matrix"]["artifact"]==[r["key"] for r in manifest["artifacts"]]
 assert jobs["transport"]["strategy"]["max-parallel"]==3
 assert jobs["transport"]["strategy"]["fail-fast"] is False
 assert jobs["current_installed"]["needs"]==["transport","qualify"]
 assert jobs["qualify"]["needs"]==["archive_controls","transport","original_bytes","original_batch"]
 assert set(jobs["continuation_summary"]["needs"])==set(jobs)-{"continuation_summary"}
 shells=[]
 for name,job in jobs.items():
  for index,step in enumerate(job["steps"]):
   if "run" not in step:continue
   script=step["run"]
   import re
   script=re.sub(r"\$\{\{.*?\}\}","FROZEN_ACTIONS_VALUE",script)
   result=subprocess.run(["/bin/bash","-n"],input=script.encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
   assert result.returncode==0,(name,index,result.stderr.decode())
   shells.append({"job":name,"step":index,"complete_shell_syntax_exit":result.returncode})
 report={"schema":"hepta.runtime.original-continuation-workflow-mechanical-review.v1","status":"PASS",
         "elapsed_ns":time.monotonic_ns()-started,"budget_seconds":60,"workflow":pin(raw),
         "original900":pin(oldraw),"original_reusable":pin(reused.encode()),
         "whole_workflow_forward_inverse_equal":True,"original_steps":rows,
         "job_minutes":expected,"whole_shell_syntax":shells,"transport_artifacts":23,
         "original_collector_reexecuted":False,"six_completed_groups_reexecuted":False,
         "original_consumer_argument_values_unchanged":True,
         "new_outer_profile_and_explicit_paths_recorded_separately":True,
         "actual_native_or_installed_execution":False}
 assert time.monotonic_ns()-started<60_000_000_000
 (ROOT/"workflow-mechanical-review.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
 print(json.dumps({"status":"PASS","elapsed_ns":report["elapsed_ns"],"compared_steps":{k:len(v)for k,v in rows.items()},"shell_blocks":len(shells)}))
if __name__=="__main__":main()
