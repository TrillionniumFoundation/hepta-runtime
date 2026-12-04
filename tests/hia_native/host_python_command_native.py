#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Replay the complete original physical command gate with either retained or Python-time input."""
from pathlib import Path
from hashlib import sha256
import ctypes,importlib.util,json,os,signal,struct,subprocess,sys,time
def main():
 argv=sys.argv[1:];index=argv.index('--profile');profile=argv[index+1];del argv[index:index+2];assert profile in['legacy','python']
 def arg(name):return Path(argv[argv.index('--'+name)+1])
 runtime=arg('runtime');output=arg('output');test=runtime/'tests/hia_native/host_observation_command_native.py';driver=runtime/'tests/hia_native/host_observation_command_driver.py';before=test.read_bytes();driver_before=driver.read_bytes()
 assert sha256(before).hexdigest()=='6c2a40f44299ea5d0d799c3f966eee6cfdeafc040d86693252d6d902dad11b01'
 assert sha256(driver_before).hexdigest()=='8634f0f8ad78aaa69018d9d7a15d0292a8b4932d8cff2a5456f908f97466e719'
 sys.path.insert(0,str(runtime/'tests/hia_native'));import host_observation_command_driver as d
 original=d.Command
 if profile=='python':
  class PythonCommand(original):
   @staticmethod
   def request(args,env,timeout_ns,stdin=None):
    wire=bytearray(original.request(args,env,timeout_ns,stdin));seconds=timeout_ns/1e9
    assert round(seconds*1e9)==timeout_ns
    struct.pack_into('<Q',wire,0,d.WORD('HOBCTQ01'));struct.pack_into('<d',wire,64,seconds)
    return bytes(wire)
  d.Command=PythonCommand
 spec=importlib.util.spec_from_file_location('complete_original_command_qualification',test);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
 sys.argv=[str(test),*argv];module.main()
 result=json.loads((output/'report.json').read_bytes());assert result['status']=='PASS'and result['actual_complete_raw_subprocess_cases']==74 and result['malformed_requests']==146
 extra=[]
 if profile=='python':
  manifest=arg('manifest');children=arg('children');library=arg('library');manifest_sha=argv[argv.index('--manifest-sha256')+1];library_sha=argv[argv.index('--library-sha256')+1]
  c=d.Command(runtime,manifest,manifest_sha,children,library,library_sha)
  try:
   cases=[
    ('closed-pipes-reap-7',[b'/bin/sh',b'-c',b'exec 1>&- 2>&-; /usr/bin/sleep .025; exit 7'],.5,False),
    ('ignored-sigchld-exit',[b'/bin/sh',b'-c',b'exec 1>&- 2>&-; /usr/bin/sleep .02; exit 7'],.5,True),
    ('ignored-sigchld-spawn',[b'/nonexistent/hia-python-time-fixture'],.5,True),
    ('ignored-sigchld-timeout',[b'/bin/sh',b'-c',b'exec 1>&- 2>&-; exec /usr/bin/sleep .3'],.02,True)]
   for name,args,timeout,ignored in cases:
    handler=signal.getsignal(signal.SIGCHLD)
    if ignored:signal.signal(signal.SIGCHLD,signal.SIG_IGN)
    try:
     env={b'PATH':b'/usr/bin:/bin',b'LC_ALL':b'C'};wire=c.request(args,env,round(timeout*1e9));got=c.run(wire)
     try:
      old=subprocess.run(args,env=env,capture_output=True,timeout=timeout)
      expected={'kind':'complete','code':old.returncode,'stdout':old.stdout.hex(),'stderr':old.stderr.hex()}
      assert got['words'][2:4]==(0,0)and os.waitstatus_to_exitcode(got['words'][4])==old.returncode
      assert got['stdout']==old.stdout and got['stderr']==old.stderr
     except subprocess.TimeoutExpired:
      expected={'kind':'timeout'};assert got['words'][2:4]==(2,0)
     except OSError as error:
      expected={'kind':'spawn','errno':error.errno};assert got['words'][2:4]==(1,error.errno)
     destination=output/name;destination.mkdir();(destination/'input.bin').write_bytes(wire);(destination/'frame.bin').write_bytes(got['frame']);(destination/'workspace.bin').write_bytes(got['workspace']);(destination/'output.bin').write_bytes(got['output'])
     row={'name':name,'expected':expected,'frame':list(got['words']),'complete_workspace_sha256':sha256(got['workspace']).hexdigest(),'complete_output_sha256':sha256(got['output']).hexdigest()}
     (destination/'report.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n');extra.append(row)
    finally:
     if ignored:signal.signal(signal.SIGCHLD,handler)
  finally:c.close()
 assert test.read_bytes()==before and driver.read_bytes()==driver_before
 receipt={'schema':'hepta.runtime.host-python-command.physical-profile.v1','passed':True,'profile':profile,'complete_original_test_source_unchanged':sha256(before).hexdigest(),'complete_original_driver_source_unchanged':sha256(driver_before).hexdigest(),'original_cases':74,'original_malformed_controls':146,'original_report_sha256':sha256((output/'report.json').read_bytes()).hexdigest(),'extra_real_cases':extra,'all_virtual_float_timing_boundaries_qualified':False,'public_host_qualified':False}
 (output/'profile.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in receipt.items()if k!='extra_real_cases'}),flush=True)
if __name__=='__main__':main()
