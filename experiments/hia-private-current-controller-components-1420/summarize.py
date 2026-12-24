#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Summarize actual original component receipts without publishing private raw paths."""
import argparse,hashlib,json,stat,subprocess,sys
from pathlib import Path
CORE='9a82b6d732ea3458b25f44ca1c5e7a611d092e07';TREE='2db532e7d7aeb2adb1ca565801fc9e9afc00a695'
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def main():
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for n in ('core','tools','stdio','stateful','first-stateful','output'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();h=x.core.resolve();out=x.output.absolute();assert not out.exists()
 git=lambda *a:subprocess.check_output(['git','-C',str(h),*a]);assert git('rev-parse','HEAD').strip().decode()==CORE and git('rev-parse','HEAD^{tree}').strip().decode()==TREE and not git('status','--porcelain')
 results={};policies={}
 for name,folder,script in (('tools',x.tools.resolve(),'tools/build_hia_controller_install_tools.py'),('stdio',x.stdio.resolve(),'tools/qualify_hia_controller_stdio.py'),('stateful',x.stateful.resolve(),'tools/qualify_hia_controller_stateful.py')):
  file=folder/'REPORT.json';raw=file.read_bytes();r=json.loads(raw);source=h/script
  assert pin(source.read_bytes())==pin(git('show','HEAD:'+script))
  for n,want in r['source_inputs'].items():assert pin((h/n).read_bytes())==want
  products={}
  for key,v in r['products'].items():
   f=Path(v['path']);assert f.resolve().is_relative_to(folder) and not f.is_symlink() and pin(f.read_bytes())=={k:v[k] for k in ('bytes','sha256')} and f.read_bytes().startswith(b'\x7fELF')
   products[key]={**pin(f.read_bytes()),'mode':stat.S_IMODE(f.stat().st_mode)}
  allcomp={n:{'produced_sha256':v['produced_sha256'],'status':v['status'],'abi_status':v['abi_status']} for n,v in r['compilation_receipts'].items()}
  assert all(v['status']=='returned' and v['abi_status']==0 for v in allcomp.values())
  a,b=r['compiler_generations'][1:];assert a['produced_sha256']==b['produced_sha256']=='b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96'
  results[name]={'raw_report':pin(raw),'stock_source':{'path':script,**pin(source.read_bytes())},'stock_complete':r['complete'],'captured_source_count':len(r['source_inputs']),'native_compilations':len(allcomp),'native_compilation_results':allcomp,'products':products,'compiler_B1_B2_fixed_point':a['produced_sha256'],'seconds':r['seconds'],'python':r['python'],'original_full_controller_qualified':r['whole_controller_qualified']}
  if name=='tools':assert r['complete'] and len(allcomp)==7 and len(products)==3 and len(r['author_source_join'])==5 and not r['installer_positive_gate_run'] and not r['installer_refusal_gate_run'];results[name].update(author_exact_replays=5,actual_packers=3,installer_run=False)
  elif name=='stdio':
   assert r['complete'] and r['tests']==26 and r['native_calls']==681 and len(allcomp)==8 and len(products)==7 and not r['failures'] and not r['errors'] and not r['skipped'];results[name].update(actual_packers=7,tests=26,native_calls=681,uri_private_buffer_native_calls=r['uri_private_buffer_native_calls'],pending_schema_filters=r['pending_complete_schema_filters'])
  else:
   assert not r['complete'] and r['tests']==58 and len(allcomp)==24 and len(products)==9 and len(r['failures'])==1 and not r['errors'] and not r['skipped']
   f=r['failures'][0];assert 'test_trace_owns_barriers_before_fork_without_an_interpreter' in f[0] and 'PTRACE_TRACEME: Operation not' in f[1] and 'permitted' in f[1] and 'PTRACE_ATTACH' in f[1]
   first=x.first_stateful.resolve();failed=(first/'FAILURE.json').read_bytes();assert b'F_SEAL_SEAL' in failed
   first_products={k:pin((first/'packed'/Path(v['path']).name).read_bytes()) for k,v in r['products'].items()};assert first_products=={k:{q:v[q] for q in ('bytes','sha256')} for k,v in products.items()}
   results[name].update(actual_packers=9,tests=58,passed=57,failed=1,failed_test=f[0],environment_refusal='Actual PTRACE_TRACEME/PTRACE_ATTACH Operation not permitted',first_interpreter_failed_import='fcntl.F_SEAL_SEAL absent; original tests not executed',first_interpreter_failure_receipt=pin(failed),all_nine_first_and_second_elf_bytes_exact=True,original_test_log=pin((folder/'original-tests.log').read_bytes()),pending_behavior_scopes=r['pending_behavior_scopes'])
 roles={'HIA_AGENT_NATIVE_TOOL_CATALOG.json':pin((h/'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json').read_bytes())}
 for n,v in results['stdio']['products'].items():roles['hia-agent-'+n]={k:v[k] for k in ('bytes','sha256')}
 for n,v in results['stateful']['products'].items():
  if n!='controller-install':roles['hia-'+n]={k:v[k] for k in ('bytes','sha256')}
 assert len(roles)==16
 missing=['hia-agent-mcp-input-schema','hia-agent-mcp-response-schema','hia-agent-mcp-proof-schema']
 output={'schema':'hepta.runtime.private-original-controller-components-1420.v1','core':CORE,'tree':TREE,'actual_stock_component_receipts':results,'available_exact_original_store_role_bytes_not_installed':roles,'unavailable_current_g3_schema_roles':missing,'original_store_role_count':19,'actual_present_role_bytes_count':16,'actual_installer_component_assembled':True,'actual_controller_installer_executed':False,'actual_stateful_stock_complete':False,'full_current_controller_qualified':False,'stock_complete_cold_or_g3_qualified':False,'production_activated':False}
 out.write_text(json.dumps(output,sort_keys=True,indent=2)+'\n');print(json.dumps({'tools':results['tools']['stock_complete'],'stdio':results['stdio']['stock_complete'],'stateful':results['stateful']['stock_complete'],'actual_available_role_bytes':len(roles),'missing_schema_roles':missing},sort_keys=True))
if __name__=='__main__':main()
