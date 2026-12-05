#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Rebind the complete original 13-case fixture to the retained exec-FD branch."""
from pathlib import Path
import argparse,hashlib,json,subprocess,time
PIN=lambda p:dict(bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest())
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['source','original-build','owner-build','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();s=a.source.resolve();old=a.original_build.resolve();owner=a.owner_build.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);fixture=out/'fixtures';fixture.mkdir()
 original=json.loads((old/'BUILD.json').read_bytes());assert original['passed']and original['complete_direct_owner_and_test_support_equal_current_f398']
 for name,pin in original['complete_original_sources'].items():assert PIN(s/name)==pin,name
 assert PIN(Path(original['original_executable']))==original['original_executable_pin']
 for name,pin in original['fixtures'].items():assert PIN(old/'fixtures'/name)==pin,name
 binding=json.loads((owner/'BUILD.json').read_bytes());assert binding['status']=='CONSTRUCTED'and binding['whole_predecessor_inverse_exact']and binding['retained_submit_entire_bytes_exact']and binding['five_original_HIA_images_byte_exact']
 for name in ['child.c','harness.c']:
  raw=(s/'fixture'/name).read_bytes();assert raw==(old/'fixtures'/name).read_bytes();(fixture/name).write_bytes(raw)
 child=fixture/'child-fixture';child.write_bytes((old/'fixtures/child-fixture').read_bytes());child.chmod(0o500)
 cmd=['gcc','-std=c11','-O2','-static','-no-pie','-fno-stack-protector','-Wall','-Wextra','-Werror','-pthread','-Wl,-z,noexecstack','-o',str(fixture/'native-harness'),str(fixture/'harness.c'),str(owner/'retained-carrier.o'),str(owner/'images.o')]
 start=time.monotonic();q=subprocess.run(cmd,capture_output=True);(out/'relink.stdout').write_bytes(q.stdout);(out/'relink.stderr').write_bytes(q.stderr);assert q.returncode==0,q.stderr.decode()
 result=dict(original);result.update(schema='hepta.runtime.process-exec-fd.retained-lifecycle.build.v1',predecessor_complete_build={'path':str(old/'BUILD.json'),**PIN(old/'BUILD.json')},exec_fd_owner_binding={'path':str(owner/'BUILD.json'),**PIN(owner/'BUILD.json')},original_executable_reused_with_complete_source_binding=True,original_domain_and_fixture_bytes_unchanged=True,commands=[{'argv':cmd,'exit_code':q.returncode,'seconds':time.monotonic()-start}],fixtures={x:PIN(fixture/x)for x in ['child-fixture','native-harness']},new_general_owner=PIN(owner/'process-exec-owner.o'),applications_executed=0)
 (out/'BUILD.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'passed':True,'fixtures':result['fixtures'],'whole_fixture_and_original_domain_retained':True}),flush=True)
if __name__=='__main__':main()
