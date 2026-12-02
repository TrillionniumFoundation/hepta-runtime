#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Render the exact original weight::profiles compact JSON from a private projection."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
LITERALS=[b'{"authority":"isolated_experiment_only","profiles":[',b',',b']}',
 b'{"client_transport":',b'"python_compat"',b'"native_rust"',b',"host":',
 b',"legacy_max_active_sessions":',b',"max_active_sessions":null,"max_cpu_threads":',
 b',"max_lifetime_seconds":',b',"max_memory_bytes":',b',"max_request_ms":',
 b',"max_requests_per_session":',b',"native_client_sha256":',b',"profile":',
 b',"providers":[',b'],"worker_package_sha256":',b',"worker_sha256":',b'}',b'null']
p=argparse.ArgumentParser(description=__doc__)
for n in ['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
a=p.parse_args();root=a.runtime.resolve(strict=True)
spec=importlib.util.spec_from_file_location('weight_value_support',root/'authoring/public_publication_v1/source_support.py');support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
api=support.tools(a.hepta)
pseudo=(HERE/'profiles_value.pseudo').read_text()
pseudo+='\ndef literal(o:mutbuf,at:u64,which:u64,write:u64) -> u64:\n'
for i,raw in enumerate(LITERALS):
 pseudo+='    if which=='+str(i)+':\n        if write!=0:\n'
 for off in range(0,len(raw)//8*8,8):pseudo+='            put(o,at+'+str(off)+','+str(int.from_bytes(raw[off:off+8],'little'))+')\n'
 for off in range(len(raw)//8*8,len(raw)):pseudo+='            store(o,at+'+str(off)+','+str(raw[off])+')\n'
 pseudo+='        return at+'+str(len(raw))+'\n'
pseudo+='    return at\n'
original=(HERE/'original/weight.rs').read_bytes()
assert hashlib.sha256(original).hexdigest()=='6da2c5667469cb76bd8c61bf69b25ba9a39d376bf966b1a30eaddcbb20852f6a'
assert b'"max_active_sessions":null' in original and b'"legacy_max_active_sessions":p.max_active_sessions' in original
helper=root/'native/jobs_audit_event.hepta';raw=helper.read_bytes();assert support.SHA(raw)=='3a2f3a78a8a587d525b9df586cb8460a157b7f3b99312e67d56978ea8a8e1cf6'
names=json.loads((root/'native/jobs_audit_event_composition.json').read_bytes())['names']
constants=dict(PROFILES=support.WORD('HWPFL001'),RESPONSE=support.WORD('HRCFGM01'),GROW=support.WORD('HGRWS002'),INVALID=0xffffffff,CAPACITY=0xfffffffe,FAULT=0xfffffff9,NEED_GROW=0xffffffd0,MAXIMUM=(1<<64)-1,MAX_OUTPUT=4294901760)
raw,names,proof=support.compile_new(api,raw,{k:names[k] for k in ['utf8','escaped','escape_size']},pseudo,constants,'runtime_weight_profiles_value')
proof.update(schema='hepta.runtime.weight-profiles-value.author.v1',names=names,original=support.identity(original),literal_bytes=[r.hex() for r in LITERALS],legacy_concurrency_identity_only=True,public_route_qualified=False,author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()))
out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
(out/'weight_profiles_value.hepta').write_bytes(raw);(out/'weight_profiles_value_composition.json').write_bytes(support.ENCODE(proof))
print(json.dumps(dict(source=proof['source'],functions=proof['functions'],operations=proof['operations'])))
