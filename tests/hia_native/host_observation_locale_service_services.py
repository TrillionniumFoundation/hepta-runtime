#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Use the combined descriptor with the entire original 44-case service observer."""
from pathlib import Path
import hashlib,json,sys
runtime=Path(sys.argv[sys.argv.index("--runtime")+1]);source=runtime/"tests/hia_native/host_service_collector_native.py";raw=source.read_bytes()
assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="e8adfaa7ae8cfc110b7d7baa627462ad6d05ec81"
edits=[
 ("getattr(self.lib,'host_service_collector_'+name)","getattr(self.lib,'host_observation_locale_service_'+name)"),
 ("raw=PACK([WORD('HSCFC001'),1,*(self.modules[k]._address for k in order),0,0,0,self.modules['linux_result']._address,self.modules['mac_result']._address])","raw=PACK([WORD('HOLSVC01'),1,*(self.modules[k]._address for k in order),0,0,0,*(self.modules[k]._address for k in ('locale_data','locale_paths','locale_alias','locale_charset','startup_policy','codec')),0,0,self.modules['linux_result']._address,self.modules['mac_result']._address])"),
 ("assert len(raw)==144;","assert len(raw)==208;")]
text=raw.decode()
for before,after in edits:assert text.count(before)==1,before;text=text.replace(before,after,1)
inverse=text
for before,after in reversed(edits):assert inverse.count(after)==1,after;inverse=inverse.replace(after,before,1)
assert inverse.encode()==raw
exec(compile(text,str(source),"exec"),{"__name__":"__main__","__file__":str(Path(__file__).resolve())})
if "--worker" not in sys.argv:
 out=Path(sys.argv[sys.argv.index("--output")+1]);report=json.loads((out/"report.json").read_bytes())
 assert report["passed"] and len(report["cases"])==44 and all(x["passed"] for x in report["cases"])
 (out/"whole_observer_inverse.json").write_text(json.dumps({"whole_original_bytes":len(raw),"whole_original_sha256":hashlib.sha256(raw).hexdigest(),"changes":edits,"inverse_equal":True,"descriptor":"HOLSVC01/208","original_all44_cases_and_time_budgets_unchanged":True,"complete_locale_resolution_or_startup_claimed":False},sort_keys=True,indent=2)+"\n")
