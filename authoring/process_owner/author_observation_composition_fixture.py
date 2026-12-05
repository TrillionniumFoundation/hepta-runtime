#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Install Q003/Q004 in the whole prior physical configuration/Process fixture."""
from pathlib import Path
import hashlib,sys
sys.dont_write_bytecode=True
PRIOR_SHA="3a9b94fc4f6cb23b7610e55dd449ae0542408c549f00a536757ac09743c880b6"
BRIDGE_SHA="1b02cb234d7cbfeb77ef08c5bf0fc41f12e47eed2dd7aa35df744b798a1f89ac"
def main():
 p=Path(__file__).resolve().with_name("author_recovery_composition_fixture.py")
 raw=p.read_bytes();assert hashlib.sha256(raw).hexdigest()==PRIOR_SHA
 text=raw.decode();changes=[]
 for before,after,count in [
  ("scripts/runtime_mcp_process_recovery_bridge.S","scripts/runtime_mcp_process_observation_bridge.S",3),
  ("832d63ce621ae1c18d6cb87e3827621096d88bf4bbccab4e5cba53bd894ec419",BRIDGE_SHA,1),
  ("hepta.runtime.process-public-recovery-installed-fixture.v1","hepta.runtime.process-public-observation-installed-fixture.v1",1)]:
  assert text.count(before)==count,(before,text.count(before))
  text=text.replace(before,after);changes.append((before,after,count))
 inverse=text
 for before,after,count in reversed(changes):
  assert inverse.count(after)==count
  inverse=inverse.replace(after,before)
 assert inverse.encode()==raw
 ns={"__name__":"process_observation_complete_installed_fixture","__file__":str(Path(__file__).resolve())}
 exec(compile(text,str(p),"exec"),ns);ns["main"]()
if __name__=="__main__":main()
