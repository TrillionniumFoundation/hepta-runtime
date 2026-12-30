# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Two source-bound, non-aliasing buffer.copy_range proposals over admitted HIA v8."""
from hepta.hia_agent_assembly import assemble_program
from plans import emit,require

BEFORE = {
    "wire":"5ee687791ff16ed38f151a0014b7a396b27d164f1129f2c26f30dd0a74650bb0",
    "multi":"2fc96b362156d6b734193149f0a9959ace99b7b5ab7b642ee222f91c79a0165c",
}
CALL = '  v135:u64 = call(v124,v125,v131,v130,v134) {"function":"f3"}'
RANGE = """  dst:usize = int.cast(v130) {"mode":"wrap"}
  src:usize = int.cast(v131) {"mode":"wrap"}
  count:usize = int.cast(v134) {"mode":"wrap"}
  _ = buffer.copy_range(v125,v124,dst,src,count)"""
OLD = "  jump b13(v122,v123,v124,v125,v126,v132,v131)"
FAST = """  overhead:u64 = const() {"value":79}
  minimum:u64 = int.add.wrap(v125,overhead)
  simple:bool = compare.eq(v126,minimum)
  branch simple simplecopy(v122,v123,v124,v125,v126) b13(v122,v123,v124,v125,v126,v132,v131)
block simplecopy(source:readbuf,dest:mutbuf,temp:mutbuf,amount:u64,full:u64)
  dst:usize = const() {"value":59}
  src:usize = const() {"value":0}
  count:usize = int.cast(amount) {"mode":"wrap"}
  _ = buffer.copy_range(dest,source,dst,src,count)
  start:u64 = const() {"value":59}
  endpos:u64 = int.add.wrap(start,amount)
  jump b15(source,dest,temp,full,endpos)"""


def propose(key,directory,tool):
    src = (directory/"compact.asm").read_text()
    before = assemble_program(src)
    require(BEFORE[key]==before.sha256,"unexpected parent Core")
    if key=="multi":
        require(src.count(CALL)==1 and src.count("\nfn f3(")==1,"copy helper binding")
        updated = src.replace(CALL,RANGE).split("\nfn f3(")[0]+"\n"
    else:
        require(src.count(OLD)==1,"wire loop binding")
        updated = src.replace(OLD,FAST)
    after = assemble_program(updated)
    record = emit(tool,directory,"bulk",after)
    return before,after,record
