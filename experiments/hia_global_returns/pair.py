# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Two identical calls, three explicit register plans, one incorrect offset."""
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from graph import setup, select_for, need


def replay(h,six,home,folder):
    folder.mkdir(mode=0o700)
    request=json.loads((HERE/"pair.json").read_bytes())
    original=request["original"].encode()
    leaf=request["flow"].encode()
    bad=leaf.replace(b"const 10",b"const 5")
    rows=[]
    with setup(h,six,home) as c:
        for target in c.description["verify_proposal"]["targets"]:
            keep,data=select_for(c,original,bad,target,request["plans"],1)
            need(data is None and keep["expected"]!=keep["observed"],"reject before emission")
            correct,obj=select_for(c,original,leaf,target,request["plans"],1)
            a,b,d=correct["selection"]["attempts"]
            need(a["reason"]=="different_return" and
                 b["proof"]==d["proof"]=="live_u32_return" and
                 correct["selected_text"]==min(b["candidate_bytes"],d["candidate_bytes"]),"choice")
            (folder/(target+".o")).write_bytes(obj)
            rows.append(correct)
    return rows


if __name__=="__main__":
    print(json.dumps(replay(*(Path(p).absolute() for p in sys.argv[1:])),sort_keys=True,indent=2))
