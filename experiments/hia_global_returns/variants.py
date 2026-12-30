# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check changed sources independently of the cross-object examples."""
from pathlib import Path
import json
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from graph import equivalent,need


def test(h):
    sys.path.insert(0,str(h))
    req=json.loads((HERE/"pair.json").read_bytes())
    rows=[]
    for i,(rate,fee) in enumerate(((0,0),(1,13),(2,57),(19,254),(255,8193),
                                   (65537,2147483647),(17,2147483648),(4294967295,4294967295))):
        name=f"map{i}"
        a=req["original"].replace("adjust(",name+"(").replace("const 3\n",f"const {rate}\n")
        a=a.replace("const 5\n",f"const {fee}\n")
        b=req["flow"].replace("const 3\n",f"const {rate}\n")
        c=(2*fee)%(1<<32)
        b=b.replace("const 10\n",f"const {c}\n")
        wrong=b.replace(f"bias:u32 = const {c}\n",f"bias:u32 = const {c^1}\n")
        good,yes=equivalent(a.encode(),b.encode())
        bad,no=equivalent(a.encode(),wrong.encode())
        need(yes is not None and no is None and good["calls"]==2,"alternative")
        x,y=bad["arguments"]
        expect=((x*rate+fee)+(y*rate+fee))%(1<<32)
        need(bad["expected"]==expect and bad["observed"]!=expect,"concrete values")
        rows.append([rate,fee,x,y,expect,bad["observed"]])
    return rows


if __name__=="__main__":
    print(json.dumps(test(Path(sys.argv[1]).resolve(strict=True)),indent=2))
