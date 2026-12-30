# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent evidence readback for the committed effect and throughput records."""
import csv
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from common import HERE,SELECT,frame,IMAGES
from cases import controls,digest,require,pin,split,split_manifest,suites
from stats import summary,policy


def main(path):
    manifest = json.loads(pin(HERE/"samples.json",SELECT))
    require(manifest==json.loads(json.dumps(split_manifest())),"input identities")
    suite = json.loads(pin(HERE/"originals.json","d90f7aa70e97f70d2435aa2e4c9f11f5faebc77c38b1d2a264d9aecdf67ff0b0"))
    runs = json.loads((path/"runs.json").read_bytes())
    build = json.loads(pin(path/"build.json",runs["build"]))
    require(build["cpu"]==runs["cpu"],"host")
    frames = json.loads(pin(path/"frames.json",runs["frames"]))
    vm = json.loads(pin(path/"vm.json",runs["vm"]))
    objects = json.loads((path/"objects.json").read_bytes())
    require(all(objects[n]["sha"]==IMAGES[n] for n in ("groups","block","split")),"images")
    count = 0
    for name,data in suites():
        require(suite[name]==dict(frame=digest(data),bytes=len(data)),name)
        actual = frames["frames"][name][0] if name in frames["frames"] else frames["wide"][name]
        require(actual==digest(data),name)
        count+=1
    require(count==65,"coverage")
    requests = list(controls())+[v for t,p,v in split()]
    require(len(requests)==len(frames["frames"])==531,"controls")
    for v in requests:
        _,item = frame(v)
        require(frames["frames"][v[0]]==item,v[0])
    for k,item in vm.items():
        require(item[:4]==frames["frames"][k] and item[-1]>0,k)
    rows = summary(path)
    decision = policy(path,rows)
    require(decision==json.loads((path/"policy.json").read_bytes()),"deployment choices")
    with (path/"summary.csv").open() as stream:
        require(list(csv.DictReader(stream))==[{k:str(v) for k,v in row.items()} for row in rows],"summary")
    print("originals",count,"Core VM",len(vm),"ordinary controls",len(requests),"sizes",len(rows))
    for r in rows:
        if r["tag"]!="train":
            name = r["proposed"]
            print(r["tag"],r["profile"],r["mode"],name,round(r[name+"_ns"],2),
                  *(round(r[k],4) for k in ("original","previous","best","rust","cpp")))


if __name__=="__main__":
    main(Path(sys.argv[1]))
