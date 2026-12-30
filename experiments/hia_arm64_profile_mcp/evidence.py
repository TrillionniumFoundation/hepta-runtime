# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind two non-overlapping sets of M5 trials to actual sources, schedules and object identities."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import fresh
from policy import PRIMARY,FRESH,require

OLD = HERE.parent/"hia_arm64_leaf_mcp"
NEW = HERE.parent/"hia_arm64_shift_mcp"
ORIGIN = HERE.parent/"hia_arm64_standalone"


def digest(raw):
    return sha256(raw).hexdigest()


def pinned(path,stamp):
    raw = path.read_bytes()
    require(not path.is_symlink() and digest(raw)==stamp)
    return raw


def pack():
    pinned(HERE/"frozen.json","ce6ab4b3c2afac0aa45fd9d93076b29c6268faaf802924cc334fbf508d6473ca")
    replay = json.loads(pinned(HERE/"replay.json","d3f0757c540e3f657f558db6f5f1c9a3014b3479d957c80747bb39abc90f89e3"))
    pinned(HERE/"quad.json","69091c6aff3d4e424d2160671b70b0ab77f2eec1a8374851a818b23e7257125b")
    pinned(HERE/"paired.jsonl","d3ce518112445ba900c68469ca75613cab30f43365194b4666eaa2ebf930879e")
    pinned(ORIGIN/"scenarios.py","d549ebc66d990c84c17f676b09567280669accce15f00b0a389a1bd6ece2d4bb")
    sys.path.insert(0,str(ORIGIN))
    import scenarios
    require(fresh.check(HERE)==replay)
    frozen = fresh.frozen()
    builds = [json.loads((p/"quad.json").read_bytes()) for p in (NEW,HERE)]
    example = json.loads(pinned(ORIGIN/"example.json","b4a0a77a24503674c6d40cec5f4063e261099446dec6605d06893555ca129c02"))
    target = "arm64-apple-macos13"
    plans = [json.loads((p/"mac_plans.json").read_bytes()) for p in (OLD,NEW)]
    old,new = [json.loads((p/"leaf2.json").read_bytes()) for p in (OLD,NEW)]
    require(old["target"]==new["target"]==target)
    cases = {}
    samples = {}
    for i,(name,source,_,_) in enumerate(scenarios.cases(example)):
        a,b = old["cases"][name],new["cases"][name]
        prior,plan = [d[name] for d in plans]
        stamp = frozen["choices"][name]
        require(builds[0]["names"][i]==name and a["before"]==b["before"] and
                a["plan"]==prior and b["plan"]==plan and a["leaf"]==stamp["prior"] and
                b["leaf"]==stamp["alternative"])
        cases[name] = dict(index=i,source=digest(source.encode()),original=a["before"],
                           prior_text=digest(prior.encode()),plan_text=digest(plan.encode()),
                           prior=a["leaf"],alternative=b["leaf"],
                           replicated=replay["cases"][name]["prefer_alternative"])
        samples[name] = dict(source=source,prior=prior,plan=plan,target=target,minimum_ppm=50000)
    require(len(cases)==16)
    return dict(hardware=dict(cpu="Apple M5",os="26.6.2",target=target,calls=262144),
                contract=frozen["policy"]+" Require the same threshold in both fresh groups.",
                cases=cases,example=samples["bitcase0_31"],primary=PRIMARY,fresh=FRESH,builds=builds,
                records=[frozen["observed_sha256"],replay["fresh_sha256"]]), samples
