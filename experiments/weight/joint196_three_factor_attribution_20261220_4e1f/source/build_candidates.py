"""Deterministic preparation: copy original inputs and six source-word crossovers only."""
from pathlib import Path
import argparse,gzip,hashlib,json,zipfile
from attribution_core import ARMS,NEW_ARMS,FACTORS,audit_pair,crossover,verify_crossover,coordinates,factor,canonical,need
ROOT=Path(__file__).resolve().parent
ARCHIVE_SHA="532445ac35cde2e181a072a9b8962a7b5758b56ae1c2f0bdf1bd15548e47c089"
MODEL_SHA={"parent":"f08c9cf21a819ab3b666447533caa3cfbc022a3da2da4ea11df07d8268513edd",
           "reference":"b7a831c5cf7f0e76c0e4cbe87735ca7af134d35451d1aa9ebf9245cf94656870"}
def sha(b):return hashlib.sha256(b).hexdigest()
def put(path,b):
    p=ROOT/path;p.parent.mkdir(parents=True,exist_ok=True)
    with p.open("xb") as f:f.write(b)
    return {"path":str(p),"bytes":len(b),"sha256":sha(b)}
def oldcanonical(x):return canonical(x)[:-1]
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--archive",required=True);args=ap.parse_args()
    need(not (ROOT/"CANDIDATES.json").exists() and not (ROOT/"inputs").exists(),"new preparation only")
    raw=Path(args.archive).read_bytes();need(sha(raw)==ARCHIVE_SHA,"original complete archive")
    archive=put("inputs/ORIGINAL_FRESH_COMPLETED.private.zip",raw)
    source_pins={};provenance=[];inputs=[];mapping=[];model_pins={}
    with zipfile.ZipFile(args.archive) as z:
        def extract(member,path):
            b=z.read(member);rec=put(path,b);provenance.append({**rec,"archive_member":member});return b,rec
        for name in ("legacy_task.py","joint_task.py","joint_deploy.py"):
            b,rec=extract("event/inputs/original_sources/"+name,"inputs/original_sources/"+name)
            source_pins[name]={"bytes":len(b),"sha256":sha(b)}
        for name,member in {
            "fixed_value_core.py":"event/inputs/vendor/fixed_value_core.py",
            "pinned_numeric_profile.py":"event/source/pinned_numeric_profile.py",
            "pinned_parent_death_guard.py":"event/source/pinned_parent_death_guard.py",
            "inputs/ORIGINAL_CONTEXT_LOADER.py":"event/inputs/vendor/original.py",
            "inputs/ORIGINAL_EVALUATE.py":"event/source/evaluate_fresh16.py",
            "inputs/ORIGINAL_PROTOCOL.json":"event/preparation/PROTOCOL_FROZEN_R4.json",
            "inputs/ORIGINAL_NUMERIC_PROFILE.json":"dependencies/persistent_r3/preparation/OBSERVED_NUMERIC_PROFILE_R3.json",
            "inputs/ORIGINAL_OUTPUT_MANIFEST.json":"event/run/MANIFEST.json",
            "inputs/ORIGINAL_RESULT.json":"event/run/RESULT.json",
            "inputs/ORIGINAL_SUPERVISOR_RESULT.json":"event/SUPERVISOR_RESULT.json"
        }.items():extract(member,name)
        old_manifest=json.loads((ROOT/"inputs/ORIGINAL_OUTPUT_MANIFEST.json").read_bytes())
        for label in ("parent","reference"):
            b,rec=extract("dependencies/persistent_r3/inputs/models/"+label+".json.gz","models/"+label+".json.gz")
            need(sha(b)==MODEL_SHA[label],"original endpoint identity");model_pins[label]=rec
        for wi in range(16):
            stem="private/world_"+format(wi,"02d")+"/"
            for name in ("INPUTS.json.gz","ALL_EXACT_VALUES.json.gz","WORLD_COMPLETE.json",
                         "parent_ORIGINAL_FORWARD.npz","reference_ORIGINAL_FORWARD.npz"):
                b,rec=extract("event/run/"+stem+name,"inputs/world_"+format(wi,"02d")+"/"+name)
                need(old_manifest["files"][stem+name]=={"bytes":len(b),"sha256":sha(b)},"original output manifest")
                inputs.append({**rec,"archive_member":"event/run/"+stem+name,"original_manifest_key":stem+name})
            d=ROOT/"inputs"/("world_"+format(wi,"02d"))
            data=json.loads(gzip.decompress((d/"INPUTS.json.gz").read_bytes()))
            receipt=json.loads((d/"WORLD_COMPLETE.json").read_bytes())
            split="iid" if wi<8 else "ood";local=wi if wi<8 else wi-8
            need(receipt["split"]==split and receipt["index"]==local,"explicit domain-local mapping")
            need(receipt["states"]==len(data["states"]) and receipt["root"]==data["root"],"same state/root")
            keys=[oldcanonical(s).decode() for s in data["states"]]
            need(len(keys)==len(set(keys)),"distinct complete original states")
            need(sha(oldcanonical(keys))==receipt["state_order_sha256"],"original state ordering")
            need(sha(oldcanonical(data["public"]))==receipt["public_sha256"],"original public world")
            mapping.append({"global_index":wi,"split":split,"split_index":local,"states":receipt["states"],
                            "root":receipt["root"],"state_order_sha256":receipt["state_order_sha256"],
                            "public_sha256":receipt["public_sha256"]})
    parent=json.loads(gzip.decompress((ROOT/"models/parent.json.gz").read_bytes()))
    reference=json.loads(gzip.decompress((ROOT/"models/reference.json.gz").read_bytes()))
    pairaudit=audit_pair(parent,reference);arms={}
    for bits in ARMS:
        if bits in ("000","111"):
            label="parent" if bits=="000" else "reference";artifact=parent if bits=="000" else reference
            rec=model_pins[label];mode="saved original forward/value cache; no new Actor/DP"
        else:
            artifact=crossover(parent,reference,bits);raw=canonical(artifact);b=gzip.compress(raw,mtime=0)
            rec=put("models/mix_"+bits+".json.gz",b);mode="new source-word crossover; execution not started"
        verify_crossover(parent,reference,artifact,bits)
        pa=dict(coordinates(parent["network"]));ca=dict(coordinates(artifact["network"]))
        changed=sum(pa[c]!=w for c,w in ca.items())
        arms[bits]={"bits_order":list(FACTORS),"selected_reference_blocks":[f for f,bit in zip(FACTORS,bits) if bit=="1"],
                    "artifact":rec,"changed_words_vs_parent":changed,"mode":mode,
                    "cached_original_arm":("parent" if bits=="000" else "reference") if bits in ("000","111") else None}
    need(sum(m["states"] for m in mapping)==6197,"original exact state count")
    original_profile=json.loads((ROOT/"inputs/ORIGINAL_NUMERIC_PROFILE.json").read_bytes())
    put("EXPECTED_NUMERIC_PROFILE.json",canonical({k:v for k,v in original_profile.items() if k not in ("rng_contract","scope")}))
    put("ACTOR_SOURCE_PINS.json",canonical(source_pins))
    put("INPUT_BINDINGS.json",canonical({"archive":archive,"files":inputs,"provenance":provenance}))
    put("WORLD_MAPPING.json",canonical({"worlds":mapping,"states":6197,"index_rule":"global0..7 IID index0..7; global8..15 OOD index0..7"}))
    put("CANDIDATES.json",canonical({"schema":"wsp.factorial-three-source-blocks.v1","arms":arms,"new_arms":list(NEW_ARMS),
        "parent_to_reference_word_audit":pairaudit,"models_are_fixed_before_execution":True,
        "no_numeric_parameter_fitting":True,"new_Actor_calls":0,"new_DP_passes":0,"RNG_calls":0}))
    print(json.dumps({"status":"PREPARED_PARAMETERS_AND_INPUTS_ONLY","new_candidates":6,"original_endpoints_reused":2,
          "worlds":16,"states":6197,"real_Actor_calls":0,"real_DP_passes":0,"RNG_calls":0,
          "candidate_sha256":{a:r["artifact"]["sha256"] for a,r in arms.items()}},sort_keys=True))
if __name__=="__main__":main()

