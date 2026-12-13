"""Exercise the frozen Runtime gate in a minimal Cargo harness with no service."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile

D = Path(__file__).resolve().parent
KEYS = "TNDYWXZBCF"
PINS = {
    "weight_program.rs": "cb6a5a83ddd5b1768cee7469591d55d83f511a7c2b62c84f09b523c719be9120",
    "energy.rs": "786c884c5c9c5418b182ef535cd2b470d4f9587d1e373692a26038d7db2967a0",
    "Cargo.fixture.toml": "b5b19f4ce3ccdac2c9543584764a38435f58798536041df66af5734d772683c7",
    "Cargo.fixture.lock": "5fcccaa1ec91791356c4cf2212b927d6f0e6ba0d382bb0320d957b350b8fd852",
    "coverage.json": "ee41f43436f84436adb8e35c70190e13cde44c7587781947b3cc9e53d6c472fa",
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(src):
    return hashlib.sha256(src.read_bytes()).hexdigest()


def checked(path):
    require(digest(path)==PINS[path.name],f"unexpected {path.name}")
    return path


def cases():
    data = json.loads(checked(D/"evidence/coverage.json").read_text())["panels"]
    result = []
    for k in KEYS:
        row = data[k]
        require(row["hindsight_robust_absolute"]==12 and row["hindsight_robust_relative"]==[12,12],
                "witness robustness")
        require(row["hindsight_calls"]>0 and row["hindsight_puts"]>0, "witness directions")
        x = row["source_mean_lower_q32"]
        u = row["source_unknown"]
        fields = dict(lower=x[0]+x[1],unknown=u[0]+u[1],trial=row["hindsight_mean_q32"],
                      ceiling=row["optimistic_mean_ceiling_q32"])
        require(all(type(v) is int for a in fields.values() for v in a),"integer panels")
        result.append('Case{key:"'+k+'",'+','.join(name+':'+str(v) for name,v in fields.items())+'}')
    return '[\n'+',\n'.join(result)+'\n]\n'


def main():
    p = argparse.ArgumentParser()
    p.add_argument("runtime",type=Path,help="HeptaRuntime at f3cba776349f25d01b609d3ec0c804d4376a582c")
    p.add_argument("--wsp16",type=Path,default=D.parent)
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for name in ("weight_program.rs","energy.rs"):
            shutil.copyfile(checked(args.runtime/"src/mcp"/name),root/name)
            checked(root/name)
        for ext in ("toml","lock"):
            shutil.copyfile(checked(args.wsp16/"rust"/("Cargo.fixture."+ext)),root/("Cargo."+ext))
        (root/"cases.inc").write_text(cases())
        (root/"binding.rs").write_text('#[path = "weight_program.rs"] pub mod wp;\n')
        shutil.copyfile(D/"gate.rs",root/"native16.rs")
        env = {k:os.environ[k] for k in ("HOME","CARGO_HOME","RUSTUP_HOME","PATH") if k in os.environ}
        env.update(CARGO_TARGET_DIR=str(root/"target"),CARGO_BUILD_JOBS="2",CARGO_INCREMENTAL="0",
                   RUSTFLAGS="-C link-arg=-Wl,--threads=1")
        out = subprocess.run(["cargo","test","--frozen","--test","native16","--","--nocapture",
                              "--test-threads=1"],cwd=root,env=env,check=True,text=True,
                             stdout=subprocess.PIPE).stdout
        require("2 passed; 0 failed" in out and "ROW_TESTS 384" in out,"missing counterfactuals")
        found = dict(re.findall(r"HISTORICAL (\w) (passed|blocked)",out))
        require(set(found)==set(KEYS) and [k for k in found if found[k]=="passed"]==["X"],"unexpected verdict")
        print(json.dumps(dict(pins=PINS,harness=digest(D/"gate.rs"),input=digest(root/"cases.inc"),
            rustc=subprocess.check_output(["rustc","-V"],text=True).strip(),
            one_row_variants=8,row_count=24,stages=["development","holdout"],synthetic_previews=384,
            controls=["shared_hindsight_tape","optimistic_scenario_caps","upper_limit"],
            historical_previews=60,each_stage_and_control=found),sort_keys=True,indent=2))


if __name__=="__main__":
    main()
