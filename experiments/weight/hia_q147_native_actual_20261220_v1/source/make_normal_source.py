"""Prepare a normal Colab source payload; never execute the scientific worker."""
from pathlib import Path
import argparse
import base64
import hashlib
import json
import os

EXPECTED = {"evidence_store.py", "shared_rows.py", "dual_layout.py", "dual_codec.py",
            "native_sweep.py", "exact_projection_check.py", "run_native_q147.py"}

def need(ok, why):
    if not ok:
        raise ValueError(why)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

BOOTSTRAP = r"""
from pathlib import Path
import base64,hashlib,json,os,runpy
def need(ok,why):
    if not ok: raise ValueError(why)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def write_new(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        left=memoryview(raw)
        while left:
            n=os.write(fd,left);need(n>0,"complete frozen source write");left=left[n:]
        os.fsync(fd)
    finally: os.close(fd)
root=Path.cwd().resolve()
program=root/"native_program"
program.mkdir(mode=0o700,exist_ok=False)
need(set(PAYLOAD["sources"])=={"evidence_store.py","shared_rows.py","dual_layout.py",
     "dual_codec.py","native_sweep.py","exact_projection_check.py","run_native_q147.py"},
     "complete frozen seven-source set")
for name,item in sorted(PAYLOAD["sources"].items()):
    need(Path(name).name==name and name.endswith(".py"),"frozen source leaf")
    raw=base64.b64decode(item["base64"],validate=True)
    need(len(raw)==item["bytes"] and sha(raw)==item["sha256"],"frozen source bytes")
    write_new(program/name,raw)
item=PAYLOAD["protocol"]
raw=base64.b64decode(item["base64"],validate=True)
need(len(raw)==item["bytes"] and sha(raw)==item["sha256"],"frozen protocol bytes")
write_new(program/"PROTOCOL_FROZEN.json",raw)
fd=os.open(program,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
try:os.fsync(fd)
finally:os.close(fd)
print(json.dumps({"key":PAYLOAD["scientific_key"],"frozen_source_prepared":True,
                  "worker_not_yet_entered":True},sort_keys=True),flush=True)
runpy.run_path(str(program/"run_native_q147.py"),run_name="__main__")
"""

def main():
    args = argparse.ArgumentParser()
    args.add_argument("--protocol", required=True)
    args.add_argument("--output", required=True)
    a = args.parse_args()
    protocol_path = Path(a.protocol).resolve()
    raw_protocol = protocol_path.read_bytes()
    need(0 < len(raw_protocol) <= 65536, "bounded complete protocol")
    p = json.loads(raw_protocol)
    need(p["schema"] == "hepta.q147-native-single-sweep.protocol.v1"
         and set(p["source_files"]) == EXPECTED, "closed seven-source execution packet")
    private = list(p["private_inputs"].values())
    need(1 <= len(private) <= 16
         and len({x["name"] for x in private}) == len(private)
         and all(type(x["bytes"]) is int and 0 <= x["bytes"] <= 4 << 20 for x in private)
         and sum(x["bytes"] for x in private) == p["private_input_total_bytes"] <= 8 << 20,
         "complete declared normal private-input byte and count budget")
    sources = {}
    for name, pin in p["source_files"].items():
        raw = (protocol_path.parent / name).read_bytes()
        need(pin == {"name": name, "bytes": len(raw), "sha256": sha(raw)},
             "full declared original source identity")
        sources[name] = dict(pin, base64=base64.b64encode(raw).decode("ascii"))
    payload = {"scientific_key": p["scientific_key"], "sources": sources,
               "protocol": {"bytes": len(raw_protocol), "sha256": sha(raw_protocol),
                            "base64": base64.b64encode(raw_protocol).decode("ascii")}}
    literal = repr(json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False))
    source = ("import json\nPAYLOAD=json.loads(" + literal + ")\n" + BOOTSTRAP).encode()
    need(len(source) <= 262144, "actual complete normal Colab source limit")
    output = Path(a.output).resolve()
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        left = memoryview(source)
        while left:
            n = os.write(fd, left)
            need(n > 0, "complete create-only source payload")
            left = left[n:]
        os.fsync(fd)
    finally:
        os.close(fd)
    need(output.read_bytes() == source, "source payload complete readback")
    receipt = {"source": str(output), "bytes": len(source), "sha256": sha(source),
               "protocol_sha256": sha(raw_protocol),
               "source_python_bytes": sum(x["bytes"] for x in sources.values()),
               "source_transport_separate_from_private_input_total": True,
               "private_input_total_bytes": p["private_input_total_bytes"],
               "private_input_files": len(p["private_inputs"]),
               "new_scientific_or_native_calls": 0}
    with output.with_name(output.name + ".receipt.json").open("x") as f:
        json.dump(receipt, f, sort_keys=True, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    print(json.dumps(receipt, sort_keys=True))

if __name__ == "__main__":
    main()

