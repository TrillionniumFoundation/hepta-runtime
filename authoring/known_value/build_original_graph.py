#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the qualification-only original serde_json Value serializer observer."""
from pathlib import Path
import argparse,hashlib,json,subprocess,time,shutil
HERE=Path(__file__).resolve().parent
SHA=lambda b:hashlib.sha256(b).hexdigest()
PINS={"tests/hia_native/serde_json_oracle/Cargo.toml":"ec0178b0157505958e2c15e13b8b789429f9896f4777b2a6f45960c7374734e2","tests/hia_native/serde_json_oracle/Cargo.lock":"a78daedaf1beebcd6d497e68c3f3838c6ac609f311dd1bd7923a486d1b4f1545","authoring/known_value/original_graph.rs":"26c04bd6a8ecd0ac25688c7d2bf99e3ecd76dedeff4f19ed5d9995224a9f0879"}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--runtime",type=Path,required=True);p.add_argument("--output",type=Path,required=True);p.add_argument("--cargo",type=Path,default=Path(shutil.which("cargo")or Path.home()/".cargo/bin/cargo"));a=p.parse_args()
 r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);started=time.monotonic();inputs={}
 for name,pin in PINS.items():
  raw=(r/name).read_bytes();assert SHA(raw)==pin,name;inputs[name]=dict(bytes=len(raw),sha256=pin)
  target="oracle.rs"if name.endswith(".rs")else Path(name).name
  (out/target).write_bytes(raw)
 command=[str(a.cargo),"build","--locked","--offline","--release","--manifest-path",str(out/"Cargo.toml")]
 with(out/"build.stdout").open("wb")as stdout,(out/"build.stderr").open("wb")as stderr:
  result=subprocess.run(command,cwd=r,stdout=stdout,stderr=stderr)
 if result.returncode:raise RuntimeError(("cargo",result.returncode,str(out/"build.stderr")))
 binary=out/"target/release/hia-serde-json-reference";assert binary.is_file()
 report=dict(schema="hepta.runtime.known-value.original-build.v1",status="PASS",scope="Normal locked offline original observer build; semantic qualification is a separate native gate",qualification_only=True,inputs=inputs,command=command,executable=str(binary),executable_bytes=binary.stat().st_size,executable_sha256=SHA(binary.read_bytes()),original_dependency_features=["serde derive","serde_json float_roundtrip","serde_json raw_value"],observed="Unchanged serde_json Value and to_vec/to_vec_pretty; no handwritten expected formatter",raw_value_input_domain="Original Value/Map admission occurs only in this qualification observer, then serializes the resulting known Value",elapsed_seconds=time.monotonic()-started)
 (out/"source-proof.json").write_text(json.dumps(report,indent=2)+"\n");print(json.dumps(report),flush=True)
if __name__=="__main__":main()
