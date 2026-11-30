# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Report exact official-rustfmt bytes; never commit from CI or call a model."""
import hashlib,json,os,pathlib,subprocess
root=pathlib.Path.cwd()
subprocess.run(["cargo","fmt","--all"],check=True)
for path in [
 "qualification/renewal_single_bias_20261129/src/lib.rs",
 "qualification/renewal_single_bias_wire_20261129/src/lib.rs",
 "qualification/renewal_plan_byte_handoff_20261130/src/lib.rs"]:
 subprocess.run(["rustfmt","--edition","2021","--config-path","rustfmt.toml",path],check=True)
paths=subprocess.check_output(["git","diff","--name-only"],text=True).splitlines()
if len(paths)>48:raise RuntimeError("format source count")
out=pathlib.Path(os.environ["RUNNER_TEMP"])/"native-bias";out.mkdir(exist_ok=True)
records=[];total=0
for name in paths:
 if not name.endswith(".rs"):raise RuntimeError("formatter changed non-Rust source")
 raw=(root/name).read_bytes();total+=len(raw)
 if total>2*1024*1024:raise RuntimeError("formatted source byte cap")
 row=dict(path=name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),content=raw.decode())
 records.append(row)
 print("RUST_FORMAT_SOURCE "+json.dumps(row,ensure_ascii=True))
ready=not records
(out/"FORMAT.json").write_text(json.dumps(dict(source_commit=os.environ["EXPECTED_SOURCE"],
 source_already_formatted=ready,changed=records),sort_keys=True)+"\n")
with open(os.environ["GITHUB_OUTPUT"],"a") as stream:stream.write("ready="+str(ready).lower()+"\n")
print("FORMAT_ONLY_NO_MODEL "+json.dumps(dict(source_already_formatted=ready,changed_files=len(records))))
