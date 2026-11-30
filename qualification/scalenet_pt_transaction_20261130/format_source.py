# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain exact pinned formatter output. A changed source is a failed pre-build gate."""
import hashlib,json,os,pathlib,subprocess
root=pathlib.Path.cwd()
subprocess.run(["cargo","fmt","--all"],check=True)
names=subprocess.check_output(["git","diff","--name-only"],text=True).splitlines()
if len(names)>32:raise RuntimeError("format file cap")
out=pathlib.Path(os.environ["RUNNER_TEMP"])/"scalenet-transaction";out.mkdir(exist_ok=True)
records=[];total=0
for name in names:
 if not name.endswith(".rs"):raise RuntimeError("non-Rust formatter change")
 raw=(root/name).read_bytes();total+=len(raw)
 if total>2*1024*1024:raise RuntimeError("formatter byte cap")
 row=dict(path=name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),content=raw.decode())
 records.append(row);print("SCALENET_FORMAT_SOURCE "+json.dumps(row,ensure_ascii=True))
record=dict(source_commit=os.environ["EXPECTED_SOURCE"],source_already_formatted=not records,changed=records,
 original_checkpoint_calls=0,model_forwards=0)
(out/"FORMAT.json").write_text(json.dumps(record,sort_keys=True)+"\n")
if records:raise SystemExit(1)
