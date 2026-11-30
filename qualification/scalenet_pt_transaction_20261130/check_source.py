# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
import ast,hashlib,json,pathlib,subprocess,os
root=pathlib.Path.cwd();protocol=json.loads((root/"qualification/scalenet_pt_transaction_20261130/PROTOCOL.json").read_bytes())
if subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip()!=os.environ["EXPECTED_SOURCE"]:
 raise RuntimeError("exact checkout required")
for name,pin in protocol["source"].items():
 raw=(root/name).read_bytes()
 if len(raw)!=pin["bytes"] or hashlib.sha256(raw).hexdigest()!=pin["sha256"]:raise RuntimeError("source pin "+name)
 if name.endswith(".py"):ast.parse(raw,filename=name)
for name,pin in protocol["root_cargo"].items():
 raw=(root/name).read_bytes()
 if len(raw)!=pin["bytes"] or hashlib.sha256(raw).hexdigest()!=pin["sha256"]:raise RuntimeError("root Cargo identity changed")
print("SCALENET_RETAINED_SOURCE_PIN_PASS",os.environ["EXPECTED_SOURCE"])
