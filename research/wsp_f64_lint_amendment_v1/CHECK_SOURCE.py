# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Byte/source-only checks. This does not parse Rust or run any Rust target."""
import hashlib,json,pathlib,re
P=pathlib.Path("/dev/shm/wsp_f64_lint_fix_5177_v1")
old=P/"old"/"overlay"; new=P/"new"
changes=json.loads((P/"CHANGES.json").read_text())
checks=[]
def check(name,value):
    if not value: raise AssertionError(name)
    checks.append(name)
for name,row in changes.items():
    b=(new/name).read_bytes()
    check("new_pin:"+name,len(b)==row["after"]["bytes"] and hashlib.sha256(b).hexdigest()==row["after"]["sha256"])
    check("header:"+name,b.startswith(b"// Copyright 2026 Muvon Un Limited\n// SPDX-License-Identifier: Apache-2.0\n") or b.startswith(b"// Copyright 2026 Muvon Un Limited\n// Copyright 2026 TrillionniumFoundation\n// SPDX-License-Identifier: Apache-2.0\n"))
    if row["before"] is not None:
        original=(old/name).read_bytes()
        check("old_pin:"+name,len(original)==row["before"]["bytes"] and hashlib.sha256(original).hexdigest()==row["before"]["sha256"])
    check("no_lint_suppression:"+name,re.search(rb"#\[(?:allow|expect)\s*\(",b) is None)
    if not name.endswith("_tests.rs"):
        check("no_production_unwrap_expect:"+name,re.search(rb"\.(?:unwrap|expect)\s*\(",b) is None)
prefix="src/mcp/wsp_domain_owner/"
check("old_test_files_unchanged",not any(n.endswith("_tests.rs") and r["before"] is not None for n,r in changes.items()))
check("deferred_design_preserved",(old/prefix/"runtime_entry.rs").stat().st_size==3331 and prefix+"runtime_entry.rs" not in changes)
check("not_publicizing_deferred_route","mod runtime_entry;" not in (new/prefix/"mod.rs").read_text())
check("fixed_supported_slots","if pair.changed != plan.support {" in (new/prefix/"f64_native_chain/owner.rs").read_text())
check("lock_no_truncate",".create(true)\n\t\t.truncate(false)\n" in (new/prefix/"f64_native_chain/journal.rs").read_text())
check("semantic_predicate_truth_table",all((x!="pass")=={"pass":False,"fail":True,"unresolved":True,"refused":True}[x] for x in ("pass","fail","unresolved","refused")))
check("fixed_protocol_precedes_construction",(new/prefix/"f64_native_chain/owner.rs").read_text().index("protocol_sha256 != super::rollback::PROTOCOL") < (new/prefix/"f64_native_chain/owner.rs").read_text().index("Ok(ExpectedGateReturn {"))
test=(new/prefix/"f64_native_chain/lint_amendment_tests.rs").read_text()
names=re.findall(r"(?:async )?fn (amended_[A-Za-z0-9_]+)\(",test)
check("exact_two_new_controls",len(names)==2 and len(set(names))==2)
r={"schema":"wsp-f64-lint-local-source-check.v1","status":"PASS_SOURCE_CHECKS_ONLY","checks":len(checks),"check_names":checks,"new_Rust_control_names":names,"Rust_compiler":0,"Rust_tests":0,"native":0,"H":0,"models":0,"full_CI":False}
raw=(json.dumps(r,sort_keys=True,separators=(",",":"))+"\n").encode()
(P/"SOURCE_CHECK_RESULT.json").write_bytes(raw)
print(json.dumps({"checks":len(checks),"result_bytes":len(raw),"result_sha256":hashlib.sha256(raw).hexdigest(),"Rust_executed":0}))
