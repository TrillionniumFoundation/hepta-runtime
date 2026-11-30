# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Keep original panic=abort while disabling only the QA oracle's OS core dump."""
from pathlib import Path
import argparse,hashlib,json
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
DECL='unsafe extern "C" { fn prctl(option:i32, ...)->i32; }\n'
CHECK=' assert_eq!(unsafe { prctl(4,0usize,0usize,0usize,0usize) },0);\n assert_eq!(unsafe { prctl(3,0usize,0usize,0usize,0usize) },0);\n'
def main():
 p=argparse.ArgumentParser();p.add_argument("--reference",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 meta_raw=(a.reference/"reference.json").read_bytes();meta=json.loads(meta_raw);original=(a.reference/"oracle.rs").read_bytes()
 assert SHA(original)==meta["oracle_sha256"]
 needle=b"fn main()->std::io::Result<()>{\n";assert original.count(needle)==1
 candidate=DECL.encode()+original.replace(needle,needle+CHECK.encode())
 assert candidate.removeprefix(DECL.encode()).replace(needle+CHECK.encode(),needle)==original
 for name,row in meta["original_files"].items():
  raw=(a.reference/"source"/name).read_bytes()
  assert len(raw)==row["actual_bytes"]and SHA(raw)==row["actual_sha256"]
  assert SHA(raw[:row["original_bytes"]])==row["original_sha256"]
 (a.output/"original-oracle.rs").write_bytes(original);(a.output/"oracle.rs").write_bytes(candidate)
 report=dict(schema="hepta.runtime.redb-qa-no-core-successor.v1",original_reference_sha256=SHA(meta_raw),original_oracle_sha256=SHA(original),oracle_sha256=SHA(candidate),original_prefixes_verified=len(meta["original_files"]),inverse_exact=True,actual_original_redb_unchanged=True,panic_abort_unchanged=True,os_observer_only="PR_SET_DUMPABLE=0 inside the QA oracle after exec; verify PR_GET_DUMPABLE=0")
 (a.output/"projection.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report,sort_keys=True))
if __name__=="__main__":main()
