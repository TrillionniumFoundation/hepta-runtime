"""Freeze raw-byte preparation only. No input numeric interpretation."""
from pathlib import Path
import hashlib,json,os
ROOT=Path(__file__).resolve().parent
def pin(path):
 b=path.read_bytes();return dict(path=str(path),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
 files=('prepare_inputs_once.py','upstream_binding.py','io_support.py','source/actual_wire.py','source/head_layout.py')
 p=dict(schema='wsp.n2-saved-exact-head.byte-preparation.v1',
  preparation_key='wsp4f65-n2-saved-head-wire-preparation-20261221-v1',preparation_root=str(ROOT),
  input_root='/tmp/hepta4f65_n2_exact_head_interop_v1/prepared_inputs',cpu=8,groups=48139,states=76984,batches=189,batch_cap=256,
  source_pins={name:pin(ROOT/name) for name in files},method=pin(ROOT/'METHOD_FOR_REVIEW_ZH.md'),
  upstream_inventory=pin(ROOT/'upstream_inventory_v1/RESULT.json'),CPU_hard_seconds=20,AS_bytes=512<<20,
  wire_qualification_protocol=pin(ROOT/'WIRE_QUALIFICATION_PROTOCOL.json'),
  wire_qualification_result=pin(ROOT/'wire_qualification_v1/RESULT.json'),
  per_file_bytes=1<<20,prepared_input_total_bytes=50649704,prepared_input_byte_cap=64<<20,tmp_minimum_free_bytes=512<<20,
  automatic_retry=False,new_numeric_score_products=0,new_argmax_calls=0,native_calls=0,model_JSON_parses=0,Actor=0,DP=0,new_candidates=0,
  semantics='Raw serialization, saved exact-score copying and original bitmask/row-map checks only.')
 out=ROOT/'PREPARATION_PROTOCOL.json'
 with out.open('x') as f:json.dump(p,f,sort_keys=True,indent=2,allow_nan=False);f.write('\n');f.flush();os.fsync(f.fileno())
 print(json.dumps(pin(out)))
if __name__=='__main__':main()
