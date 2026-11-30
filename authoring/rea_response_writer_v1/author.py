"""Author an immutable Value JSON and actual CallToolResult writer."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,stat,sys
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[2]
sha=lambda b:hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('--hepta',type=Path,required=True);a=p.parse_args()
 stem='authoring/rea_response_writer_v1/'
 names=[stem+'author.py',stem+'writer.pseudo',stem+'original-contract.rs',stem+'original-rmcp-model.rs','authoring/rea_response_measure_v1/original.rs','authoring/rea_response_measure_v1/measure.pseudo','authoring/public_publication_v1/source_support.py','native/binary_codec.hepta','native/binary_codec_composition.json']
 def read(name):
  q=ROOT/name;t=q.lstat();assert stat.S_ISREG(t.st_mode)and t.st_nlink==1 and q.resolve(strict=True)==q
  return q.read_bytes()
 captured={n:read(n)for n in names}
 assert sha(captured[names[2]])=='9c8a0d503d6c90b281f6667a52fca7349b01fb1f8dc5eab281a7f65750fd319b'
 assert len(captured[names[3]])==225570
 assert sha(captured[names[4]])=='b3761fc1e6ba87ced2e49fc7a077e8437d3b97b0f66f0bdf6260f351557a5531'
 assert sha(captured[names[5]])=='157eb754339f289f016e942e9deae90a3b2d1df9eaea317f1154e6701398f883'
 assert sha(captured[names[6]])=='2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'
 spec=importlib.util.spec_from_file_location('_rea_readonly_writer_support',ROOT/names[6]);support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 api=support.tools(a.hepta);codec=json.loads(captured[names[8]])
 assert sha(captured[names[7]])==codec['composed_source_sha256']
 constants={k:int.from_bytes(v.encode(),'little')for k,v in dict(REQUEST='HREWQ001',RESPONSE='HREWR001',STATE='HREWW001',ARENA_STATE='HRAVDW01',ORDER_REPLY='HREOR001',NUMBER_REPLY='HRJSCR01').items()}
 constants.update(ARENA=77824,INVALID=0xffffffff,CAPACITY=0xfffffffe,GENERATOR=1024,GENERATOR_CAP=196608,STRING_CHUNK=197632,STRING_CAP=49152,ACK_BASE=246784)
 constants.update(NULL_WORD=int.from_bytes(b'null','little'),FALSE_WORD=int.from_bytes(b'false','little'),TRUE_WORD=int.from_bytes(b'true','little'))
 literals=[
 ('QUOTE',b'"'),('CLOSE',b'}'),
 ('PREFIX_COMPLETE',b'{"resultType":"complete","content":[{"type":"text","text":"'),
 ('PREFIX_LEGACY',b'{"content":[{"type":"text","text":"'),
 ('MIDDLE',b'"}],"structuredContent":'),
 ('META',b',"_meta":{"provenance":{"source":"analysis_target","untrusted_content":true}}}')
 ]
 generated=['def literals(w:mutbuf) -> u64:']
 at=640;literal_rows=[]
 for name,raw in literals:
  constants[name+'_AT']=at;constants[name+'_SIZE']=len(raw);literal_rows.append(dict(name=name,offset=at,bytes=len(raw),hex=raw.hex()))
  for offset in range(0,len(raw),8):
   part=raw[offset:offset+8]
   if len(part)==8:generated.append(f'    put(w, {at+offset}, {int.from_bytes(part,"little")})')
   else:
    for j,ch in enumerate(part):generated.append(f'    store(w, {at+offset+j}, {ch})')
  at+=len(raw)
 assert at<=1024
 generated.append('    return 0')
 full=captured[names[1]].decode()+'\n'+'\n'.join(generated)+'\n'
 raw,aliases,proof=support.compile_new(api,captured[names[7]],{'load':'f13','put':'f22'},full,constants,'runtime_rea_readonly_response_writer')
 proof.update(schema='hepta.runtime.rea-readonly-response-writer.v1',constants=constants,aliases=aliases,literals=literal_rows,inputs={n:dict(bytes=len(v),sha256=sha(v))for n,v in captured.items()},generated_pseudo_sha256=sha(full.encode()),generator_bound={'before_key_units_exclusive':16384,'short_key_units':8192,'short_value_units':8192,'maximum_utf8_generator_bytes':147459,'allocated_generator_bytes':196608,'string_chunk_bytes':49152,'note':'Storage bound derived from the original generator; no input, depth, or node-count limit is introduced.'},arena_is_read_only=True,structured_mode_requires_original_finished_utf8_sorted_value=True,wire_mode_requires_prior_successful_original_measurement=True,producer_numbers_require_actual_js_child=True,native_executed=False,public_qualified=False,whole_runtime_qualified=False)
 for n,v in captured.items():assert read(n)==v,n
 target=ROOT/'native/rea_response_writer.hepta';meta=target.with_suffix('.composition.json')
 assert not target.exists()and not meta.exists()
 target.write_bytes(raw);meta.write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
 (ROOT/stem/'generated.pseudo').write_text(full)
 for n,v in captured.items():assert read(n)==v,n
 print(json.dumps(dict(bytes=len(raw),sha256=sha(raw),functions=proof['functions'],blocks=proof['blocks'],operations=proof['operations'])),flush=True)
if __name__=='__main__':main()
