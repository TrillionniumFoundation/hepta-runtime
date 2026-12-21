"""Independent stored-byte audit. No compiler/native/model/gate/DP invocation."""
from pathlib import Path
import gzip,hashlib,json,struct,time
ROOT=Path(__file__).resolve().parents[1]
OLD=Path('/tmp/wsp0b80-hia-residual-native-v1')
OUT=Path('/tmp/wsp0b80-hia-build/lp-residual-native-v2')
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def checked(p):
 b=Path(p['path']).read_bytes();assert ident(b)=={k:p[k] for k in ('bytes','sha256')};return b
def main():
 start=time.process_time_ns();wall=time.monotonic_ns();protocol=(ROOT/'PROTOCOL.json').read_bytes();p=json.loads(protocol)
 result_raw=(OUT/'RESULT.json').read_bytes();result=json.loads(result_raw)
 assert result['passed'] and result['protocol_sha256']==hashlib.sha256(protocol).hexdigest()
 for item in p['pins']:checked(item)
 manifest=json.loads((OUT/'MANIFEST.json').read_bytes());count=0;total=0
 for name,pin in manifest['files'].items():
  b=(OUT/name).read_bytes();assert ident(b)==pin;count+=1;total+=len(b)
 cases=json.loads(checked(p['cases']));ordered=[c for c in cases if c['kind']=='synthetic']+[c for c in cases if c['kind']=='frozen177'];assert len(ordered)==240
 oldcases={c['name']:c for c in json.loads((OLD/'CASES.json').read_bytes()) if c['kind']=='frozen177'}
 groups={};synthetic=[];qwords=actions=tracewords=0;allstates=0
 for i,c in enumerate(ordered):
  record=json.loads((OUT/('%03d.CALL.json'%i)).read_bytes());assert record['name']==c['name'] and record['ordinal']==i and record['passed']
  wire=gzip.decompress(checked(c['wire']));assert ident(wire)==c['wire_logical']
  native_page=gzip.decompress((OUT/('%03d.native.page.gz'%i)).read_bytes());assert ident(native_page)==record['output_actual_page']
  n=c['states'];extent=((len(wire)+64+4095)//4096)*4096;input_page=b'\xcc'*32+wire+b'\xcc'*(extent-32-len(wire))
  assert ident(input_page)==record['input_before_page']==record['input_after_page']
  size=c['output_bytes'];extent=((size+64+4095)//4096)*4096;initial=b'\xcc'*32+b'\xa5'*size+b'\xcc'*(extent-32-size)
  assert ident(initial)==record['output_initial_page'] and len(native_page)==extent
  assert native_page[:32]==initial[:32] and native_page[32+size:]==initial[32+size:]
  assert record['fenv_before_hex']==record['fenv_after_hex'] and record['returned_u64']==c['status'] and record['high32']==0
  body=native_page[32:32+size]
  if c['kind']=='synthetic':
   assert body==checked(c['expected_output']);synthetic.append({'name':c['name'],'status':c['status'],'full_bytes_equal':True,'whole_fenv_equal':True});continue
  g=groups.setdefault(c['group'],{'part':0,'rows':bytearray(),'expectedQ':bytearray(),'expectedA':bytearray(),'actualQ':bytearray(),'actualA':bytearray(),'trace':hashlib.sha256(),'active':0,'states':0,'parameter':wire[64:760]})
  assert c['group_part']==g['part'] and wire[64:760]==g['parameter']
  g['part']+=1;g['states']+=n;g['rows'].extend(wire[760:]);g['expectedQ'].extend(gzip.decompress(checked(c['expected_q'])));g['expectedA'].extend(checked(c['expected_actions']))
  words=list(struct.iter_unpack('<180Q',body[64:]));assert len(words)==n
  active=0
  for j,v in enumerate(words):
   qraw=struct.pack('<6Q',*v[:6]);g['actualQ'].extend(qraw);g['actualA'].append(v[7]);g['trace'].update(struct.pack('<171Q',*v[9:]));active+=v[8]
   assert v[6]==v[-1] and v[8] in (0,1) and v[8]==int(v[6]<0x8000000000000000 and v[6]!=0)
   mask=struct.unpack_from('<Q',wire,760+j*736+728)[0];assert v[7]<6 and mask>>v[7]&1
   parent=wire[760+j*736+680:760+j*736+728];assert qraw[:8]==parent[:8] and qraw[16:]==parent[16:]
  g['active']+=active
  assert struct.unpack_from('<8Q',body)==(int.from_bytes(b'HWSPGAO1','little'),1,n,1440,active,85,171,1)
  qwords+=n*6;actions+=n;tracewords+=n*171;allstates+=n
 audit_worlds=[]
 for name,g in groups.items():
  c=oldcases[name];oldwire=gzip.decompress(checked(c['wire']));oldQ=gzip.decompress(checked(c['expected_q']));oldA=checked(c['expected_actions'])
  assert g['rows']==oldwire[760:] and g['parameter']==oldwire[64:760]
  assert g['expectedQ']==g['actualQ']==oldQ and g['expectedA']==g['actualA']==oldA
  assert g['trace'].hexdigest()==c['expected_trace_sha256'] and g['active']==c['expected_active'] and g['states']==c['states']
  audit_worlds.append({'name':name,'states':g['states'],'chunks':g['part'],'active':g['active'],'trace_sha256':g['trace'].hexdigest(),'Q6':ident(oldQ),'actions':ident(oldA)})
 assert len(groups)==177 and allstates==76984 and qwords==461904 and actions==76984 and tracewords==13164264
 assert result['counts']['mmap_created']==result['counts']['mmap_closed']==480 and result['counts']['native_returns']==240
 assert result['compiler_entries']=={'assemble':1,'compile':1,'emit':2,'verify':3}
 assert result['candidate_decision']=='REJECT_FRESH64_REGRESSION'
 fresh=checked(p['fresh64_result']);assert hashlib.sha256(fresh).hexdigest()=='b6f5aa976550408e7a7dc6c45ba658f601f6c717a754405a3fca7cfefbaf2d0e'
 prior=json.loads(Path('/tmp/wsp0b80-hia-build/lp-residual-native-v1/RESULT.json').read_bytes());assert not prior['passed'] and prior['counts']['native_returns']==prior['counts']['compile_returns']==0 and 'E_HIA_BYTE_ABI' in prior['failure']['message']
 report={'schema':'wsp-native-newLP-independent-saved-byte-audit-v1','passed':True,'protocol':ident(protocol),'actual_result':ident(result_raw),'full_files_checked':count,'file_bytes_checked':total,'pins_checked':len(p['pins']),'real_worlds':177,'real_states':allstates,'real_native_chunks':230,'Q_words_byte_compared':qwords,'actions_byte_compared':actions,'trace_words_hash_bound_per_world':tracewords,'worlds':audit_worlds,'synthetic':synthetic,'all_original_world_partitions_rejoined_exactly':True,'all_native_pages_canaries_and_fenv_equal':True,'prior_v1_ABI_failure_retained':True,'new_native_compiler_parentActor_gate_DP_calls':0,'candidate_decision':'REJECT_FRESH64_REGRESSION','fresh64_result':ident(fresh),'CPU_ns':time.process_time_ns()-start,'wall_ns':time.monotonic_ns()-wall}
 raw=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode();dest=ROOT/'INDEPENDENT_SAVED_BYTE_AUDIT.json'
 with dest.open('xb') as f:f.write(raw)
 print(json.dumps({k:v for k,v in report.items() if k not in ('worlds','synthetic')},sort_keys=True))
if __name__=='__main__':main()
