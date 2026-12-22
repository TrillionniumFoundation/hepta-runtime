import pathlib,json,hashlib,struct
ROOT=pathlib.Path(__file__).resolve().parent;BASE=ROOT.parent
def sha(b):return hashlib.sha256(b).hexdigest()
def pin(name):b=(ROOT/name).read_bytes();return {'path':name,'bytes':len(b),'sha256':sha(b)}
def write(name,x):
 b=(json.dumps(x,sort_keys=True,indent=2)+'\n').encode()
 with (ROOT/name).open('xb') as f:f.write(b)
 return {'path':name,'bytes':len(b),'sha256':sha(b)}
child=(ROOT/'inputs/CHILD.safetensors').read_bytes();parent=(ROOT/'inputs/LINEAGE_PARENT.safetensors').read_bytes()
assert len(child)==9988 and sha(child)=='94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0'
assert len(parent)==9572 and sha(parent)=='52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73'
def part(b):
 n=struct.unpack('<Q',b[:8])[0];return json.loads(b[8:8+n]),8+n
ch,co=part(child);ph,po=part(parent);name='model.scorer.3.B'
cp=co+ch[name]['data_offsets'][0];pp=po+ph[name]['data_offsets'][0]
old=child[cp:cp+4];new=parent[pp:pp+4];assert old.hex()=='5107e93b' and new.hex()=='f75d813a'
expected=child[:cp]+new+child[cp+4:]
config=(BASE/'runtime-config.json').read_bytes();assert sha(config)=='ecdcd136b0f37e1163053b467cac1ab67b46543f438dc9c0e7bfef5ed62147ac'
protocol={'schema':'hepta.wsp.actual-pocket4-mcp-roundtrip-protocol.v1','epoch':'pocket4-real9988-isolated-mcp-20261221-0b80-v1',
 'transaction_parent_sha256':sha(child),'lineage_parent_sha256':sha(parent),'expected_candidate_sha256':sha(expected),
 'patch':{'path':str(ROOT/'inputs/CHILD.safetensors'),'expected_sha256':sha(child),'tensor_name':name,'edits':[{'index':0,'expected_hex':old.hex(),'replacement_hex':new.hex()}]},
 'runtime':{'host':'desktop','executable':'/home/qian-qi/hia-release-closure-2382-runtime-rebuilt-59ae/target/debug/hepta-runtime','bytes':63676760,'sha256':'de1c731ef7999c0ea2e253f6f15318557fe3228cf0c0f84fe33eaa0d89128c92','source_commit_attested':False},
 'existing_config_path':str(BASE/'runtime-config.json'),'existing_config_sha256':sha(config),'roots_changed':False,
 'scope':'unchanged existing isolated Runtime MCP; copied actual child adapter, no production runtime or weights',
 'whole_lineage_parent_reconstruction_claimed':False,'restore_target':'complete original current-child bytes, not 9572-byte lineage-parent artifact',
 'quality_evidence_available':False,'NDU_priced':False,'must_reject_for_adoption':True,
 'model_forward_calls':0,'Actor_calls':0,'DP_calls':0,'fit_steps':0,'hia_evaluate_calls':0,'production_admission':False,
 'planned_patch_calls':1,'planned_restore_calls':1,
 'failure_policy':'Preserve failed event. Send native inverse only if unattempted; uncertain inverse never blindly replayed. Restore own isolated active file by explicit host fallback only if expected candidate hash matches.',
 'files':[pin(x) for x in ['mcp_client.py','run_once.py','freeze.py','EXISTING_TOOL_CONTRACTS.json','PREPARATION_FAILURES.json','inputs/CHILD.safetensors','inputs/LINEAGE_PARENT.safetensors']],
 'limits':{'per_MCP_reply_seconds':30,'event_job_seconds':120,'snapshot_full_read_bytes':9988},
 'native_model_transaction_not_yet_run':True}
for name in ['mcp_client.py','run_once.py']:compile((ROOT/name).read_bytes(),name,'exec')
p=write('PROTOCOL.json',protocol);r={'protocol':p,'source':pin('run_once.py'),'client_source':pin('mcp_client.py'),'expected_candidate_sha256':sha(expected),'changed_file_offset':cp,'changed_bytes':sum(x!=y for x,y in zip(child,expected)),'Actor':0,'DP':0,'native_model_patch_calls':0}
write('FREEZE_RECEIPT.json',r);print(json.dumps(r))
