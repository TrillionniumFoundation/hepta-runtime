import json,base64,hashlib,zipfile,io,pathlib,os
p=pathlib.Path('/tmp/wsp-hia-kkt-resume20/final_evidence_20261220')
x=json.loads((p/'ARCHIVE_TRANSFER_PACKET.json').read_text()); a=x['archive']; chunks=[]; off=0
for c in x['pages']:
 assert c['path']==a['path'] and c['version']==a['version'] and c['size']==a['size'] and c['offset']==off
 b=base64.b64decode(c['data_base64'],validate=True)
 assert hashlib.sha256(b).hexdigest()==c['chunk_sha256']
 off+=len(b); assert off==c['next_offset']; chunks.append(b)
data=b''.join(chunks)
assert len(data)==890906 and hashlib.sha256(data).hexdigest()=='77f3d3b2b25450aa616901b8c881cac51753ea6fd623a54d7ca5b2a2f5bd3c87'
z=zipfile.ZipFile(io.BytesIO(data)); assert z.testzip() is None
m=json.loads(z.read('ARCHIVE_MANIFEST.json'))
assert len(z.namelist())==132 and len(set(z.namelist()))==132
assert len(m['files'])==131 and set(z.namelist())=={'ARCHIVE_MANIFEST.json'}|{f['path'] for f in m['files']}
for f in m['files']:
 b=z.read(f['path']); assert len(b)==f['bytes'] and hashlib.sha256(b).hexdigest()==f['sha256'] and f['link_count']==1
assert sum(f['bytes'] for f in m['files'])==6744569
pins={'original-session/STDIO_RESULT.json':'24210cf6a11bb724fbc49bd5e4bf00c4c61d4baa7aa4be945265bcb73bbf137d','continuation/STDIO_RESULT.json':'b08589ef80e99e8efe03e89c420fbcba89b8e3f529e9898beb76a756d2d03a75','qualified-build/BUILD_RESULT.json':'255d00a20989aabb0df290f9943b3f2927c955c2bd1f2afa77e0c74b48b67215','qualified-build/SOURCE_MANIFEST_FROZEN.json':'81f5a1f852cedf261f10021c50ead1a8a22d767cbceeaa903645b3746970e84c'}
for f,h in pins.items(): assert hashlib.sha256(z.read(f)).hexdigest()==h
old=json.loads(z.read('original-session/STDIO_RESULT.json')); new=json.loads(z.read('continuation/STDIO_RESULT.json'))
assert old['passed'] is False and new['passed'] is True and new['original_session_remains_failed'] is True
for f in ['historical_D_planning_gate','quality_admission','production_admission']: assert m[f] is False and new[f] is False
assert new['native_KKT_calls']==5 and new['tool_calls']==9 and new['JSON_RPC_requests']==11
assert new['counts']['HIA_F32_patch_native_receipts']==2 and new['combined_F32_patch_native_receipts']==4
assert new['counts']['prior54_controls_repeated']==0 and new['model_parameter_selection']==0
bp=z.read('original-session/input/BP4.safetensors'); assert len(bp)==17592
models=[f for f in m['files'] if f['path'].endswith('/model.safetensors')]
assert len(models)==4
expected={'wc1_9890e1bcdc0a4c7e5866667d4ef72237468502e3c786ed29ecc7b450e6a52caa':'1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134','wc1_f2e6742fda19f2c44d6351c3b904efbe9ffa9368f3b1e0429a184d70ab25ff94':'1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134','wc1_3cb2f4e5643a488a32dc0279d8368de7535794e42e0e3a4b093dae40227971ff':'6c97919fcac25af82e61691c05e66ad2fa4dd101cedfcb6c63c0066a51ae9d95','wc1_bc69a3ddb27018c787e822196d961321e1e4753321dc8fc98d6e982ce26129fe':'6c97919fcac25af82e61691c05e66ad2fa4dd101cedfcb6c63c0066a51ae9d95'}
byid={}
for f in models:
 id=f['path'].split('/')[-2]; b=z.read(f['path']); assert len(b)==17592 and hashlib.sha256(b).hexdigest()==expected[id]; byid[id]=b
assert byid['wc1_9890e1bcdc0a4c7e5866667d4ef72237468502e3c786ed29ecc7b450e6a52caa']==bp==byid['wc1_f2e6742fda19f2c44d6351c3b904efbe9ffa9368f3b1e0429a184d70ab25ff94']
assert byid['wc1_3cb2f4e5643a488a32dc0279d8368de7535794e42e0e3a4b093dae40227971ff']==byid['wc1_bc69a3ddb27018c787e822196d961321e1e4753321dc8fc98d6e982ce26129fe']
out=p/'HeptaRuntime_Q147_KKT_MCP_Consumer_Qualified_20261220.private.zip'
assert not out.exists()
with out.open('xb') as f: f.write(data)
os.chmod(out,0o600)
v={'passed':True,'path':str(out),'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),'transfer_pages':14,'zip_members':132,'all_manifest_files_verified':131,'source_bytes':6744569,'original_failed_result_preserved':True,'four_models_full_bytes_verified':True,'full_BP4_inverse_equal':True,'D_generation1_and2_full_bytes_equal':True,'new_MCP_native_model_oracle':0,'historical_D_planning_gate':False,'quality_admission':False,'production_admission':False,'pinned_records':pins}
(p/'ARCHIVE_LOCAL_VERIFICATION.json').write_text(json.dumps(v,indent=2,sort_keys=True)+'\n')
print(json.dumps(v))

