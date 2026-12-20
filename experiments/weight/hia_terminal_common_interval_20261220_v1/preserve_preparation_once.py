import hashlib,json,pathlib,zipfile
root=pathlib.Path('/tmp/wsp-hia-common-interval-20261220-v1')
expected=json.loads((root/'REUSED_SOURCE_BYTE_EXPECTATIONS.private.json').read_text())
reused=[]
for e in expected:
    b=(root/'source'/e['name']).read_bytes()
    assert b==e['content'].encode()
    assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==e['git_blob_sha1']
    reused.append({'path':'source/'+e['name'],'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':e['git_blob_sha1'],'full_byte_equality':True})
sourcepaths=sorted(p for p in (root/'source').iterdir() if p.is_file())
selected=sourcepaths+[root/'MATH_AND_ABI_ZH.md',root/'PREPARATION_PROTOCOL.json']
def pin(p):
    b=p.read_bytes()
    return {'path':str(p.relative_to(root)),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def write_new(name,obj):
    b=(json.dumps(obj,indent=2,sort_keys=True)+'\n').encode()
    with (root/name).open('xb') as f:f.write(b)
    return pin(root/name)
generation=json.loads((root/'source'/'terminal_common_interval.generation.json').read_text())
assert generation['sha256']=='fbef73cd431a93547b81621374f562a7daa6a9c3188b5bf559bb986f4aafc0ed'
assert hashlib.sha256((root/'source'/'terminal_common_interval.hepta').read_bytes()).hexdigest()==generation['sha256']
manifest={'schema':'hepta.common-interval.source-manifest.v1','scope':'all planner implementation/source, exact ABI and preparation protocol; metadata receipts bound separately','files':[pin(p) for p in selected],'source_file_count':len(sourcepaths),'complete_input_file_count':len(selected),'HIA_compile_native_fixture_calls':0}
mp=write_new('SOURCE_FROZEN_MANIFEST.json',manifest)
receipt={'schema':'hepta.common-interval.preparation-receipt.v1','source_manifest':mp,'reused_source_equality':reused,'symbolic_generation':generation,'python_AST_syntax_files_checked':13,'HIA_parse_calls':0,'HIA_compile_calls':0,'native_calls':0,'reference_or_fixture_evaluations':0,'models_Actor_DP_solvers':0,'quality_admission':False,'production_admission':False,'functionally_qualified':False}
rp=write_new('PREPARATION_RECEIPT.json',receipt)
ready={'schema':'hepta.common-interval.ready-for-source-review.v1','source_manifest':mp,'preparation_receipt':rp,'protocol':pin(root/'PREPARATION_PROTOCOL.json'),'math_and_ABI':pin(root/'MATH_AND_ABI_ZH.md'),'generated_HIA':pin(root/'source'/'terminal_common_interval.hepta'),'source_directory':str(root/'source'),'status':'source complete; functional driver and execution request require separate freeze and review','new_execution_authorized':False,'proposed_native_cases':24,'original_Q147_or_684_build_rerun':0}
yp=write_new('READY_FOR_ROOT.json',ready)
members=selected+[root/'SOURCE_FROZEN_MANIFEST.json',root/'PREPARATION_RECEIPT.json',root/'READY_FOR_ROOT.json']
am={'schema':'hepta.common-interval.source-archive.v1','files':[pin(p) for p in members],'total_bytes':sum(p.stat().st_size for p in members),'new_compile_native_fixture_model_calls':0}
dst=root/'HeptaRuntime_Common_Terminal_Interval_Planner_Preparation_20261220_v1.zip'
with zipfile.ZipFile(dst,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
    for p in members:
        zi=zipfile.ZipInfo(str(p.relative_to(root)),date_time=(2026,12,20,0,0,0));zi.compress_type=zipfile.ZIP_DEFLATED;zi.external_attr=0o100600<<16;z.writestr(zi,p.read_bytes())
    zi=zipfile.ZipInfo('ARCHIVE_MANIFEST.json',date_time=(2026,12,20,0,0,0));zi.compress_type=zipfile.ZIP_DEFLATED;zi.external_attr=0o100600<<16;z.writestr(zi,(json.dumps(am,indent=2,sort_keys=True)+'\n').encode())
with zipfile.ZipFile(dst) as z:
    assert z.testzip() is None and len(z.namelist())==21 and len(set(z.namelist()))==21
    for f in am['files']:
        b=z.read(f['path']);assert len(b)==f['bytes'] and hashlib.sha256(b).hexdigest()==f['sha256']
result={'archive':pin(dst),'members':21,'all_manifest_files_verified':20,'source_manifest':mp,'protocol':ready['protocol'],'math_and_ABI':ready['math_and_ABI'],'generated_HIA':ready['generated_HIA'],'ready_for_root':yp,'new_compile_native_fixture_model_calls':0}
write_new('SOURCE_ARCHIVE_VERIFICATION.json',result)
print(json.dumps(result))
