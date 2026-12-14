"""Independent read-only archive/member audit; zero model/native/solver calls."""
import datetime,hashlib,io,json,pathlib,stat,zipfile
PATH=pathlib.Path('/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp32_c543b3ae_science_attempt_v1/wsp32_snapshot_margin_evidence_private.zip')
EXPECTED=json.loads(r'''{"ATTEMPT_CLAIM.json":{"bytes":353,"sha256":"b82c5145ed99c07e9eeb59bed5f5e6cae9b4a2217c1c29d2cae635572e3f4d01"},"HOST_TRANSPORT_DECISION.json":{"bytes":1631,"sha256":"03c083a535433084daae24cdbac10a20e6e6e417f35c352f014d0be422f4ac28"},"HOST_TRANSPORT_RECEIPT.json":{"bytes":6341,"sha256":"0d5a4cb6573e80f719af69afbfff658c702f552b17da4acabc1735da9bccc3a1"},"run/COMPLETE_FORWARD.json":{"bytes":6169,"sha256":"e3492f49c0fc6773e9fdb37cf9ecd1bcf95d1b0fba6690bb57d3d3e261d28bca"},"run/COMPLETE.json":{"bytes":737,"sha256":"a043484bb9a54eb0aec08dd5c8b77319302bb58441e51817c00c45ed2490812d"},"run/MANIFEST.json":{"bytes":1312,"sha256":"7b7c416f88e16eb4d41634c2af337725face07a396803f41dc5327bc1b718a43"},"run/NATIVE_Q.json":{"bytes":1116,"sha256":"e986a65bd1cf3ed1820b917bb5592d3fc87019bbb459f6691b9e72c0f8adbe93"},"run/NATIVE_terminal.json":{"bytes":988,"sha256":"db2b3a20e6b1674a1a3bf54f4f61bd99e2bfb53c9f83ef49ebde36ea5ff21809"},"run/PROBLEM.json":{"bytes":541,"sha256":"ef674ca17f3b30c293ac98161d2c222df1964ea429fae2bb64f0f9704cdd3199"},"run/PROFILE_AFTER.json":{"bytes":1359,"sha256":"c9902bffce46666d2ea989b344b6ce1087a5aee42a580e3b5c5fa5b63ea5a74e"},"run/PROFILE_BEFORE.json":{"bytes":1359,"sha256":"c9902bffce46666d2ea989b344b6ce1087a5aee42a580e3b5c5fa5b63ea5a74e"},"run/RESULTS.json":{"bytes":15303,"sha256":"9de19752fa685e672960ca24e6a9a81637059d03209b1b77760dad6d2f733386"},"run/RUN_STARTED.json":{"bytes":694,"sha256":"ba237abd148e3fe7edf03518db888e919472d3bddf44635c99adf75e1020fc3f"},"science.stderr.log":{"bytes":0,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},"science.stdout.log":{"bytes":416,"sha256":"a812dae5fe8c682511ccf0a1e0cd72e2845a3d2f3551c2de837ba06d7be2bf71"},"private/CANDIDATE_FORWARD.npz":{"bytes":360914,"sha256":"e9eb116c42f886a8364c3f6e3fcd1703ccb5903e2d6d6490d62235ccf7297492"},"private/MANIFEST.json":{"bytes":755,"sha256":"c50f25ff4e2516eebf8c472741ea324032276cb4cee6cf60e55380c4b17b244f"},"private/ROW_AUDIT.jsonl.gz":{"bytes":212177,"sha256":"7e9e845035bc1a6084be827ec03abd61bcf8e2c860621366e1875f93c2861264"},"private/RUNTIME_AFTER.json":{"bytes":89860,"sha256":"26e16d4faaac975a1f9c16dad840d305df7f854595ef3fc25a4012495578ee83"},"private/RUNTIME_BEFORE.json":{"bytes":89860,"sha256":"26e16d4faaac975a1f9c16dad840d305df7f854595ef3fc25a4012495578ee83"}}''')
EXPECTED_SHA='7d9aae3a76dea737754afde821223a12139b55b71aa7da8bbbee1f42ba63464a'
def sha(b):return hashlib.sha256(b).hexdigest()
s=PATH.lstat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size==606632
b=PATH.read_bytes();a=PATH.stat();assert (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)
assert len(b)==606632 and sha(b)==EXPECTED_SHA
with zipfile.ZipFile(io.BytesIO(b)) as z:
 names=z.namelist();assert len(names)==len(set(names))==20 and set(names)==set(EXPECTED)
 assert sum(i.file_size for i in z.infolist())<16777216
 members={}
 for name in names:
  data=z.read(name);got={'bytes':len(data),'sha256':sha(data)};assert got==EXPECTED[name],name;members[name]=got
 pub=json.loads(z.read('run/MANIFEST.json'));priv=json.loads(z.read('private/MANIFEST.json'));complete=json.loads(z.read('run/COMPLETE.json'));host=json.loads(z.read('HOST_TRANSPORT_RECEIPT.json'));result=json.loads(z.read('run/RESULTS.json'))
 assert complete['public_manifest_sha256']==sha(z.read('run/MANIFEST.json'))
 assert complete['private_manifest_sha256']==pub['private_manifest_sha256']==sha(z.read('private/MANIFEST.json'))
 for name,ident in pub['files'].items():assert members['run/'+name]==ident
 for name,ident in priv['files'].items():assert members['private/'+name]==ident
 for name,ident in host['public_result_manifest'].items():assert members['run/'+name]==ident
 for name,ident in host['private_result_manifest'].items():assert members['private/'+name]==ident
 assert result['progress']==complete['progress']==host['actual_child_progress']
 assert result['all_declared_gates_pass'] and host['all_declared_scientific_gates_pass']
 assert result['protocol_sha256']==host['protocol_sha256']=='c543b3ae8c9662d909f975e430c00f3c4eb69f75fb6a85e67d3e8d7b167c9fe8'
 assert result['progress']['native_calls_completed']==2784 and result['progress']['candidate_predict_calls_completed']==1004
 print(json.dumps({'schema':'wsp32-root-independent-archive-audit-v1','status':'PASS','observed_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'archive':{'bytes':len(b),'sha256':sha(b)},'exact_member_count':len(members),'public_member_count':15,'private_member_count':5,'all_member_hashes_match':True,'public_private_child_host_manifest_links_match':True,'progress_records_match':True,'private_array_members_deserialized':False,'raw_model_or_array_values_emitted':False,'model_calls':0,'native_calls':0,'solver_calls':0,'parameter_writes':0,'scientific_attempts_added':0,'members':members},sort_keys=True))
