#!/usr/bin/env python3
import hashlib,json,pathlib,subprocess,sys,time
P=pathlib.Path
root=P(__file__).resolve().parent
hepta=P("/home/qq/hia-source-map-cf09-core/official09-rebuild-v3/Hepta")
compiler=P("/home/qq/hia-runtime-network-8a2b/native-compiler-v2/B3.image.bin")
pin=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
sources={str(p.relative_to(root)):p.read_bytes() for p in root.rglob("*") if p.is_file()}
commands=[
("source-review",[str(root/"review_sources.py")],60),
("author",[str(root/"author_admission.py"),"--hepta",str(hepta),"--output",str(root/"generated-v4")],60),
("build",[str(root/"build_admission.py"),"--hepta",str(hepta),"--compiler",str(compiler),"--source",str(root/"generated-v4/source_map_admission_v1.hepta"),"--output",str(root/"native-v4")],120),
("qualification",[str(root/"qualify_admission.py"),"--hepta",str(hepta),"--official-inputs",str(root/"evidence/official09-inputs.json"),
"--oracle-build-manifest","/home/qq/hia-source-map-cf09-admission/oracle-v1/build/BUILD.json",
"--base-oracle-recipe","/home/qq/hia-source-map-cf09-oracle/publication",
"--mappings-root","/home/qq/hia-source-map-cf09-core","--content-root","/home/qq/hia-source-map-cf09-content",
"--query-root","/home/qq/hia-source-map-cf09-query","--output",str(root/"qualification-v4")],1800)]
records=[]
for label,args,timeout in commands:
 argv=[sys.executable,"-I","-B",*args];started=time.monotonic_ns()
 done=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
 (root/(label+".stdout")).write_bytes(done.stdout);(root/(label+".stderr")).write_bytes(done.stderr)
 record={"label":label,"argv":argv,"returncode":done.returncode,"elapsed_ns":time.monotonic_ns()-started,"stdout":pin(done.stdout),"stderr":pin(done.stderr)}
 records.append(record);(root/"RUN.json").write_text(json.dumps({"calls":records,"complete":False},sort_keys=True,indent=2)+"\n")
 print(json.dumps(record,sort_keys=True),flush=True)
 if done.returncode:raise SystemExit(done.returncode)
 if label=="build":
  result=json.loads((root/"native-v4/BUILD.json").read_bytes())
  assert result["source"]=={"bytes":184787,"sha256":"c5d713396ca7f1bdeccbe23589e102a20a89d014e7a0aca6a35f85f8164553e9"}
  assert result["image"]=={"bytes":210941,"sha256":"b4c8f9d227948d6e80c5a06f41ce7fd1decdf61a71f4761c9c0b38f52ca39689"}
for name,raw in sources.items():assert (root/name).read_bytes()==raw,name
result=json.loads((root/"qualification-v4/RESULT.json").read_bytes())
assert result["status"]=="PASS"
(root/"RUN.json").write_text(json.dumps({"calls":records,"complete":True,"result":pin((root/"qualification-v4/RESULT.json").read_bytes()),"compiler_guards_unchanged":True,"production_activated":False},sort_keys=True,indent=2)+"\n")
print(json.dumps({"status":"PASS","counts":result["counts"],"json_families":result["json_diagnostic_family_matches"],"json_positions":result["json_diagnostic_positions_equal"]},sort_keys=True),flush=True)
