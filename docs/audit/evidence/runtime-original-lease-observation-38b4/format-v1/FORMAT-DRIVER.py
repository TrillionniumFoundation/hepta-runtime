import difflib,hashlib,json,os,pathlib,platform,subprocess,sys,time
RUSTFMT="/home/qq/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustfmt"
RUSTFMT_SHA="56b31ad3ec8fe0277a2884a189e243b8f04e9b48e5fd22e547c1516c5f8fd34c"
SOURCE="becbe854c2c51815658802680de7f47493af836e"
PATHS=("src/mcp/runtime/hia_release_ledger.rs","src/mcp/runtime/jobs.rs","src/mcp/hia_provider.rs","src/mcp/runtime/hia_release_ledger_tests.rs","src/mcp/hia_provider_tests.rs","src/mcp/runtime/effect_owner_fence_tests.rs")
def digest(raw):return hashlib.sha256(raw).hexdigest()
def git(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
started=time.monotonic_ns()
result={"schema":"runtime.original-lease-observation.rustfmt.v1","source_commit":SOURCE,"mode":"stdin_stdout_memory_only","compiler_or_unit_tests_executed":False,"worker_or_native_fixture_executed":False,"rows":[]}
status=1
try:
    raw=sys.stdin.buffer.read((1<<20)+1)
    if len(raw)>1<<20:raise ValueError("fixed formatter input exceeds its bound")
    data=json.loads(raw)
    if set(data)!={"schema","source_commit","files"} or data["schema"]!="runtime.original-lease-observation.format-input.v1" or data["source_commit"]!=SOURCE:raise ValueError("fixed input identity differs")
    if tuple(row["path"] for row in data["files"])!=PATHS:raise ValueError("fixed formatting paths differ")
    result["input_sha256"]=digest(raw)
    binary=pathlib.Path(RUSTFMT).read_bytes()
    if digest(binary)!=RUSTFMT_SHA:raise ValueError("formatter source identity differs")
    for name in ("/rustfmt.toml","/.rustfmt.toml"):
        if os.path.lexists(name):raise ValueError("unexpected root formatter configuration")
    result["rustfmt_sha256"]=RUSTFMT_SHA
    result["config"]="hard_tabs=true"
    result["python_version"]=sys.version
    result["machine"]=platform.machine()
    v=subprocess.run([RUSTFMT,"--version"],cwd="/",stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
    result["version"]={"returncode":v.returncode,"stdout":v.stdout.decode(),"stderr":v.stderr.decode()}
    if v.returncode:raise ValueError("formatter version query failed")
    for row in data["files"]:
        if set(row)!={"path","content","git","sha256","bytes"}:raise ValueError("fixed source row differs")
        before=row["content"].encode()
        if len(before)!=row["bytes"] or digest(before)!=row["sha256"] or git(before)!=row["git"]:raise ValueError("source input pin differs")
        argv=[RUSTFMT,"--edition","2021","--emit","stdout","--config","hard_tabs=true"]
        call_start=time.monotonic_ns()
        call=subprocess.run(argv,input=before,cwd="/",stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
        after=call.stdout
        record={"path":row["path"],"argv":argv,"source_git":row["git"],"source_sha256":row["sha256"],"returncode":call.returncode,"elapsed_ns":time.monotonic_ns()-call_start,"stderr":call.stderr.decode(),"bytes":len(after),"sha256":digest(after),"git":git(after),"identical":before==after,"line_edits":[]}
        result["rows"].append(record)
        if call.returncode or not after:raise ValueError("formatter failed for fixed source path")
        a=before.decode().splitlines(True);b=after.decode().splitlines(True)
        for kind,i,j,k,l in difflib.SequenceMatcher(a=a,b=b,autojunk=False).get_opcodes():
            if kind!="equal":record["line_edits"].append({"start":i,"end":j,"lines":b[k:l]})
        rebuilt=list(a)
        for edit in reversed(record["line_edits"]):rebuilt[edit["start"]:edit["end"]]=edit["lines"]
        if "".join(rebuilt).encode()!=after:raise ValueError("format edits do not reconstruct exact stdout")
    if digest(pathlib.Path(RUSTFMT).read_bytes())!=RUSTFMT_SHA:raise ValueError("formatter bytes changed")
    status=0
except BaseException as error:
    result["error"]={"type":type(error).__name__,"message":str(error)}
result["returncode"]=status
result["elapsed_ns"]=time.monotonic_ns()-started
print(json.dumps(result,sort_keys=True,indent=2),flush=True)
raise SystemExit(status)
