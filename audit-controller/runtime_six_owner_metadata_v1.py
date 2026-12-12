#!/usr/bin/env python3
"""Independent hosted six-owner Runtime metadata; original product operations and 180/60/3 bounds retained."""
import argparse, hashlib, json, os, re, signal, stat, subprocess, sys, time, traceback
from pathlib import Path
def sha(raw): return hashlib.sha256(raw).hexdigest()
def git_blob(raw): return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def enc(value): return (json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def require(value,message):
    if not value: raise RuntimeError(message)
def record(path,value):
    raw=enc(value)
    with Path(path).open("xb") as s: s.write(raw); s.flush(); os.fsync(s.fileno())
    return {"path":str(path),"bytes":len(raw),"sha256":sha(raw)}
def identity(path):
    invocation=Path(path).absolute(); resolved=invocation.resolve(strict=True)
    require(stat.S_ISREG(resolved.stat().st_mode),"tool must be regular")
    raw=resolved.read_bytes()
    return {"invocation":str(invocation),"resolved":str(resolved),"bytes":len(raw),"sha256":sha(raw)}
def command(label,argv,*,cwd,env,cap=60,expected=0,reserve=0,stdin=None):
    require(DEADLINE-time.monotonic()>reserve,"absolute deadline exhausted before "+label)
    require(Path(str(argv[0])).is_absolute(),"absolute invocation required")
    row={"label":label,"argv":[str(x) for x in argv],"cwd":str(cwd),"status":"STARTED","cap_seconds":cap,"expected_exit":expected}
    COMMANDS.append(row); start=time.monotonic(); proc=None; failure=None
    outpath=EVIDENCE/(label+".stdout"); errpath=EVIDENCE/(label+".stderr")
    with outpath.open("xb") as out,errpath.open("xb") as err:
        try:
            proc=subprocess.Popen(row["argv"],cwd=cwd,env=env,stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                stdout=out,stderr=err,start_new_session=True)
            row["pid"]=proc.pid
            proc.communicate(input=stdin,timeout=min(cap,max(.001,DEADLINE-time.monotonic()-reserve)))
            row["returncode"]=proc.returncode
            require(proc.returncode==expected,label+": unexpected original exit "+str(proc.returncode))
            row["status"]="COMPLETED"
        except BaseException as exc:
            failure=exc; row["status"]="FAILED"; row["error"]=type(exc).__name__+": "+str(exc)
            if proc is not None and proc.poll() is None:
                cleanup_deadline=min(DEADLINE+3,time.monotonic()+3)
                try:
                    os.killpg(proc.pid,signal.SIGKILL); proc.wait(timeout=max(.001,cleanup_deadline-time.monotonic()))
                    row["own_process_group_killed"]=True; row["returncode_after_cleanup"]=proc.returncode
                except BaseException as cleanup: row["cleanup_error"]=type(cleanup).__name__+": "+str(cleanup)
        finally: row["elapsed_seconds"]=time.monotonic()-start
    for key,path in (("stdout",outpath),("stderr",errpath)):
        raw=path.read_bytes(); row[key]={"path":str(path),"bytes":len(raw),"sha256":sha(raw)}
    if failure is not None: raise failure
    return outpath.read_bytes(),errpath.read_bytes(),row
def git(label,root,*tail,stdin=None):
    return command(label,[GIT,"-C",str(root),*tail],cwd=root,env=GIT_ENV,stdin=stdin)[0]
def metadata(label,root):
    gd=git(label+"-git-dir",root,"rev-parse","--absolute-git-dir").decode().strip()
    return {"head":git(label+"-head",root,"rev-parse","HEAD").decode().strip(),
        "head_tree":git(label+"-tree",root,"rev-parse","HEAD^{tree}").decode().strip(),
        "index_sha256":sha((Path(gd)/"index").read_bytes())}
def source_map(label,root,tree,expected_count=5365):
    result={}
    for row in git(label+"-tree",root,"ls-tree","-rz","--full-tree",tree).split(b"\0"):
        if not row: continue
        left,raw_path=row.split(b"\t",1); mode,kind,blob=left.decode().split(); path=raw_path.decode()
        require(kind=="blob" and not Path(path).is_absolute() and ".." not in Path(path).parts,"invalid tree entry")
        item=root/path; st=item.lstat()
        if mode=="120000":
            require(stat.S_ISLNK(st.st_mode),"source symlink mismatch"); raw=os.readlink(item).encode()
        else:
            require(mode in {"100644","100755"} and stat.S_ISREG(st.st_mode) and not item.is_symlink(),"source type mismatch")
            require(st.st_uid==os.getuid() and st.st_nlink==1 and not(st.st_mode&0o022),"source custody mismatch: "+path)
            require(bool(st.st_mode&0o111)==(mode=="100755"),"source mode mismatch: "+path); raw=item.read_bytes()
        item_id={"mode":mode,"bytes":len(raw),"sha256":sha(raw),"git_blob":git_blob(raw)}
        require(item_id["git_blob"]==blob,"source blob mismatch: "+path); result[path]=item_id
        require(time.monotonic()<DEADLINE,"source observation deadline exhausted")
    require(len(result)==expected_count,"source count mismatch")
    receipt=record(EVIDENCE/(label+".json"),result)
    receipt.update(files=len(result),source_bytes=sum(x["bytes"] for x in result.values()),tree=tree)
    return result,receipt


import ast, shutil, tomllib
COMMIT="93269cf7e158d4dd51125c3cee5929af6e3d32d7"
TREE="8f8f47c9442139993cadd224dd5cd00bb90cecc7"
MAP_SHA="65dc0f89da37dba0e40e571aa7edea1cee451713915b9cab4205652fe301d557"
CATALOG="1487a2ca985e5b99951cc1e2b4bd900c4ff3a4d8de04e64777d564762472f91a"
PRODUCER="04874475c36ef4548f99bbb9c6948d3bc3e7c0a5"
PRODUCER_TREE="146b81935adce50218282855464ccdf1cb8f92ec"
GENERATED=("deploy/contracts/hepta-hia-agent-native-v1.json","docs/rea-native/compatibility/REA_6_8_0_LEDGER.json")
p=argparse.ArgumentParser()
p.add_argument("--self-sha256",required=True);p.add_argument("--payload",required=True);p.add_argument("--payload-sha256",required=True)
p.add_argument("--binding",required=True);p.add_argument("--binding-sha256",required=True)
p.add_argument("--absolute-deadline",type=float,required=True)
args=p.parse_args();START=time.monotonic();DEADLINE=args.absolute_deadline
require(sys.flags.isolated==1 and sys.dont_write_bytecode and sys.flags.optimize==0,"Python -I -B without optimize required")
require(START<DEADLINE<=START+180,"metadata retains the declared 180 second total budget")
def frozen_bytes(path,limit=2*1024*1024):
    path=Path(path);before=path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_uid==os.geteuid() and before.st_nlink==1
        and not before.st_mode&0o022 and before.st_size<=limit,"owned bounded binding input required")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),"rb") as stream:
        opened=os.fstat(stream.fileno());raw=stream.read(limit+1);after=os.fstat(stream.fileno())
    final=path.lstat()
    state=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_uid,s.st_nlink)
    require(state(before)==state(opened)==state(after)==state(final) and len(raw)==before.st_size,
        "binding input changed during read")
    return raw
binding_raw=frozen_bytes(args.binding);require(sha(binding_raw)==args.binding_sha256,"hosted binding changed")
BINDING=json.loads(binding_raw)
require(BINDING["schema"]=="hepta.audit.runtime-six-owner.github-metadata-input.v1"
    and BINDING["base_commit"]==COMMIT and BINDING["base_tree"]==TREE
    and BINDING["producer_commit"]==PRODUCER and BINDING["producer_tree"]==PRODUCER_TREE,
    "exact independent hosted metadata binding required")
environment=BINDING["execution_environment"]
require(os.environ.get("GITHUB_ACTIONS")=="true"
    and os.environ.get("GITHUB_REPOSITORY")=="TrillionniumFoundation/hepta-runtime"
    and os.environ.get("GITHUB_EVENT_NAME")=="push"
    and os.environ.get("GITHUB_REF")=="refs/heads/audit/runtime-six-owner-metadata-only-a6095"
    and environment["controller_commit"]==os.environ.get("GITHUB_SHA")
    and environment["run_id"]==os.environ.get("GITHUB_RUN_ID")
    and environment["run_attempt"]==os.environ.get("GITHUB_RUN_ATTEMPT"),
    "actual hosted controller run differs")
require(BINDING["limits"]=={"total_seconds":180,"per_command_max":60,"cleanup_seconds":3},
    "original Runtime metadata limits changed")
TASK=Path(BINDING["metadata_task"]);DONOR=Path(BINDING["donor"]);ROOT=TASK/"Runtime"
GIT=BINDING["tools"]["git"]["invocation"];MAP=Path(BINDING["base_source_manifest"])
RUSTFMT=Path(BINDING["tools"]["rustfmt"]["invocation"]);RUSTFMT_SHA=BINDING["tools"]["rustfmt"]["sha256"]
DONOR_HEAD=COMMIT;DONOR_HEAD_TREE=TREE;DONOR_INDEX_SHA=BINDING["donor_metadata"]["index_sha256"]
outer=Path(args.binding).parent.parent
require(Path(args.binding)==outer/"frozen-inputs/metadata-input.json"
    and TASK==outer/"metadata-attempt01" and MAP==outer/"frozen-inputs/base-source-manifest.json"
    and Path(args.payload)==outer/"frozen-inputs/authoring-payload.json"
    and args.payload_sha256==BINDING["payload"]["sha256"]
    and BINDING["donor_metadata"]["head"]==COMMIT
    and BINDING["donor_metadata"]["head_tree"]==TREE,
    "hosted task/source boundary differs")
os.umask(0o022);TASK.mkdir(mode=0o700,exist_ok=False);(TASK/"tmp").mkdir(mode=0o700)
EVIDENCE=TASK/"evidence";EVIDENCE.mkdir(mode=0o700)
COMMANDS=[];GIT_ENV={**os.environ,"GIT_OPTIONAL_LOCKS":"0","GIT_NO_LAZY_FETCH":"1","GIT_TERMINAL_PROMPT":"0","TMPDIR":str(TASK/"tmp")}
REPORT={"schema":"hepta.audit.runtime-six-owner.github-metadata.v1","status":"STARTED","commands":COMMANDS,
 "base_commit":COMMIT,"base_tree":TREE,"scope":"Exact eleven-file six-owner source on published 93269, actual all-tracked reference inventory, format and official family/identity generation only.",
 "execution_environment":environment,"binding":{"path":args.binding,"bytes":len(binding_raw),"sha256":sha(binding_raw)},
 "qualification_executed":False,"cargo_compilation":False,"tests_executed":0,"ssh_calls":0,
 "budgets":{"total_seconds":180,"per_command_max":60,"cleanup_seconds":3,"origin":"Original reviewed Runtime metadata allowance; independent hosted observation, not private-run reuse."},
 "detached_descendant_containment":False}
def stop_for_outer_deadline(signum,frame):
    raise TimeoutError("outer Runtime metadata owner requested deadline cleanup")
signal.signal(signal.SIGTERM,stop_for_outer_deadline)

def private_file_state(path):
    path=Path(path)
    if not path.exists() and not path.is_symlink(): return {"path":str(path),"absent":True}
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and not path.is_symlink() and st.st_uid==os.getuid()
        and st.st_nlink==1 and not(st.st_mode&0o022),"private metadata custody mismatch: "+str(path))
    raw=path.read_bytes()
    return {"path":str(path),"bytes":len(raw),"sha256":sha(raw),"device":st.st_dev,"inode":st.st_ino,
        "uid":st.st_uid,"mode":stat.S_IMODE(st.st_mode),"nlink":st.st_nlink}
def flattened_alternates(start):
    visited=set(); active=set(); ordered=[]; rows=[]
    forbidden=(ROOT/".git"/"objects").resolve(strict=True)
    def walk(value):
        path=Path(value).resolve(strict=True)
        require(path!=forbidden,"donor chain includes this new private clone")
        require(str(path) not in active,"cycle in declared object alternates")
        if str(path) in visited: return
        require(len(visited)<64,"declared alternates exceed 64 directories")
        st=path.stat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and not(st.st_mode&0o022),
            "declared object-directory custody mismatch: "+str(path))
        visited.add(str(path)); active.add(str(path)); ordered.append(str(path))
        alternate=path/"info"/"alternates"
        row={"objects":str(path),"device":st.st_dev,"inode":st.st_ino,"uid":st.st_uid,
            "mode":stat.S_IMODE(st.st_mode),"alternates":private_file_state(alternate)}
        rows.append(row)
        if not row["alternates"].get("absent"):
            require(row["alternates"]["bytes"]<=65536,"declared alternates file exceeds metadata cap")
            raw=alternate.read_bytes(); require(sha(raw)==row["alternates"]["sha256"],"declared alternates changed during read")
            for line in raw.decode("utf-8","strict").splitlines():
                if not line: continue
                require(not line.startswith('"') and "\x00" not in line and "\r" not in line,
                    "quoted or control-containing alternate is not supported")
                target=Path(line)
                walk(target if target.is_absolute() else path/target)
        active.remove(str(path))
    walk(start)
    return {"ordered_object_directories":ordered,"observations":rows}

REA_SCRIPT="\nimport copy, importlib.util, json, sys\nfrom pathlib import Path\nroot = Path(sys.argv[1])\nspec = importlib.util.spec_from_file_location(\"rea_projection\", root/\"scripts/rea_compatibility_ledger.py\")\nm = importlib.util.module_from_spec(spec)\nspec.loader.exec_module(m)\ninputs, mapping, environment, stored = [m.read_json(root/p) for p in\n    (m.INPUTS_PATH, m.MAP_PATH, m.ENVIRONMENT_PATH, m.LEDGER_PATH)]\nsnapshots = m.snapshot_rows(stored[\"tools\"])\nm.require(m.digest_json(snapshots) == inputs[\"catalog_snapshot_sha256\"], \"retained catalog snapshot differs\")\nprojected = m.assemble_ledger(root, m.published_pin(root,inputs), inputs, mapping,\n                            environment, snapshots)\nleft, right = copy.deepcopy(stored), copy.deepcopy(projected)\nfor value in (left, right):\n    value[\"runtime\"].pop(\"source_files\")\n    value[\"runtime\"].pop(\"source_manifest_sha256\")\nm.require(left == right, \"REA semantics outside two Runtime identity fields changed\")\nm.require(projected[\"summary\"][\"open_tools\"] == 229 and projected[\"summary\"][\"qualified_tools\"] == 0,\n          \"REA qualification scope changed\")\nold = {r[\"path\"]:r for r in stored[\"runtime\"][\"source_files\"]}\nnew = {r[\"path\"]:r for r in projected[\"runtime\"][\"source_files\"]}\nm.require(set(old) == set(new), \"REA source inventory changed\")\nchanged = sorted(p for p in old if old[p] != new[p])\nm.require(set(changed) <= {\"src/mcp/server.rs\", \"src/mcp/server_tests.rs\"},\n          \"REA mapped fingerprints changed outside the two authored server files\")\nm.require(len(old) == 373, \"REA mapped inventory count changed\")\nm.write_json(root/m.LEDGER_PATH, projected)\nprint(json.dumps({\"open_tools\":229,\"qualified_tools\":0,\n    \"raw_reference_authenticity\":\"NOT_REVERIFIED\",\"source_identity_changes\":changed,\n    \"row_semantics_unchanged\":True,\"used_original_projection_functions\":True},sort_keys=True))\n"

def authored_identity(path):
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and not path.is_symlink() and st.st_uid==os.getuid()
        and st.st_nlink==1 and not(st.st_mode&0o022),"authored source custody mismatch: "+str(path))
    raw=path.read_bytes()
    return {"bytes":len(raw),"sha256":sha(raw),"git_blob":git_blob(raw),
        "mode":"100755" if st.st_mode&0o111 else "100644"}
def index_git(label,*tail,stdin=None):
    env={**GIT_ENV,"GIT_INDEX_FILE":str(EVIDENCE/"candidate.index")}
    return command(label,[GIT,"-C",str(ROOT),*tail],cwd=ROOT,env=env,stdin=stdin)[0]
failure=None
try:
    REPORT["method_before"]=identity(__file__);require(REPORT["method_before"]["sha256"]==args.self_sha256,"method changed")
    require(sys.platform=="linux" and os.getuid()!=0,"non-root Linux controller required")
    for key in ("GIT_DIR","GIT_COMMON_DIR","GIT_OBJECT_DIRECTORY","GIT_ALTERNATE_OBJECT_DIRECTORIES","GIT_INDEX_FILE","LD_PRELOAD","PYTHONPATH","PYTHONHOME"):
        require(not os.environ.get(key),"ambient source/import override refused: "+key)
    require(not any(k.startswith(("HEPTA_HIA_","HIA_TRANSPORT_")) for k in os.environ),"ambient HIA selection refused")
    payloadraw=Path(args.payload).read_bytes()
    require(sha(payloadraw)==args.payload_sha256,"payload changed");payload=json.loads(payloadraw)
    require(payload["schema"]=="hepta.audit.runtime-six-owner-on-ssh-authored-input.v1" and payload["base_commit"]==COMMIT
        and payload["base_tree"]==TREE and payload["base_map_sha256"]==MAP_SHA,"payload base changed")
    REPORT["payload"]={"path":args.payload,"bytes":len(payloadraw),"sha256":sha(payloadraw)}
    require(len(payload["files"])==11 and len({x["path"] for x in payload["files"]})==11,"authored path count changed")
    require(payload["producer"]["commit"]==PRODUCER and payload["producer"]["tree"]==PRODUCER_TREE
        and payload["producer"]["official_catalog"]=={"bytes":251409,"sha256":CATALOG,
            "git_blob":"edae36c21fc14912848b791a6e3e0fe415034f9e"},"actual producer/catalog binding changed")
    require(payload["base_source_files"]==5365 and payload["base_source_bytes"]==163602238,"base source denominator changed")
    authored={item["path"]:item for item in payload["files"]}
    require(all(item["before"] is not None for item in authored.values()),"this candidate adds no source path")
    require(not(set(authored)&set(GENERATED)),"authored and official generated paths overlap")
    require(len(payload["inherited_ssh_files"])==6,"inherited SSH identity count changed")
    fs=os.statvfs(TASK)
    REPORT["filesystem"]={"device":TASK.stat().st_dev,"uid":TASK.stat().st_uid,
        "available_bytes_not_quota_guarantee":fs.f_bavail*fs.f_frsize,"noexec":bool(fs.f_flag&getattr(os,"ST_NOEXEC",8))}
    require(TASK.stat().st_uid==os.getuid() and not REPORT["filesystem"]["noexec"],"new private filesystem custody mismatch")
    capraw=frozen_bytes(outer/"evidence/preparation/capacity.json")
    require(sha(capraw)==BINDING["capacity"]["sha256"] and len(capraw)==BINDING["capacity"]["bytes"],
        "actual hosted capacity observation changed")
    cap=json.loads(capraw)
    require(cap["status"]=="PASS" and cap["allocation_bytes"]==268435456
        and TASK.stat().st_dev==cap["device"] and cap["uid"]==os.geteuid()
        and cap["probe_removed"] is True and cap["future_quota_guaranteed"] is False,
        "actual hosted capacity device/cleanup differs")
    REPORT["capacity_basis"]={"scope":"This original hosted preparation only","sha256":sha(capraw),
        "allocation_bytes":cap["allocation_bytes"],"new_allocation":False,"future_quota_guaranteed":False}
    REPORT["tools_before"]={"git":identity(GIT),"python":identity(sys.executable),"rustfmt":identity(RUSTFMT)}
    require(REPORT["tools_before"]==BINDING["tools"],"actual independently observed hosted tools changed")
    mapraw=MAP.read_bytes();require(sha(mapraw)==MAP_SHA,"original source map changed");expected=json.loads(mapraw)
    REPORT["donor_before"]=metadata("donor-before",DONOR)
    require(REPORT["donor_before"]["head"]==DONOR_HEAD and REPORT["donor_before"]["head_tree"]==DONOR_HEAD_TREE
        and REPORT["donor_before"]["index_sha256"]==DONOR_INDEX_SHA,"exact supplemental donor metadata changed")
    REPORT["donor_source_authority"]={"published_commit":COMMIT,"published_tree":TREE,
        "actual_head":DONOR_HEAD,"actual_head_tree":DONOR_HEAD_TREE,
        "worktree_matches_published_tree":False,"clean_published_head_claimed":True}
    donor_before,REPORT["donor_source_before"]=source_map("donor-source-before",DONOR,TREE)
    require(donor_before==expected and sum(x["bytes"] for x in expected.values())==163602238,
        "actual donor differs from full published source map")
    REPORT["donor_source_authority"]["worktree_matches_published_tree"]=True
    for item in payload["inherited_ssh_files"]:
        expected_ssh={k:item[k] for k in ("bytes","sha256","git_blob")}
        expected_ssh["mode"]="100644"
        require(donor_before[item["path"]]==expected_ssh,"inherited SSH source changed: "+item["path"])
    command("init-private",[GIT,"init","--quiet","--initial-branch=authoring/six-owner-on-ssh-v1",str(ROOT)],cwd=TASK,env=GIT_ENV)
    chain_before=flattened_alternates(DONOR/".git"/"objects");REPORT["declared_alternates_before"]=chain_before
    alternate=ROOT/".git"/"objects"/"info"/"alternates"
    alternate_raw=("\n".join(chain_before["ordered_object_directories"])+"\n").encode()
    with alternate.open("xb") as stream:stream.write(alternate_raw);stream.flush();os.fsync(stream.fileno())
    REPORT["private_alternates"]=private_file_state(alternate)
    commitraw=payload["raw_commit"]["raw"].encode("utf-8")
    require(len(commitraw)==1134 and sha(commitraw)=="3b4b20fac4d310724a70717b94c982ab2f1aa4180b5b4f782d13fe478de5d5e4"
        and hashlib.sha1(b"commit "+str(len(commitraw)).encode()+b"\0"+commitraw).hexdigest()==COMMIT,
        "published raw commit reconstruction changed")
    require(git("base-tree-type",ROOT,"cat-file","-t",TREE)==b"tree\n","published tree unavailable from explicit donor chain")
    require(git("import-exact-commit",ROOT,"hash-object","-w","-t","commit","--stdin",stdin=commitraw).decode().strip()==COMMIT,
        "private exact commit import changed Git identity")
    require(git("base-commit-raw",ROOT,"cat-file","commit",COMMIT)==commitraw,"imported commit raw bytes differ")
    REPORT["published_commit_import"]={"git_commit":COMMIT,"bytes":len(commitraw),"sha256":sha(commitraw),
        "author_timezone":"-0500","committer_timezone":"-0500","message_trailing_lf":False,
        "scope":"New private Git object only; donor HEAD/index/objects not written"}
    git("checkout-base",ROOT,"checkout","--detach",COMMIT)
    REPORT["private_metadata_before"]=metadata("private-before",ROOT)
    base,REPORT["source_before"]=source_map("source-before",ROOT,TREE);require(base==expected,"private source mismatch")
    for rel,item in authored.items():
        require(not Path(rel).is_absolute() and ".." not in Path(rel).parts,"invalid authored path")
        path=ROOT/rel
        if item["before"] is None:require(not path.exists() and not path.is_symlink(),"new authored path already exists")
        else:require(authored_identity(path)==item["before"],"authored base mismatch: "+rel)
    for rel,claimed in payload["generator_scripts"].items():
        raw=(ROOT/rel).read_bytes()
        require(sha(raw)==claimed["sha256"] and git_blob(raw)==claimed["git_blob"],"official generator source drift: "+rel)
    original_catalog=json.loads((ROOT/"src/mcp/hia_tool_catalog.json").read_bytes())
    patch=payload["patch"].encode("utf-8")
    require(len(patch)==179364 and sha(patch)==payload["patch_sha256"]
        and sha(patch)=="fb6dee30c52e001af72273876a967e52ae0f79f7c6d99497bfdc35829b98d872",
        "reviewed eleven-path patch changed")
    patchpath=EVIDENCE/"authored.patch"
    with patchpath.open("xb") as stream:stream.write(patch);stream.flush();os.fsync(stream.fileno())
    REPORT["authored_patch"]={"path":str(patchpath),"bytes":len(patch),"sha256":sha(patch)}
    git("apply-check",ROOT,"apply","--check",str(patchpath))
    git("apply-authored",ROOT,"apply",str(patchpath))
    REPORT["unformatted_authored"]={}
    for rel,item in authored.items():
        found=authored_identity(ROOT/rel);require(found==item["after"],"authored after mismatch: "+rel)
        REPORT["unformatted_authored"][rel]=found
    syntax={}
    for rel in ("tests/hia_native_helper_mcp_integration.py","tests/test_hia_native_helper_mcp_integration.py"):
        syntax[rel]=ast.parse((ROOT/rel).read_bytes(),filename=rel)
    REPORT["python_ast"]={"status":"PASS_SYNTAX_ONLY","files":sorted(syntax),"tests_executed":0}
    require(tomllib.loads((ROOT/"Cargo.toml").read_text())["package"]["edition"]=="2021","Rust edition changed")
    rust_paths=sorted(rel for rel in authored if rel.endswith(".rs"))
    require(len(rust_paths)==5,"formatted Rust path count mismatch")
    command("format-authored",[RUSTFMT,"--edition","2021",*[ROOT/p for p in rust_paths]],cwd=ROOT,env=GIT_ENV)
    command("check-authored-format",[RUSTFMT,"--edition","2021","--check",*[ROOT/p for p in rust_paths]],cwd=ROOT,env=GIT_ENV)
    REPORT["formatted_authored"]={rel:authored_identity(ROOT/rel) for rel in authored}
    for rel in authored:
        if not rel.endswith(".rs"):require(REPORT["formatted_authored"][rel]==authored[rel]["after"],"non-Rust author bytes changed")
    require(sha((ROOT/"src/mcp/hia_tool_catalog.json").read_bytes())==CATALOG,"catalog drift")
    selected_catalog=json.loads((ROOT/"src/mcp/hia_tool_catalog.json").read_bytes())
    before_tools={x["name"]:x for x in original_catalog["tools"]}
    after_tools={x["name"]:x for x in selected_catalog["tools"]}
    require(len(original_catalog["tools"])==len(selected_catalog["tools"])==len(before_tools)==len(after_tools)==11
        and set(before_tools)==set(after_tools),"eleven caller identities changed")
    require(all(enc(before_tools[name]["inputSchema"])==enc(after_tools[name]["inputSchema"]) for name in before_tools),
        "public caller input schemas changed")
    for rel in (".github/workflows/hia-common-native-integration.yml",".github/workflows/hia-audited-candidate-integration.yml"):
        text=(ROOT/rel).read_text()
        require(re.findall(r"^\s*HEPTA_SOURCE_SHA:\s*'([0-9a-f]{40})'\s*$",text,re.M)==[PRODUCER],
            "workflow does not pin actual 048 source exactly once: "+rel)
    audited=(ROOT/".github/workflows/hia-audited-candidate-integration.yml").read_text()
    actual_flags=sorted(set(re.findall(r"--(?:selfhost|hosted)-[a-z0-9-]+",audited)))
    require(actual_flags==payload["audited_scene_flags_after"]
        and set(payload["audited_scene_flags_before"])<set(actual_flags)
        and len(payload["audited_scene_flags_before"])==7
        and audited.count("--hosted-arm64-native-json-core-owners")==1,"original seven/new one audited flags changed")
    REPORT["catalog"]={"sha256":CATALOG,"bytes":251409,"tools":11,"input_schemas_unchanged":True,
        "producer_commit":PRODUCER,"producer_tree":PRODUCER_TREE,
        "installation_queries_not_observed":True,"new_worker_backend_pins_not_guessed":True}
    generated_before={rel:authored_identity(ROOT/rel) for rel in GENERATED}
    REPORT["generated_before"]=generated_before;REPORT["generator_rounds"]=[]
    for round_no in (1,2):
        command("family-round-"+str(round_no),[sys.executable,"-B","deploy/hia_mcp_catalog.py","--output",GENERATED[0]],cwd=ROOT,env=GIT_ENV)
        out,err,_=command("rea-round-"+str(round_no),[sys.executable,"-I","-B","-c",REA_SCRIPT,str(ROOT)],cwd=ROOT,env=GIT_ENV)
        require(not err,"official REA projection produced diagnostic")
        projection=json.loads(out)
        require(projection["open_tools"]==229 and projection["qualified_tools"]==0
            and projection["raw_reference_authenticity"]=="NOT_REVERIFIED" and projection["row_semantics_unchanged"] is True,
            "REA qualification semantics changed")
        generated={rel:authored_identity(ROOT/rel) for rel in GENERATED}
        if round_no==1:
            require(set(projection["source_identity_changes"])=={"src/mcp/server.rs","src/mcp/server_tests.rs"},
                "first official REA round changed the wrong mapped identities")
            require(all(generated[rel]!=generated_before[rel] for rel in GENERATED),
                "actual new catalog/server fingerprints did not change both official outputs")
            first_generated=generated
        else:
            require(not projection["source_identity_changes"] and generated==first_generated,
                "second official generation is not byte-idempotent")
        REPORT["generator_rounds"].append({"round":round_no,"projection":projection,"files":generated})
    tracked=set(expected)|{rel for rel,item in authored.items() if item["before"] is None}
    require(len(tracked)==5365 and all(".git" not in Path(rel).parts for rel in tracked),
        "whole tracked inventory scope changed")
    inventory=[];binary_skipped=[];text_paths=[];pattern=re.compile(r"\b(?:HiaWorkerProfile|HostedScalarObjectOwnerProfile|NativeJsonCorePacketLoweringV3|HostConfig|ssh_base)\b|hosted[-_]scalar[-_]object[-_](?:json[-_]decode|json[-_]canonical|packet)[-_]manifest(?:[-_]sha256)?")
    for rel in sorted(tracked):
        require(time.monotonic()<DEADLINE,"reference inventory deadline exhausted")
        path=ROOT/rel
        require(not path.is_symlink() and path.is_file(),"tracked reference input is not an ordinary source: "+rel)
        raw=path.read_bytes()
        if b"\0" in raw:
            binary_skipped.append({"path":rel,"bytes":len(raw),"sha256":sha(raw),"reason":"contains_NUL"})
            continue
        try:text=raw.decode("utf-8","strict")
        except UnicodeDecodeError:
            binary_skipped.append({"path":rel,"bytes":len(raw),"sha256":sha(raw),"reason":"not_strict_UTF8"})
            continue
        text_paths.append(rel)
        lines=text.splitlines()
        for lineno,line in enumerate(lines,1):
            if pattern.search(line):
                inventory.append({"path":rel,"line":lineno,"text":line,
                    "context":lines[max(0,lineno-3):min(len(lines),lineno+2)],
                    "file_sha256":sha(raw)})
    require(len(text_paths)+len(binary_skipped)==len(tracked),"whole source scan lost a tracked member")
    rg=shutil.which("rg")
    REPORT["reference_inventory_tool"]={"rg_available":rg is not None,
        "scope":"all expected plus all newly authored tracked files, with .git excluded",
        "tracked_files":len(tracked),"text_files":len(text_paths),"binary_files":len(binary_skipped),
        "text_policy":"strict UTF8 without NUL; every other tracked file separately recorded",
        "pattern":r"\b(?:HiaWorkerProfile|HostedScalarObjectOwnerProfile|NativeJsonCorePacketLoweringV3|HostConfig|ssh_base)\b|hosted[-_]scalar[-_]object[-_](?:json[-_]decode|json[-_]canonical|packet)[-_]manifest(?:[-_]sha256)?",
        "interpretation":"Textual reference/caller inventory, not Rust semantic analysis or execution"}
    if rg is not None:
        REPORT["tools_before"]["rg"]=identity(rg)
        REPORT["reference_inventory_tool"]["identity"]=REPORT["tools_before"]["rg"]
        argv=[str(Path(rg).resolve()),"--no-config","--no-heading","--line-number","--with-filename",
            "--hidden","--no-ignore","--",r"\b(?:HiaWorkerProfile|HostedScalarObjectOwnerProfile|NativeJsonCorePacketLoweringV3|HostConfig|ssh_base)\b|hosted[-_]scalar[-_]object[-_](?:json[-_]decode|json[-_]canonical|packet)[-_]manifest(?:[-_]sha256)?",*text_paths]
        arg_bytes=sum(len(x.encode())+1+8 for x in argv)+sum(len((k+"="+v).encode())+1+8 for k,v in GIT_ENV.items())
        arg_max=os.sysconf("SC_ARG_MAX")
        require(arg_bytes+32768<arg_max,"exact whole-source rg argv exceeds the actual system argument bound")
        REPORT["reference_inventory_tool"]["argument_bytes_with_pointer_allowance"]=arg_bytes
        REPORT["reference_inventory_tool"]["system_argument_max"]=arg_max
        command("reference-rg",argv,cwd=ROOT,env=GIT_ENV)
    REPORT["reference_inventory"]=record(EVIDENCE/"source-reference-inventory.json",
        {"references":inventory,"binary_skipped":binary_skipped,"text_paths":text_paths,
         "tool":REPORT["reference_inventory_tool"]})
    py_names=[]
    for node in syntax["tests/test_hia_native_helper_mcp_integration.py"].body:
        if isinstance(node,ast.ClassDef):
            py_names.extend(node.name+"."+child.name for child in node.body
                if isinstance(child,(ast.FunctionDef,ast.AsyncFunctionDef)) and child.name.startswith("test_"))
    require(len(py_names)==len(set(py_names))==90,"ninety source-control definitions changed")
    rust_new={}
    for rel,key in (("src/mcp/hia_provider_tests.rs","provider_new"),("src/mcp/hia_contract_tests.rs","contract_new")):
        found=re.findall(r"#\[(?:tokio::)?test(?:\([^\]]*\))?\]\s*(?:async\s+)?fn\s+([A-Za-z0-9_]+)\s*\(",
            (ROOT/rel).read_text())
        expected_new=payload["expected_definitions"][key]
        require(len(expected_new)==(6 if key=="provider_new" else 2)
            and all(found.count(name)==1 for name in expected_new),"new Rust control definitions changed")
        rust_new[rel]=expected_new
    inherited_tests=[]
    for rel in ("src/mcp/runtime/config_tests.rs","src/mcp/runtime/ssh_execution_trust_tests.rs"):
        inherited_tests += re.findall(r"\bfn\s+(execution_ssh_trust_[a-z0-9_]+)\s*\(",(ROOT/rel).read_text())
    require(len(inherited_tests)==len(set(inherited_tests))==12,"inherited SSH control definitions changed")
    REPORT["control_definitions"]={"source":{"count":90,"names":py_names,"executed":False},
        "new_hia_rust":{"count":8,"names_by_file":rust_new,"executed":False},
        "predicted_hia_rust_filter_total":95,"actual_hia_rust_count":None,
        "inherited_ssh":{"count":12,"names":inherited_tests,"executed":False}}
    indexraw=(ROOT/".git"/"index").read_bytes()
    require(sha(indexraw)==REPORT["private_metadata_before"]["index_sha256"],"private live index changed before candidate staging")
    with (EVIDENCE/"candidate.index").open("xb") as stream:stream.write(indexraw);stream.flush();os.fsync(stream.fileno())
    allowed_changes=set(authored)|set(GENERATED)
    require(len(allowed_changes)==13,"candidate staging requires the same thirteen paths")
    staged_bytes={};index_info_parts=[]
    for position,rel in enumerate(sorted(allowed_changes),1):
        require("\0" not in rel and "\t" not in rel,"invalid fixed candidate index path")
        selected=(REPORT["formatted_authored"][rel] if rel in authored
            else REPORT["generator_rounds"][-1]["files"][rel])
        raw=frozen_bytes(ROOT/rel)
        observed={"bytes":len(raw),"sha256":sha(raw),"git_blob":git_blob(raw),"mode":selected["mode"]}
        require(selected["mode"] in {"100644","100755"} and observed==selected
            and authored_identity(ROOT/rel)==selected,"candidate byte identity changed before staging: "+rel)
        written=git("candidate-object-"+str(position),ROOT,"hash-object","-w","--stdin",stdin=raw).decode("ascii","strict").strip()
        require(written==observed["git_blob"],"candidate object differs from verified bytes: "+rel)
        staged_bytes[rel]=observed
        index_info_parts.append((observed["mode"]+" "+written+"\t"+rel+"\0").encode("utf-8","strict"))
    index_info_raw=b"".join(index_info_parts)
    index_info_path=EVIDENCE/"candidate.index-info"
    with index_info_path.open("xb") as stream:stream.write(index_info_raw);stream.flush();os.fsync(stream.fileno())
    index_git("candidate-index-info","update-index","-z","--index-info",stdin=index_info_raw)
    staged_output=index_git("candidate-index-entries","ls-files","--stage","-z","--",*sorted(allowed_changes))
    require(staged_output.endswith(b"\0"),"candidate index mapping is not NUL terminated")
    staged_entries={}
    for row in staged_output[:-1].split(b"\0"):
        left,raw_path=row.split(b"\t",1);mode,blob,stage=left.decode("ascii","strict").split(" ")
        rel=raw_path.decode("utf-8","strict")
        require(rel in staged_bytes and rel not in staged_entries and stage=="0",
            "candidate index has unexpected, duplicate or nonzero-stage entry")
        require(mode==staged_bytes[rel]["mode"] and blob==staged_bytes[rel]["git_blob"],
            "candidate index mapping differs from verified bytes: "+rel)
        staged_entries[rel]={"mode":mode,"git_blob":blob,"stage":stage}
    require(set(staged_entries)==allowed_changes and len(staged_entries)==13,
        "candidate index omitted a verified byte identity")
    for rel,selected in staged_bytes.items():
        raw=frozen_bytes(ROOT/rel)
        require({"bytes":len(raw),"sha256":sha(raw),"git_blob":git_blob(raw),"mode":selected["mode"]}==selected
            and authored_identity(ROOT/rel)==selected,"candidate bytes changed during index staging: "+rel)
    REPORT["candidate_index_staging"]={"method":"verified-bytes-hash-object-and-explicit-index-info",
        "input":{"path":str(index_info_path),"bytes":len(index_info_raw),"sha256":sha(index_info_raw)},
        "verified_files":staged_bytes,"stage_entries":staged_entries,"paths":len(staged_entries),
        "worktree_stat_cache_used_for_staging":False,"private_live_index_not_modified":True}
    candidate_tree=index_git("candidate-tree","write-tree").decode().strip()
    require(re.fullmatch(r"[0-9a-f]{40}",candidate_tree),"invalid candidate tree")
    changed=git("candidate-paths",ROOT,"diff","--name-only","-z",TREE,candidate_tree).split(b"\0")
    changed=sorted(p.decode() for p in changed if p)
    require(changed==sorted(allowed_changes) and len(changed)==13,"candidate changed an unreviewed path")
    source,REPORT["source"]=source_map("candidate-source",ROOT,candidate_tree,5365)
    require(set(source)==set(expected)|{p for p,x in authored.items() if x["before"] is None},"candidate inventory changed")
    for path in expected:
        if path not in allowed_changes:require(source[path]==expected[path],"non-authorized source changed: "+path)
    untracked=git("untracked-paths",ROOT,"ls-files","--others","--exclude-standard","-z").split(b"\0")
    require({p.decode() for p in untracked if p}=={p for p,x in authored.items() if x["before"] is None},"unexpected untracked source")
    after_files=[{"path":p,"before":expected[p],"after":source[p],
        "origin":"authored" if p in authored else "official_generated"} for p in sorted(allowed_changes)]
    for item in payload["inherited_ssh_files"]:
        require(source[item["path"]]==expected[item["path"]],"inherited SSH bytes changed")
    actualpatch=git("candidate-full-diff",ROOT,"diff","--no-ext-diff","--binary","--full-index",TREE,candidate_tree)
    patchout=EVIDENCE/"candidate-full.patch"
    with patchout.open("xb") as stream:stream.write(actualpatch);stream.flush();os.fsync(stream.fileno())
    REPORT["candidate_tree"]=candidate_tree;REPORT["changed_files"]=after_files
    REPORT["actual_patch"]={"path":str(patchout),"bytes":len(actualpatch),"sha256":sha(actualpatch)}
    freeze={"schema":"hepta.audit.runtime-six-owner.github-freeze.v1","status":"METADATA_ONLY_UNQUALIFIED",
        "execution_environment":environment,"binding_sha256":args.binding_sha256,
        "base_commit":COMMIT,"base_tree":TREE,"candidate_tree":candidate_tree,"source":REPORT["source"],
        "files":after_files,"catalog_sha256":CATALOG,"producer_commit":PRODUCER,"producer_tree":PRODUCER_TREE,
        "inherited_ssh_files":payload["inherited_ssh_files"],"control_definitions":REPORT["control_definitions"],
        "whole_reference_inventory":REPORT["reference_inventory"],"caller_inventory_semantic_review_pending":True,
        "format_applied":True,"generated_twice_idempotent":True,
        "rea_open":229,"rea_qualified":0,"raw_reference_authenticity":"NOT_REVERIFIED",
        "cargo":False,"stdio":False,"ssh":False,"native":False,"source_tests":False,
        "original_93269_53e_qualification_not_transferred":True,
        "actual_installed_query_binding_pending":True,
        "supplemental_donor_metadata":REPORT["donor_before"],
        "private_metadata":REPORT["private_metadata_before"]}
    REPORT["status"]="PREPARED_PENDING_FINAL_IDENTITY"
except BaseException as exc:
    failure=exc;REPORT["status"]="FAILED";REPORT["error"]=type(exc).__name__+": "+str(exc);REPORT["traceback"]=traceback.format_exc()
finally:
    try:
        if "donor_before" in REPORT:
            donor_after,REPORT["donor_source_after"]=source_map("donor-source-after",DONOR,TREE)
            require(donor_after==donor_before,"donor source changed")
            REPORT["donor_after"]=metadata("donor-after",DONOR)
            require(REPORT["donor_after"]==REPORT["donor_before"],"donor metadata changed")
        if "candidate_tree" in REPORT:
            source_after,REPORT["source_after"]=source_map("candidate-source-after",ROOT,candidate_tree,5365)
            require(source_after==source,"candidate source changed after freeze")
        if "private_metadata_before" in REPORT:
            REPORT["private_metadata_after"]=metadata("private-after",ROOT)
            require(REPORT["private_metadata_after"]==REPORT["private_metadata_before"],"private HEAD/live index changed")
        if "declared_alternates_before" in REPORT:
            REPORT["declared_alternates_after"]=flattened_alternates(DONOR/".git"/"objects")
            require(REPORT["declared_alternates_after"]==chain_before,"donor alternates changed")
            require(private_file_state(alternate)==REPORT["private_alternates"],"private alternates changed")
        if "tools_before" in REPORT:
            REPORT["tools_after"]={name:identity(value["invocation"]) for name,value in REPORT["tools_before"].items()}
            require(REPORT["tools_after"]==REPORT["tools_before"],"metadata tools changed")
        REPORT["method_after"]=identity(__file__);require(REPORT["method_after"]==REPORT["method_before"],"method changed")
        require(sha(Path(args.payload).read_bytes())==args.payload_sha256 and sha(MAP.read_bytes())==MAP_SHA
            and frozen_bytes(args.binding)==binding_raw,"input identity changed")
        if failure is None:
            require(time.monotonic()<DEADLINE,"metadata deadline exhausted")
            REPORT["freeze"]=record(EVIDENCE/"candidate-freeze.json",freeze);REPORT["status"]="PASS"
    except BaseException as exc:
        REPORT["final_identity_hold"]=type(exc).__name__+": "+str(exc)
        if failure is None:failure=exc;REPORT["status"]="FAILED";REPORT["error"]=REPORT["final_identity_hold"]
    REPORT["elapsed_seconds"]=time.monotonic()-START
    receipt=record(EVIDENCE/"metadata-summary.json",REPORT)
    print(json.dumps({"status":REPORT["status"],"summary":receipt,"candidate_tree":REPORT.get("candidate_tree"),
        "freeze":REPORT.get("freeze"),"error":REPORT.get("error"),"qualification_executed":False},sort_keys=True))
if failure is not None:raise SystemExit(1)
