#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Prospective cloud source pairing. This does not implement the retained 23-author or 201/17 installation gates."""
from __future__ import annotations
import argparse, ast, base64, hashlib, importlib.util, json, os, re, shlex, stat, subprocess, sys, time, traceback, zipfile
from pathlib import Path
BASE = "886526016ce68076ec09d2175a6a995387b8bfef"
CORE = "67bd311e8a30f0a5979d03a438b740931a8f4c10"
CORE_TREE = "5697d9954c36ea7f5651151c0999714f5733d290"
OLD_CORE = "0dacf6c7e94c02b4bec7085b8bb893ea6aa9870b"
BRANCH = "integration/hia-runtime886-ordinary-cloud-a79e-h67-r1"
LITERALS = {
    "hia/authoring/worker_terminal_failure_v1/source_profiles.py": 1,
    ".github/workflows/hia-arm64-retained-subjects.yml": 1,
    ".github/workflows/hia-ubuntu2204-source-pair.yml": 1,
    ".github/workflows/hia-worker-terminal-native.yml": 2,
    ".github/workflows/hia-worker-installed-manager.yml": 2,
    ".github/workflows/hia-worker-connected-v2.yml": 1,
}
PAIR = "config/hia-source-pair.json"
RELEASE = "deploy/contracts/hia-release-pair.json"
FORMAL = "deploy/contracts/hia-release-formal.json"
ANCESTRY = "config/hia-product-ancestry.json"
JSON_PINS = (PAIR, RELEASE, FORMAL)
def require(condition, message):
    if not condition: raise RuntimeError(message)
def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
def physical(info):
    return [getattr(info, k) for k in ("st_dev","st_ino","st_mode","st_nlink","st_uid","st_gid","st_size","st_mtime_ns","st_ctime_ns")]
def create(path, raw):
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
def load(name, path):
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module
def remaining(deadline, maximum):
    left = deadline - time.monotonic()
    require(left > 0, "cloud source owner deadline exhausted")
    return min(maximum, left)
def git(root, *args, limit=30):
    result = subprocess.run(["git", "--no-replace-objects", "-C", str(root), *args],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=limit,
        env={"PATH":os.defpath, "LANG":"C.UTF-8", "LC_ALL":"C.UTF-8",
             "GIT_CONFIG_GLOBAL":os.devnull, "GIT_CONFIG_NOSYSTEM":"1",
             "GIT_OPTIONAL_LOCKS":"0", "GIT_NO_LAZY_FETCH":"1",
             "GIT_NO_REPLACE_OBJECTS":"1", "GIT_TERMINAL_PROMPT":"0"})
    require(result.returncode == 0, "read-only Git failed: " + args[0] + ": " + result.stderr.decode(errors="replace")[:500])
    return result.stdout
def tracked(root):
    rows = {}
    for item in git(root, "ls-files", "--stage", "-z").split(b"\0"):
        if not item: continue
        meta, name = item.split(b"\t", 1)
        mode, oid, stage = meta.decode("ascii").split()
        require(mode in ("100644","100755") and stage == "0", "ordinary source entry required")
        path = name.decode("utf-8")
        require(path not in rows, "duplicate source path")
        rows[path] = {"mode": mode, "git_blob": oid}
    require(rows, "empty Runtime source domain")
    return rows
def snapshot(root, boundary, deadline):
    rows = {}
    for name, indexed in tracked(root).items():
        remaining(deadline, 30)
        path = root / name; before = physical(path.lstat())
        raw, mode = boundary.read_indexed_file(root, name.encode())
        require(physical(path.lstat()) == before, "source changed during capture: " + name)
        require(bool(mode & 0o111) == (indexed["mode"] == "100755"), "source mode differs: " + name)
        rows[name] = {**indexed, **pin(raw), "actual_git_blob": blob(raw), "native9": before}
    return rows

def allowed(root):
    sync = load("_cloud_catalog", root / "scripts/sync_hia_catalog.py")
    names = set(JSON_PINS) | set(LITERALS) | {ARM_EXPORTER, ANCESTRY, "src/mcp/hia_core_language_registry.json"}
    for key in ("RUNTIME_CATALOG","DEPLOY_CONTRACT","MACOS_RUNTIME_CATALOG","MACOS_DEPLOY_CONTRACT",
                "LINUX_OWNED_RUNTIME_CATALOG","LINUX_OWNED_DEPLOY_CONTRACT"):
        names.add(str(getattr(sync, key)))
    names.update(str(p) for p in sync.CURRENT_WORKER_EXAMPLES)
    return names, sync

ARM_EXPORTER = "tests/hia_arm64_subject_export.py"
ARM_EXPORTER_PIN = {"bytes": 106068, "sha256": "21ea113eb70edc556d57d3381afb72a8cb981b2d953e95b0e6af744fec258190"}
def project_arm_sources(raw):
    """Add only this observed source identity; preserve every historical member."""
    require(pin(raw) == ARM_EXPORTER_PIN, "ARM exporter full preimage differs")
    anchor = b"HEPTA_SOURCES = frozenset({\n"
    require(raw.count(anchor) == 1 and CORE.encode() not in raw, "ARM source identity projection is not unique")
    after = raw.replace(anchor, anchor + ('    "' + CORE + '",\n').encode(), 1)
    before_tree, after_tree = ast.parse(raw), ast.parse(after)
    def selection(tree):
        values = [n for n in tree.body if isinstance(n, ast.Assign) and len(n.targets) == 1
                  and isinstance(n.targets[0], ast.Name) and n.targets[0].id == "HEPTA_SOURCES"]
        require(len(values) == 1, "ARM exporter selection declaration differs")
        expression = values[0].value
        require(isinstance(expression, ast.Call) and isinstance(expression.func, ast.Name)
                and expression.func.id == "frozenset" and len(expression.args) == 1
                and not expression.keywords, "ARM exporter selection call differs")
        values_set = ast.literal_eval(expression.args[0])
        require(type(values_set) is set and all(type(v) is str and re.fullmatch("[0-9a-f]{40}", v)
                                              for v in values_set), "ARM exporter set differs")
        return values[0], values_set
    old_node, old_set = selection(before_tree)
    new_node, new_set = selection(after_tree)
    require(CORE not in old_set and new_set == old_set | {CORE}, "ARM exporter historical members changed")
    after_tree.body[after_tree.body.index(new_node)] = old_node
    require(ast.dump(before_tree) == ast.dump(after_tree), "ARM exporter code changed outside its source set")
    require(after.replace(anchor + ('    "' + CORE + '",\n').encode(), anchor, 1) == raw,
            "ARM exporter complete inverse differs")
    return after

def command_environment():
    """Drop only the two observed setup-python build/search overrides."""
    environment = os.environ.copy()
    removed = [name for name in ("LD_LIBRARY_PATH", "PKG_CONFIG_PATH") if name in environment]
    for name in removed:
        del environment[name]
    return environment, removed

def run_command(argv, cwd, output, label, deadline, cap=45):
    destination = output / "commands" / label
    destination.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    environment, removed = command_environment()
    row = {"argv": argv, "cwd": str(cwd), "maximum_seconds": cap, "returncode": None, "timed_out": False,
           "removed_setup_python_environment_keys": removed}
    try:
        with (destination / "stdout").open("xb") as stdout, (destination / "stderr").open("xb") as stderr:
            try:
                result = subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                    timeout=remaining(deadline, cap), env=environment)
                row["returncode"] = result.returncode
            except subprocess.TimeoutExpired:
                row["timed_out"] = True
                raise
    finally:
        row["elapsed_seconds"] = time.monotonic() - started
        for stream in ("stdout","stderr"):
            if (destination / stream).exists(): row[stream] = pin((destination / stream).read_bytes())
        create(destination / "COMMAND.json", encoded(row))
    require(row["returncode"] == 0, "official command failed: " + label)
    return (destination / "stdout").read_bytes()
def child_generate(root, core, output, deadline):
    permitted, sync = allowed(root)
    sync.check_source_revision(core, CORE)
    require(git(core, "rev-parse", "HEAD^{tree}").decode().strip() == CORE_TREE, "Core tree differs")
    originals = {name: (root / name).read_bytes() for name in set(JSON_PINS) | set(LITERALS) | {ARM_EXPORTER}}
    for name, raw in originals.items():
        require(raw == git(root, "show", BASE + ":" + name), "original production leaf differs: " + name)
    raw = run_command([sys.executable,"-B","-E","-s","-m","hepta.hia_agent_worker","--installation-manifest"],
                      core, output, "default-worker-observation", deadline, 45)
    require(len(raw) <= 65536, "default Worker observation exceeds its original JSON bound")
    worker = json.loads(raw, object_pairs_hook=sync._unique_object, parse_constant=sync._invalid_constant)
    require(type(worker) is dict and set(worker) == {"worker_sha256","backend_sha256","catalog_sha256"}
            and all(type(x) is str and re.fullmatch("[0-9a-f]{64}",x) for x in worker.values()),
            "default Worker observation has unexpected fields")
    catalog = (core / sync.SOURCE_CATALOG).read_bytes()
    registry = (core / "docs/HIA_LANGUAGE_REGISTRY.json").read_bytes()
    support = (core / "docs/HIA_SELFHOST_CORE_SUPPORT.json").read_bytes()
    require(worker["catalog_sha256"] == pin(catalog)["sha256"], "default Worker catalog differs from full source")
    pair = json.loads(originals[PAIR]); release = json.loads(originals[RELEASE]); formal = json.loads(originals[FORMAL])
    require(pair["hepta_source_sha"] == release["core"]["commit"] == formal["core_commit"] == OLD_CORE,
            "original current Core pins disagree")
    require(pair["production_activated"] is False and formal["receipt_authorizes_execution"] is False
            and formal["full_language_formally_proved"] is False, "original qualification scope differs")
    pair.update(hepta_source_sha=CORE, catalog_bytes=len(catalog), catalog_sha256=pin(catalog)["sha256"],
                language_registry_sha256=pin(registry)["sha256"], selfhost_support_sha256=pin(support)["sha256"],
                default_worker_installation=worker)
    release["core"].update(commit=CORE, tree=CORE_TREE)
    formal["core_commit"] = CORE
    workflow = (core / formal["workflow"]["path"]).read_bytes()
    formal["workflow"].update(pin(workflow))
    mutations = {PAIR: encoded(pair), RELEASE: encoded(release), FORMAL: encoded(formal)}
    for name, count in LITERALS.items():
        require(originals[name].count(OLD_CORE.encode()) == count, "original active literal count differs: " + name)
        mutations[name] = originals[name].replace(OLD_CORE.encode(), CORE.encode())
    mutations[ARM_EXPORTER] = project_arm_sources(originals[ARM_EXPORTER])
    for name, payload in mutations.items():
        require((root / name).read_bytes() == originals[name], "production preimage changed: " + name)
        sync._replace_if_different(root / name, payload)
    create(output / "PIN_PROJECTIONS.json", encoded([
        {"path": name, "before": pin(originals[name]), "after": pin(raw),
         "before_base64": base64.b64encode(originals[name]).decode(),
         "after_base64": base64.b64encode(raw).decode()} for name, raw in sorted(mutations.items())]))
    for label, mode in (("default",None),("macos",sync.MACOS_SCALAR_MODE),("linux-owned",sync.LINUX_OWNED_MODE)):
        for action in ("--write","--check"):
            argv = [sys.executable,"-I","-B","scripts/sync_hia_catalog.py",action,
                    "--hepta-root",str(core),"--expected-hepta-sha",CORE]
            if mode is not None: argv += ["--execution-mode",mode]
            run_command(argv, root, output, "catalog-"+label+"-"+action[2:], deadline, 45)
    for action in ("--write","--check"):
        run_command([sys.executable,"-I","-B","scripts/sync_hia_module_sources.py",action,
                     "--hepta-root",str(core),"--expected-hepta-sha",CORE],
                    root, output, "module-source-"+action[2:], deadline, 45)
    run_command([sys.executable,"-I","-B","scripts/check_hia_source_pair.py","--hepta-root",str(core),
                 "--observe-default-worker"], root, output, "complete-pair-observation", deadline, 45)
    for action in ("--write","--check"):
        run_command([sys.executable,"-I","-B","scripts/generate_hia_product_ancestry.py",
                     "--runtime-source",str(root),action], root, output, "ancestry-"+action[2:], deadline, 20)
    for script, label in (("tools/generate_hia_language_registry.py","core-language-registry"),
                          ("tools/generate_hia_selfhost_contract.py","core-selfhost-support")):
        run_command([sys.executable,"-I","-B",script,"--check"], core, output, label, deadline, 45)
    create(output / "GENERATION.json", encoded({"status":"PUBLIC_SOURCE_GENERATION_COMPLETED",
        "core_commit":CORE,"core_tree":CORE_TREE,"allowed_output_paths":sorted(permitted),
        "retained_23_author_gate_executed":False,"native_or_mcp_qualified":False,"final_tuple":None}))
def child_controls(root, core, output, deadline):
    commands = [
        ("source-pair-controls",["scripts/test_hia_source_pair.py","-v"]),
        ("catalog-controls",["-m","unittest","discover","-s","scripts","-p","test_sync_hia_catalog.py","-v"]),
        ("module-registry-controls",["tests/test_hia_module_source_registry.py","-v"]),
        ("explicit-product-controls",["tests/test_hia_explicit_product_integration.py","-v"]),
        ("formal-pair-controls",["tests/test_hia_release_formal.py","RepositoryFormalPairControls.test_repository_formal_selection_matches_the_active_release_pair","-v"]),
    ]
    for label, args in commands:
        run_command([sys.executable,"-I","-B",*args], root, output, label, deadline, 180)
    create(output / "CONTROLS.json", encoded({"status":"SELECTED_ORIGINAL_SOURCE_CONTROLS_COMPLETED",
        "commands":[name for name,_ in commands],"native_or_mcp_qualified":False,"final_tuple":None}))

def original_source_check(root, scripts):
    code = ("import json,sys; from pathlib import Path; sys.path.insert(0,sys.argv[1]); "
            "import local_qualification as q; p=Path(sys.argv[2]); "
            "q.assert_no_executable_checkout_config(p); "
            "print(json.dumps(q.check_source_bytes(p)))")
    result = subprocess.run([sys.executable,"-I","-B","-S","-c",code,str(scripts),str(root)],
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45,
        env={"PATH":os.defpath,"LANG":"C.UTF-8","LC_ALL":"C.UTF-8"})
    require(result.returncode == 0,"complete original source boundary refused: "+result.stderr.decode(errors="replace")[:2000])
    return json.loads(result.stdout)

def outer(args):
    started = time.monotonic(); whole_deadline = started + 570
    root, core, output = (Path(v).resolve(strict=True) for v in (args.runtime,args.core,args.output_parent))
    output = output / "source-pair-generation"
    require(not output.exists(), "fresh cloud evidence directory required")
    output.mkdir(mode=0o700)
    for name in ("steps","logs"): (output / name).mkdir(mode=0o700)
    report = {"schema":"hepta.runtime.prospective-cloud-source-pair.v1","status":"FAIL",
        "base_runtime":BASE,"input_runtime":args.expected_runtime,"core_commit":CORE,"core_tree":CORE_TREE,
        "retained_23_author_gate_executed":False,"complete_201_17_installation_executed":False,
        "native_or_mcp_qualified":False,"ordinary_source19_qualified":False,"final_tuple":None,
        "owner_seconds":180,"cleanup_seconds":3,"whole_seconds":570,"owners":[],"closure":[],"error":None}
    before = core_before = frozen = None
    original_head = original_core_head = None
    boundary = formal = local = None
    try:
        require(sys.version_info[:2] == (3,14) and sys.platform == "linux"
                and os.uname().machine == "x86_64", "Python3.14 Linux x86_64 required")
        require(os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/hepta-runtime"
                and os.environ.get("GITHUB_REF") == "refs/heads/" + BRANCH, "private candidate branch differs")
        require(re.fullmatch("[0-9a-f]{40}", args.expected_runtime or ""), "exact Runtime event commit required")
        original_head = git(root,"rev-parse","HEAD").decode().strip()
        original_core_head = git(core,"rev-parse","HEAD").decode().strip()
        require(original_head == args.expected_runtime and original_core_head == CORE, "actual checkout identity differs")
        require(git(root,"show","-s","--format=%P","HEAD").decode().strip() == BASE, "unique initial parent must remain Runtime886")
        require(git(core,"rev-parse","HEAD^{tree}").decode().strip() == CORE_TREE, "complete Core tree identity differs")
        sys.path.insert(0,str(root/"scripts"))
        import source_byte_boundary as boundary
        import local_qualification as local
        formal = load("_cloud_original_owner_caller",root/"scripts/hia_release_formal.py")
        report["runtime_source_before"] = original_source_check(root,root/"scripts")
        report["core_source_before"] = original_source_check(core,root/"scripts")
        before = snapshot(root,boundary,whole_deadline); core_before = snapshot(core,boundary,whole_deadline)
        create(output/"RUNTIME_BEFORE.json",encoded(before)); create(output/"CORE_BEFORE.json",encoded(core_before))
        permitted, _ = allowed(root)
        report["allowed_output_paths"] = sorted(permitted)
        for index, action in enumerate(("generate","controls"),1):
            limit = min(time.monotonic()+180,whole_deadline)
            command = [sys.executable,"-I","-B",str(Path(__file__).resolve()),
                "--child",action,"--runtime",str(root),"--core",str(core),"--output-parent",str(output),
                "--deadline-ns",str(int(limit*1e9))]
            step = {"index":index,"name":"Prospective cloud "+action,
                    "run":"set -euo pipefail\n" + shlex.join(command) + "\n","env":{}}
            row = formal.execute_step(step,root,output,os.environ.copy(),CORE,output,
                                      os.environ.get("GITHUB_RUN_ATTEMPT","1"),limit)
            report["owners"].append(row)
            require(row["returncode"] == 0 and row["error"] is None and not row["interrupted"]
                    and row["leader_reaped"] and row["observed_echild"]
                    and row["group_remaining"] is False, "original bounded owner failed: " + action)
            current = snapshot(root,boundary,whole_deadline)
            require(set(current) == set(before), "source member set changed")
            if action == "generate":
                changed = sorted(name for name in before if current[name] != before[name])
                require(set(changed) <= permitted, "generator changed an undeclared source path")
                frozen = current
                create(output/"RUNTIME_GENERATED.json",encoded(frozen))
            else:
                require(current == frozen, "read-only control changed generated source bytes or physical identity")
        report["status"] = "PASS_PROSPECTIVE_PUBLIC_SOURCE_GENERATION"
    except BaseException as error:
        report["error"] = type(error).__name__ + ": " + str(error)
        create(output/"ERROR.txt",traceback.format_exc().encode())
    finally:
        if before is not None and boundary is not None:
            try:
                after = snapshot(root,boundary,whole_deadline)
                create(output/"RUNTIME_AFTER.json",encoded(after))
                permitted, _ = allowed(root)
                require(set(after) == set(before), "final source member set differs")
                require(all(after[n] == before[n] for n in before if n not in permitted),
                        "immutable Runtime source closure differs")
                if frozen is not None: require(after == frozen, "generated Runtime tail closure differs")
                require(not git(root,"ls-files","--others","--exclude-standard","-z"), "new untracked Runtime source appeared")
                require(git(root,"rev-parse","HEAD").decode().strip() == original_head, "Runtime HEAD changed")
            except BaseException as error: report["closure"].append("runtime: "+str(error))
        if core_before is not None and boundary is not None:
            try:
                report["core_source_after"] = original_source_check(core,root/"scripts")
                core_after = snapshot(core,boundary,whole_deadline)
                create(output/"CORE_AFTER.json",encoded(core_after))
                require(core_after == core_before, "complete immutable Core source closure differs")
                require(git(core,"rev-parse","HEAD").decode().strip() == original_core_head, "Core HEAD changed")
            except BaseException as error: report["closure"].append("core: "+str(error))
        if report["closure"]: report["status"] = "FAIL"
        report["elapsed_seconds"] = time.monotonic()-started
        if report["elapsed_seconds"] > 570:
            report["closure"].append("whole570 exhausted"); report["status"]="FAIL"
    if report["status"] == "PASS_PROSPECTIVE_PUBLIC_SOURCE_GENERATION":
        try:
            changed = sorted(name for name in before if frozen[name] != before[name])
            require(set(JSON_PINS) | set(LITERALS) <= set(changed), "nine required active pin leaves were not all changed")
            files = []
            for name in changed:
                raw, mode = boundary.read_indexed_file(root,name.encode())
                require(pin(raw) == {k:frozen[name][k] for k in ("bytes","sha256")}, "publication output changed")
                files.append({"path":name,"mode":before[name]["mode"],
                    "before":{k:before[name][k] for k in ("bytes","sha256","git_blob")},
                    "after":{**pin(raw),"git_blob":blob(raw)}})
            publication = {"schema":"hepta.runtime.prospective-cloud-publication.v1",
                "generation_parent":original_head,"runtime_base":BASE,"core_commit":CORE,"core_tree":CORE_TREE,
                "source_generation_only":True,"final_tuple":None,"files":files,
                "before_rows":pin(encoded(before)),"after_rows":pin(encoded(frozen))}
            create(output/"PUBLICATION.json",encoded(publication))
            archive = output/"PUBLICATION_PAYLOAD.zip"
            with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as writer:
                writer.writestr("PUBLICATION.json",encoded(publication))
                for row in files:
                    raw, _ = boundary.read_indexed_file(root,row["path"].encode())
                    require(pin(raw) == {k:row["after"][k] for k in ("bytes","sha256")}, "payload changed before ZIP")
                    writer.writestr("payload/"+row["path"],raw)
            with zipfile.ZipFile(archive) as reader: require(reader.testzip() is None,"publication ZIP CRC differs")
            remaining(whole_deadline,30)
            report["publication_payload"] = {"path":str(archive),**pin(archive.read_bytes())}
            report["publication_file_count"] = len(files)
        except BaseException as error:
            report["status"]="FAIL"; report["closure"].append("publication: "+str(error))
    report["elapsed_seconds"]=time.monotonic()-started
    if report["elapsed_seconds"] > 570:
        report["closure"].append("whole570 exhausted while sealing publication"); report["status"]="FAIL"
    create(output/"REPORT.json",encoded(report))
    print(json.dumps({k:report[k] for k in ("schema","status","input_runtime","core_commit","elapsed_seconds","closure","error")},sort_keys=True))
    if report["status"] == "PASS_PROSPECTIVE_PUBLIC_SOURCE_GENERATION":
        raw=(output/"PUBLICATION_PAYLOAD.zip").read_bytes()
        text=base64.b64encode(raw).decode()
        print("HIA_CLOUD_PAYLOAD_BEGIN "+json.dumps(pin(raw),sort_keys=True))
        for offset in range(0,len(text),4096):
            print("HIA_CLOUD_PAYLOAD_CHUNK "+str(offset)+" "+text[offset:offset+4096])
        print("HIA_CLOUD_PAYLOAD_END")
        return 0
    for row in report["owners"]:
        for name in ("stdout","stderr"):
            path=output/row[name]
            if path.exists(): print(path.name+":\n"+path.read_text(errors="replace")[-8000:])
    return 1
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime",required=True); parser.add_argument("--core",required=True)
    parser.add_argument("--output-parent",required=True); parser.add_argument("--expected-runtime")
    parser.add_argument("--child",choices=("generate","controls")); parser.add_argument("--deadline-ns",type=int)
    args=parser.parse_args()
    if args.child:
        require(args.deadline_ns is not None,"actual owner deadline required")
        root,core,output=(Path(v).resolve(strict=True) for v in (args.runtime,args.core,args.output_parent))
        (child_generate if args.child=="generate" else child_controls)(root,core,output,args.deadline_ns/1e9)
        return 0
    return outer(args)
if __name__=="__main__": raise SystemExit(main())
