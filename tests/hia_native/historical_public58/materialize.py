"""Create an explicit historical58 qualification source root from current source.

The current default executable is never changed. Only the owned new output
directory receives the exact historical graph closure and excludes the exact
current-public-only additions. A separate fixed authority restores the complete original runtime and workdir
reference domains. Every source outside both explicit restore sets is kept.
"""
from pathlib import Path
import argparse,ast,hashlib,importlib.util,json,shutil,stat,sys
sys.dont_write_bytecode=True
if not __debug__:raise RuntimeError("historical source materialization requires assertions enabled")
PREFIX=Path("tests/hia_native/historical_public58")
DIRECTORIES=("native","scripts","src","tests",".github","authoring","vendor","runtime_support")
ROOT_FILES=("Cargo.toml","Cargo.lock","rustfmt.toml","README.md","AGENTS.md")
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
def pin(raw):
    return dict(bytes=len(raw),sha256=SHA(raw),git_blob=hashlib.sha1(
        b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def read(root,name):
    relative=Path(name);assert not relative.is_absolute() and ".." not in relative.parts
    path=root/relative;assert path.resolve(strict=True)==path and not path.is_symlink() and stat.S_ISREG(path.stat().st_mode)
    return path.read_bytes()

# Separate fixed reference authority. PROFILE.json remains the original v8 graph.
REFERENCE_PROFILE = PREFIX / "REFERENCE_PROFILE.json"
REFERENCE_SOURCE = PREFIX / "reference_source"
REFERENCE_PROFILE_PIN = {'bytes': 20051, 'sha256': 'aaad4c09937ba2c227a316e32ff0cd2beaa7de4f3c2358bf14c1533668c856ce', 'git_blob': '0659b11c6760d02bb63208348188d23d891b34c4'}

def reference_require(condition, reason):
    if not condition:
        raise ValueError(reason)

def reference_literal(raw, name):
    matches = [node for node in ast.parse(raw).body if isinstance(node, ast.Assign)
        and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == name]
    reference_require(len(matches) == 1, "historical reference authority definition differs: " + name)
    return ast.literal_eval(matches[0].value)

def reference_authority(source):
    captured = {}
    def capture(name):
        name = Path(name).as_posix()
        raw = read(source, name)
        reference_require(name not in captured or captured[name] == raw,
            "historical reference authority changed between captures: " + name)
        captured[name] = raw
        return raw
    raw = capture(REFERENCE_PROFILE)
    reference_require(pin(raw) == REFERENCE_PROFILE_PIN, "historical original reference profile changed")
    value = json.loads(raw)
    reference_require(value["schema"] == "hepta.historical-public58.reference-source-profile.v1",
        "historical original reference profile schema differs")
    inventory = value["inventory_authority"]
    inventory_raw = capture(inventory["path"])
    reference_require(pin(inventory_raw) == {key: inventory[key] for key in ("bytes", "sha256", "git_blob")},
        "the complete original runtime inventory authority changed")
    originals = reference_literal(inventory_raw, "ORIGINAL_RUNTIME_BLOBS")
    reference_require(reference_literal(inventory_raw, "RUNTIME_BASE_COMMIT") == value["original_commit"]
        and reference_literal(inventory_raw, "RUNTIME_BASE_TREE") == value["original_tree"],
        "historical runtime reference commit or tree changed")
    original_files = value["original_runtime_files"]
    reference_require(len(original_files) == len(originals) == 53
        and {name: identity["git_blob"] for name, identity in original_files.items()} == originals,
        "the complete 53-path original runtime reference domain changed")
    workdir = value["workdir_authority"]
    workdir_raw = capture(workdir["path"])
    reference_require(pin(workdir_raw) == {key: workdir[key] for key in ("bytes", "sha256", "git_blob")},
        "the complete workdir qualification source authority changed")
    inventory = value["native_inventory_authority"]
    inventory_raw = capture(inventory["path"])
    reference_require(pin(inventory_raw) == {key: inventory[key] for key in ("bytes", "sha256", "git_blob")},
        "the complete historical native inventory authority changed")
    components = json.loads(inventory_raw)["native_components"]
    reference_require(len(components) == value["historical_native_components"] == 195
        and len({row["source"] for row in components}) == 195,
        "the complete 195-path historical native source domain changed")
    reference_require(set(value["excluded_current_only_files"]) == {"native/context_protocol_policy.hepta"},
        "the additional current-only source exclusion changed")
    workdir_files = json.loads(workdir_raw)["files"]
    reference_require(len(workdir_files) == 84, "the complete 84-path workdir source domain changed")
    required = {name: {key: identity[key] for key in ("bytes", "sha256")}
        for name, identity in original_files.items()}
    for name, identity in workdir_files.items():
        reference_require(name not in required or required[name] == identity,
            "original runtime and workdir source authorities conflict: " + name)
        required[name] = identity
    reference_require(len(required) == value["complete_declared_source_count"] == 131,
        "the complete original reference source union changed")
    restore = value["restore"]
    reference_require(len(restore) == 18 and set(restore) == set(value["current_inputs"])
        and all(original_files.get(name) == identity for name, identity in restore.items()),
        "historical original reference restore scope changed")
    fixture = source / REFERENCE_SOURCE
    actual = {path.relative_to(fixture).as_posix() for path in fixture.rglob("*") if path.is_file()}
    reference_require(actual == set(restore), "historical original reference fixture inventory changed")
    for name, identity in restore.items():
        reference_require(pin(capture(REFERENCE_SOURCE / name)) == identity,
            "historical original reference fixture changed: " + name)
    for name, data in captured.items():
        reference_require(read(source, name) == data,
            "historical reference authority changed at terminal readback: " + name)
    terminal = {path.relative_to(fixture).as_posix() for path in fixture.rglob("*") if path.is_file()}
    reference_require(terminal == actual, "historical original reference fixture inventory changed at terminal readback")
    return value, required

def check_current_references(source, profile, reference, required):
    reference_require(not (set(reference["restore"]) & set(profile["restore"]))
        and not (set(required) & set(profile["remove_current_public_only"])),
        "original reference restoration overlaps the immutable historical graph transition")
    captured = {}
    exclusions = reference["excluded_current_only_files"]
    reference_require(not (set(exclusions) & (set(required) | set(profile["restore"])
        | set(profile["remove_current_public_only"]))),
        "the current-only reference addition overlaps the immutable historical source domain")
    for name, identity in exclusions.items():
        raw = read(source, name)
        reference_require(pin(raw) == identity, "current-only reference addition changed: " + name)
        captured[(source, name)] = raw
    for name, identity in required.items():
        if name in reference["restore"]:
            root, expected = source, reference["current_inputs"][name]
        elif name in profile["restore"]:
            root, expected = source / PREFIX / "source", identity
        else:
            root, expected = source, identity
        raw = read(root, name)
        actual = pin(raw)
        reference_require(all(actual[key] == digest for key, digest in expected.items()),
            "current historical qualification source differs from its fixed relation: " + name)
        captured[(root, name)] = raw
    for (root, name), raw in captured.items():
        reference_require(read(root, name) == raw,
            "current historical qualification source changed at terminal readback: " + name)

def verify_reference_domains(root, reference, required):
    captured = {}
    for name, identity in required.items():
        raw = read(root, name)
        actual = pin(raw)
        reference_require({key: actual[key] for key in ("bytes", "sha256")} == identity,
            "materialized original reference source differs: " + name)
        if name in reference["original_runtime_files"]:
            reference_require(actual == reference["original_runtime_files"][name],
                "materialized complete original Git blob differs: " + name)
        captured[name] = raw
    for name, raw in captured.items():
        reference_require(read(root, name) == raw,
            "materialized original reference changed at terminal readback: " + name)
    return {"original_runtime_paths": 53, "workdir_source_paths": 84,
        "complete_declared_source_paths": 131, "restored_reference_paths": 18}

def verify_native_reference_inventory(root, reference):
    authority = reference["native_inventory_authority"]
    raw = read(root, authority["path"])
    reference_require(pin(raw) == {key: authority[key] for key in ("bytes", "sha256", "git_blob")},
        "materialized historical native inventory authority changed")
    declared = {row["source"] for row in json.loads(raw)["native_components"]}
    actual = {path.relative_to(root).as_posix() for path in (root / "native").rglob("*.hepta")}
    reference_require(actual == declared and len(actual) == 195,
        "materialized complete historical native inventory changed")
    for name in reference["excluded_current_only_files"]:
        reference_require(not (root / name).exists(), "current-only reference addition remains: " + name)
    reference_require(read(root, authority["path"]) == raw,
        "historical native inventory authority changed at terminal readback")
    terminal = {path.relative_to(root).as_posix() for path in (root / "native").rglob("*.hepta")}
    reference_require(terminal == actual, "historical native inventory changed at terminal readback")
    return {"native_components": 195, "excluded_current_only_paths": 1}

def check(source):
    raw=read(source,(PREFIX/"PROFILE.json").as_posix());profile=json.loads(raw)
    assert profile["schema"]=="hepta.historical-public58.source-profile.v8"
    assert profile["historical_images"]==58 and profile["current_default_images"]==126
    assert len(profile["current_graph_files"])==544 and len(profile["restore"])==120
    assert len(profile["remove_current_public_only"])==400
    assert len(profile["current_authority_profile_files"])==6
    assert profile["retained_global_batch_input_paths"]==["native/batch_plan_input_performance.json",
        "scripts/author_input_fixed.py","scripts/performance_baselines/batch_plan_input.hepta"]
    assert not set(profile["retained_global_batch_input_paths"]).intersection(profile["remove_current_public_only"])
    assert SHA(read(source,"native/batch_plan_input_sources.json"))==profile["global_batch_input_source_profile_sha256"]
    assert not set(profile["current_graph_files"]).intersection(profile["current_authority_profile_files"])
    assert len(profile["current_workflow_files"])==4
    workflow=".github/workflows/hia-local-text-body-native.yml"
    assert profile["historical_workflow_restore"]=={workflow:profile["restore"][workflow]}
    assert profile["historical_workflow_commit"]=="208ff61db1da78aadfeb8d7913af7ddf4b59d461"
    body=json.loads(read(source,"tests/hia_native/local_text_body/source_files.json"))
    assert {key:profile["restore"][workflow][key] for key in ("bytes","sha256")}==body["files"][workflow]
    bound={**profile["current_graph_files"],**profile["current_authority_profile_files"],
        **profile["current_workflow_files"]}
    for name,expected in bound.items():assert pin(read(source,name))==expected,name
    assert len(profile["historical_authority_restore"])==7
    for name,expected in profile["historical_authority_restore"].items():assert profile["restore"][name]==expected
    assert SHA(read(source,"native/runtime_mcp_sources.json"))==profile["current_default_graph_binding_sha256"]
    fixture=source/PREFIX/"source"
    actual={p.relative_to(fixture).as_posix() for p in fixture.rglob("*") if p.is_file()}
    assert actual==set(profile["restore"])
    for name,expected in profile["restore"].items():assert pin(read(fixture,name))==expected,name
    binding=read(fixture,"native/runtime_mcp_sources.json")
    assert SHA(binding)==profile["historical_graph_binding_sha256"]=="0b7730769d36a4851e2d56ab717f7ce07c27d43bb728290aa7b5b32d014e82f2"
    for name,expected in json.loads(binding)["sources"].items():
        value=pin(read(fixture,name));assert {key:value[key] for key in ("bytes","sha256")}==expected
    reference,required=reference_authority(source)
    check_current_references(source,profile,reference,required)
    return profile,SHA(raw)
def selected(source):
    paths={}
    for name in DIRECTORIES:
        folder=source/name
        if not folder.is_dir():continue
        for path in folder.rglob("*"):
            if "__pycache__" in path.parts or path.suffix==".pyc":continue
            assert not path.is_symlink(),str(path)
            if path.is_dir():continue
            assert stat.S_ISREG(path.stat().st_mode)
            paths[path.relative_to(source).as_posix()]=path
    for name in ROOT_FILES:
        path=source/name
        if path.is_file():assert not path.is_symlink();paths[name]=path
    return paths
def verify_materialized(root):
    receipt=json.loads(read(root,"HISTORICAL_PUBLIC_SOURCE.json"))
    profile_raw=read(root,(PREFIX/"PROFILE.json").as_posix());profile=json.loads(profile_raw)
    assert receipt["schema"]=="hepta.historical-public58.materialized-source.v2"
    assert receipt["status"]=="SOURCE_PROFILE_MATERIALIZED"
    reference,required=reference_authority(root)
    assert receipt["reference_profile"]==REFERENCE_PROFILE_PIN
    assert receipt["original_reference_restored_paths"]==sorted(reference["restore"])
    assert receipt["original_reference_domains"]==verify_reference_domains(root,reference,required)
    assert receipt["native_reference_inventory"]==verify_native_reference_inventory(root,reference)
    assert receipt["additional_excluded_current_only_paths"]==sorted(reference["excluded_current_only_files"])
    assert receipt["output_source"]==str(root.resolve(strict=True))
    assert receipt["profile_sha256"]==SHA(profile_raw)
    assert receipt["historical_public_images"]==58 and receipt["current_default_images"]==126
    assert receipt["historical_graph_restored_paths"]==sorted(profile["restore"])
    assert receipt["restored_paths"]==sorted(set(profile["restore"])|set(reference["restore"]))
    assert receipt["excluded_current_only_paths"]==profile["remove_current_public_only"]
    assert {name:pin(path.read_bytes()) for name,path in selected(root).items()}==receipt["files"]
    for name,identity in profile["restore"].items():assert pin(read(root,name))==identity,name
    for name in profile["remove_current_public_only"]:assert not (root/name).exists(),name
    return dict(status="HISTORICAL58_COMPLETE_SOURCE_PROFILE_VERIFIED",files=len(receipt["files"]),
        profile_sha256=SHA(profile_raw),reference_profile=REFERENCE_PROFILE_PIN,
        original_reference_domains=receipt["original_reference_domains"],historical_images=58,current_default_images=126,
        native_or_rust_executed=False,historical_pass_relabelled=False)
def historical_main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source",type=Path,required=True);p.add_argument("--output",type=Path)
    p.add_argument("--check-only",action="store_true");a=p.parse_args()
    source=a.source.resolve(strict=True);profile,profile_sha=check(source)
    reference,required=reference_authority(source)
    if a.check_only:
        print(json.dumps(dict(status="CURRENT126_AND_HISTORICAL58_AUTHORITY_SOURCE_IDENTITIES_PASS",
            current_graph_files=544,current_authority_profile_files=6,current_workflow_files=4,historical_files=120,profile_sha256=profile_sha,
            original_runtime_reference_paths=53,workdir_reference_paths=84,original_reference_restores=18,
            default_current_images=126,historical_images=58,native_or_rust_executed=False),sort_keys=True));return
    assert a.output is not None;output=a.output.absolute()
    assert not output.exists() and not output.is_relative_to(source)
    original=selected(source);expected={name:pin(path.read_bytes()) for name,path in original.items()}
    input_before=dict(expected)
    output.mkdir(parents=True)
    for name,path in sorted(original.items()):
        destination=output/name;destination.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(path,destination)
        destination.chmod(path.stat().st_mode&0o777)
    for name in profile["remove_current_public_only"]:
        assert name in expected and pin(read(output,name))==profile["current_graph_files"][name]
        (output/name).unlink();del expected[name]
    for name,identity in reference["excluded_current_only_files"].items():
        assert name in expected and pin(read(output,name))==identity,name
        (output/name).unlink();del expected[name]
    for name,identity in profile["restore"].items():
        raw=read(source/PREFIX/"source",name);destination=output/name
        destination.parent.mkdir(parents=True,exist_ok=True);destination.write_bytes(raw);expected[name]=identity
    for name,identity in reference["restore"].items():
        assert pin(read(output,name))==reference["current_inputs"][name],name
        raw=read(source/REFERENCE_SOURCE,name);destination=output/name
        destination.write_bytes(raw);expected[name]=identity
    reference_domains=verify_reference_domains(output,reference,required)
    native_reference_inventory=verify_native_reference_inventory(output,reference)
    actual={name:pin(path.read_bytes()) for name,path in selected(output).items()}
    assert actual==expected
    assert {name:pin(path.read_bytes()) for name,path in selected(source).items()}==input_before
    for name in profile["remove_current_public_only"]:assert not (output/name).exists()
    assert SHA(read(output,"native/runtime_mcp_sources.json"))==profile["historical_graph_binding_sha256"]
    # This is a source identity check only; no graph, compiler or reference runs.
    parsed=ast.parse(read(output,"scripts/hia_native_runtime_mcp_build.py"))
    members=[node for node in parsed.body if isinstance(node,ast.Assign) and any(
        isinstance(target,ast.Name) and target.id=="MEMBERS" for target in node.targets)]
    assert len(members)==1 and len(ast.literal_eval(members[0].value))==58
    receipt=dict(schema="hepta.historical-public58.materialized-source.v2",status="SOURCE_PROFILE_MATERIALIZED",
        input_source=str(source),output_source=str(output),profile_sha256=profile_sha,
        files=expected,restored_paths=sorted(set(profile["restore"])|set(reference["restore"])),
        historical_graph_restored_paths=sorted(profile["restore"]),
        original_reference_restored_paths=sorted(reference["restore"]),
        reference_profile=REFERENCE_PROFILE_PIN,original_reference_domains=reference_domains,
        native_reference_inventory=native_reference_inventory,
        additional_excluded_current_only_paths=sorted(reference["excluded_current_only_files"]),
        excluded_current_only_paths=profile["remove_current_public_only"],
        all_other_qualification_bytes_preserved=True,default_main_source_unchanged=True,
        historical_public_images=58,current_default_images=126,
        native_or_rust_executed=False,historical_pass_relabelled=False,full_sdk_qualified=False,
        production_activated=False,old_path_removed=False)
    # The receipt is outside the code inventory consumed by the old pipeline.
    (output/"HISTORICAL_PUBLIC_SOURCE.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    print(json.dumps({key:value for key,value in receipt.items() if key!="files"},sort_keys=True))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source",type=Path,required=True)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--check-only",action="store_true")
    args=parser.parse_args()
    source=args.source.resolve(strict=True)
    writer_path=PREFIX/"writer_projection.py"
    if (source/writer_path).is_file():
        writer_raw=read(source,writer_path)
        if SHA(writer_raw)!="87814848731d6c3fee2173ad0421a41ade3956753320616fffd8c791851b6bef":
            raise ValueError("writer source projection implementation changed")
        import types
        writer=types.ModuleType("historical_writer_projection")
        writer.__file__=str(source/writer_path)
        exec(compile(writer_raw,writer.__file__,"exec"),writer.__dict__)
        if writer.matches(source):
            return writer.main()
    if not (source/PREFIX/"CURRENT_PROJECTION.json").exists():
        return historical_main()
    module_path=PREFIX/"current_projection.py"
    module_raw=read(source,module_path)
    if SHA(module_raw)!="85d5995c7fefe666a769bb0b2aaeeab63ff7c7752aef4fdac270599083eee2c2":
        raise ValueError("current source projection implementation changed")
    # Execute the exact admitted source bytes, never a timestamp-valid pyc file.
    import types
    module=types.ModuleType("historical_current_projection")
    module.__file__=str(source/module_path)
    exec(compile(module_raw,module.__file__,"exec"),module.__dict__)
    if module.matches(source):
        return module.main()
    return historical_main()


# An additional source projection has its own receipt and exact preimages.
# Keep every earlier materializer function unchanged and independently callable.
verify_original_materialized=verify_materialized
original_materializer_main=main
RECIPE_READER_SHA256="a9260530b982fa90237512d394813729f8b7d68a43a633035a22f7e01bb2ad26"
PUBLIC_ROUTES_READER_SHA256="9ddec48957574652f8746ee34c2265b9ca00668f8d268a3c7bfaea4b16627ad1"
BATCH_ROUTING_READER_SHA256="3c83fb522dee2b972086146fbb606735755e2417d6ccc20076686e291be3f88a"

def load_recipe_reader(root):
    import types
    path=PREFIX/"recipe_projection.py"
    raw=read(root,path)
    if SHA(raw)!=RECIPE_READER_SHA256:
        raise ValueError("original recipe reader implementation changed")
    module=types.ModuleType("historical_recipe_projection")
    module.__file__=str(root/path)
    exec(compile(raw,module.__file__,"exec"),module.__dict__)
    return module,types.SimpleNamespace(**globals())

def verify_materialized_with_recipes(root):
    if (root/"HISTORICAL_RECIPE_SOURCE.json").exists():
        module,reader=load_recipe_reader(root)
        return module.verify(root,reader)
    return verify_original_materialized(root)

def load_public_routes_reader(root):
    import types
    path=PREFIX/"public_routes_projection.py"
    raw=read(root,path)
    if SHA(raw)!=PUBLIC_ROUTES_READER_SHA256:
        raise ValueError("public routes projection reader implementation changed")
    module=types.ModuleType("historical_public_routes_projection")
    module.__file__=str(root/path)
    exec(compile(raw,module.__file__,"exec"),module.__dict__)
    return module

def load_batch_routing_reader(root):
    import types
    path=PREFIX/"batch_routing_projection.py"
    raw=read(root,path)
    if SHA(raw)!=BATCH_ROUTING_READER_SHA256:
        raise ValueError("batch routing projection reader implementation changed")
    module=types.ModuleType("historical_batch_routing_projection")
    module.__file__=str(root/path)
    exec(compile(raw,module.__file__,"exec"),module.__dict__)
    return module,types.SimpleNamespace(**globals())

def verify_materialized_with_batches(root):
    if (root/"HISTORICAL_BATCH_ROUTING_SOURCE.json").exists():
        module,reader=load_batch_routing_reader(root)
        return module.verify(root,reader)
    return verify_materialized_with_recipes(root)

def materializer_with_original_recipes():
    import contextlib,io
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source",type=Path,required=True)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--check-only",action="store_true")
    args=parser.parse_args()
    source=args.source.resolve(strict=True)
    digest=SHA(read(source,"native/runtime_mcp_sources.json"))
    public190=digest=="92b176999326cab4980dedfdebd96c6ee64ec609ef46ce06905bf15aef84751f"
    if not public190 and digest!="2e02569c77e019ae707719680e3d17dd05955fa3a2e2e25024bcb26b955a11ae":
        return original_materializer_main()
    module,reader=load_recipe_reader(source)
    module.authority(source,reader)
    if public190:
        routes=load_public_routes_reader(source)
        batch,batch_reader=load_batch_routing_reader(source)
        batch.authority(source,batch_reader)
    captured=io.StringIO()
    with contextlib.redirect_stdout(captured):
        if public190:routes.main()
        else:original_materializer_main()
    result=json.loads(captured.getvalue())
    if args.check_only:
        result["original_recipe_authority_admitted"]=module.PROFILE_PIN
        if public190:result["batch_routing_authority_admitted"]=batch.PROFILE_PIN
    else:
        result["original_recipe_projection"]=module.project(args.output.absolute(),reader)
        if public190:result["original_batch_routing_projection"]=batch.project(args.output.absolute(),batch_reader)
    print(json.dumps(result,sort_keys=True))

verify_materialized=verify_materialized_with_batches
main=materializer_with_original_recipes


# CI routing has a separate, exact inverse. Preserve every earlier reader and
# source profile; only an owned copy receives the three historical workflows.
original_workflow_materializer=main
WORKFLOW_ROUTING_SHA256="d8a854003dbb2b2a8909907c00304d5ac1eb71cc2cc2955286230a592b8b51b1"

def load_workflow_routing(root):
    import types
    path=PREFIX/"workflow_routing.py"
    raw=read(root,path)
    if SHA(raw)!=WORKFLOW_ROUTING_SHA256:
        raise ValueError("workflow routing implementation changed")
    module=types.ModuleType("historical_workflow_routing")
    module.__file__=str(root/path)
    exec(compile(raw,module.__file__,"exec"),module.__dict__)
    return module

def materializer_with_workflow_routing():
    import subprocess,tempfile
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source",type=Path,required=True)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--check-only",action="store_true")
    args=parser.parse_args()
    source=args.source.resolve(strict=True)
    if SHA(read(source,"native/runtime_mcp_sources.json"))!="92b176999326cab4980dedfdebd96c6ee64ec609ef46ce06905bf15aef84751f":
        return original_workflow_materializer()
    routing=load_workflow_routing(source)
    if not routing.needs_projection(source):
        return original_workflow_materializer()

    def run(staged):
        routing.project(source,staged)
        command=[sys.executable,"-I","-B",str(staged/PREFIX/"materialize.py"),"--source",str(staged)]
        command += ["--check-only"] if args.check_only else ["--output",str(args.output.absolute())]
        completed=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        (staged/"materializer.stdout").write_bytes(completed.stdout)
        (staged/"materializer.stderr").write_bytes(completed.stderr)
        if completed.returncode:
            raise ValueError("original source materializer failed (exit "+str(completed.returncode)+"): "+completed.stderr.decode(errors="replace"))
        proof=routing.verify(source,staged)
        result=json.loads(completed.stdout)
        result["workflow_source_projection"]=proof
        print(json.dumps(result,sort_keys=True))

    if args.check_only:
        with tempfile.TemporaryDirectory(prefix="hia-workflow-source-") as temporary:
            run(Path(temporary)/"source")
    else:
        if args.output is None:
            raise ValueError("workflow materializer output is required")
        output=args.output.absolute()
        run(output.with_name(output.name+".workflow-source"))

main=materializer_with_workflow_routing



# The Session layer verifies its complete physical inverse before accepting the
# original protected domains. Every earlier function remains unchanged.
verify_materialized_before_session=verify_materialized
SESSION_ROUTING_READER_SHA256="f60a02dbcbcea383b193ecad53883ec5937428e50d8d2d859d7ac65866c3173f"

def verify_materialized_with_session(root):
    if not (root/"HISTORICAL_SESSION_ROUTING_SOURCE.json").exists():
        return verify_materialized_before_session(root)
    import types
    path=PREFIX/"session_routing_projection.py"
    raw=read(root,path)
    if SHA(raw)!=SESSION_ROUTING_READER_SHA256:
        raise ValueError("Session routing reader implementation changed")
    module=types.ModuleType("historical_session_routing")
    module.__file__=str(root/path)
    exec(compile(raw,module.__file__,"exec"),module.__dict__)
    return module.verify_historical(root)

verify_materialized=verify_materialized_with_session

materializer_before_session=main
SESSION_CURRENT_SOURCE_PINS={'scripts/compare_hia_runtime_rust.py': 'abf56550669ad3477d991515c5c05e7b3047c7e3198bac35f5953cd2032ea73c', 'scripts/qualify_hia_runtime_native.py': 'afa1e0fbcf116f40f0e8de23ba61e06a07ecae7c2d2495cb8c6c39f141ba4a9c', '.github/workflows/hia-historical-source-custody.yml': 'f66b858ee0bc2bc97a5b863e499e1e40e7be440b35404d6851b2332ce1ca0edb', '.github/workflows/hia-public-current.yml': '4259462a25a2a2f9f380725a4d9a1d073ad391ebb10d78bf383e3753f7a8fb45', '.github/workflows/hia-runtime-native.yml': '2af181934603f92c070c69efe8f8ce2ac1890930f980513db7cb5e5b11316bc1'}

def materializer_with_session_routing():
    import subprocess,tempfile
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source",type=Path,required=True)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--check-only",action="store_true")
    args=parser.parse_args()
    source=args.source.resolve(strict=True)
    if not all((source/name).is_file() and SHA(read(source,name))==digest
               for name,digest in SESSION_CURRENT_SOURCE_PINS.items()):
        return materializer_before_session()
    path=PREFIX/"session_routing_projection.py"
    raw=read(source,path)
    if SHA(raw)!=SESSION_ROUTING_READER_SHA256:
        raise ValueError("Session routing reader implementation changed")
    def run(output):
        command=[sys.executable,"-I","-B",str(source/path),"--source",str(source),
                 "--output",str(output),"--target","historical"]
        if args.check_only:command.append("--check-only")
        completed=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        if completed.returncode:
            raise ValueError("Session source routing failed: "+completed.stderr.decode(errors="replace"))
        print(completed.stdout.decode(),end="")
    if args.check_only:
        with tempfile.TemporaryDirectory(prefix="hia-session-source-") as temporary:
            run(Path(temporary)/"source")
    else:
        if args.output is None:
            raise ValueError("Session materializer output is required")
        run(args.output.absolute())

main=materializer_with_session_routing

# The complete public249 predecessor and Session entry have separate authorities.
_joined_previous_main = main
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    source = args.source.absolute()
    if hashlib.sha256((source / "native/runtime_mcp_sources.json").read_bytes()).hexdigest() != "a890e50040e5101278cae6323cff43bb76f8a1d297459c5d3affb0efaa54745b":
        return _joined_previous_main()
    import types
    path = source / "tests/hia_native/historical_public58/joined_source_projection.py"
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != "c5ad18f6e258359c7660b6f26e0cf7bc243928f83a12f5b2c54dc0dcf2094950":
        raise ValueError("complete joined source reader changed")
    module = types.ModuleType("current_joined_source_boundary")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module.materialize_current(source, args.output, args.check_only)

if __name__=="__main__":main()
