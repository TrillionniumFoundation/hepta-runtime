# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0

def _current_read(path, expected):
    import stat
    path=Path(path)
    if not path.is_absolute() or path.resolve(strict=True)!=path:
        raise ValueError("current graph input must be canonical")
    before=path.lstat()
    stamp=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1:
        raise ValueError("current graph input custody differs")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        if stamp(os.fstat(fd))!=stamp(before):
            raise ValueError("current graph input changed while opening")
        with os.fdopen(fd,"rb",closefd=False) as stream:
            raw=stream.read()
        if stamp(os.fstat(fd))!=stamp(before) or stamp(path.lstat())!=stamp(before):
            raise ValueError("current graph input changed during full read")
    finally:
        os.close(fd)
    if {"bytes":len(raw),"sha256":sha(raw)}!=expected:
        raise ValueError("complete current graph input bytes differ")
    return raw


def _admit_current_public_graph(document, manifest):
    import subprocess
    import public_nine_build as current
    p=_CURRENT_ADMISSION
    def require(value,label):
        if not value:raise ValueError(label)
    def decoded(name):
        row=p[name]
        return json.loads(_current_read(Path(row["path"]),row["pin"]))
    require(manifest==Path(p["manifest"]["path"]),"current public manifest path differs")
    require(document==decoded("manifest"),"current public graph record differs")
    build=decoded("build")
    invocation=decoded("invocation")
    require(build["schema"]=="hepta.runtime.public325-hia-service-route.build.v1"
        and build["status"]=="NATIVE_BUILD_PASS"
        and build["manifest"]==str(manifest)
        and build["manifest_sha256"]==p["manifest"]["pin"]["sha256"]
        and build["elf"]==p["elf"]["path"]
        and {"bytes":build["elf_bytes"],"sha256":build["elf_sha256"]}==p["elf"]["pin"],
        "complete current native build identity differs")
    require(invocation["status"]=="PASS" and invocation["returncode"]==0
        and invocation["build_status"]=="NATIVE_BUILD_PASS"
        and invocation["timed_out"] is False and invocation["source_unchanged"] is True
        and invocation["all_original_native_and_author_deadlines_unchanged"] is True
        and invocation["original_aggregate_limit_seconds"]==900
        and 0<invocation["elapsed_seconds"]<900
        and invocation["before"]==invocation["after"],
        "original complete current native construction did not pass")
    require(invocation["build"]=={"path":p["build"]["path"],**p["build"]["pin"]},
        "current native invocation and build record differ")
    identity={key:invocation["before"][key] for key in ("commit","tree")}
    require(identity==p["runtime_identity"] and invocation["before"]["status"]=="",
        "current native invocation source identity differs")
    command=["/usr/bin/git","--no-replace-objects","-C",str(ROOT)]
    actual=[subprocess.check_output(command+args,timeout=30).decode().strip()
        for args in (["rev-parse","HEAD"],["rev-parse","HEAD^{tree}"],
                     ["status","--porcelain=v1","--untracked-files=all"])]
    require(actual==[identity["commit"],identity["tree"],""],
        "current graph runtime source is not the frozen clean source")
    expected=[(name,"native/"+source+".hepta",profile)
              for name,source,profile in current.MEMBERS]
    actual_members=[(row["name"],row["source"],row["buffer_profile"])
                    for row in document["members"]]
    require(len(expected)==166 and actual_members==expected
        and len({row[0] for row in expected})==166
        and all(row["fresh_compile"] is True for row in document["members"]),
        "complete current member source/profile/order domain differs")
    require(document["physical_images"]==220 and document["runtime_hia_images"]==388
        and len(document["physical_image_members"])==220
        and len(set(document["physical_image_members"]))==220,
        "complete current physical image domain differs")
    for field,value in (("config_table",current.CONFIG),("extra_table",current.EXTRA),
                        ("view_table",current.VIEW),("fence_table",current.FENCE)):
        require(document[field]==list(value),"complete current registration table differs: "+field)
    for field,count in (("direct_hia_members",166),("fresh_member_compiles",166),
                        ("physical_images",220),("runtime_hia_images",388),
                        ("fresh_embedded_service_compiles",64),
                        ("embedded_service_runtime_images",61),
                        ("fresh_service_helper_compiles",8),
                        ("fresh_host_processes_helper_compiles",1),
                        ("fresh_observation_private_compiles",47),
                        ("observation_process_entries",57)):
        require(build[field]==count,"current complete construction count differs: "+field)
    require(build["checked_reused_members"]==0 and build["rust_executed"] is False
        and build["fresh_hia_link_and_pack"] is True
        and document["private_publication_trace"] is False
        and document["public_private_instance_selectors"] is False,
        "default current native construction or entrypoint differs")
    require(document["compiler_commit"]==build["compiler_owners"]["direct_members"]["commit"]
        and document["current_compiler_profile"]==build["current_compiler_profile"]
        and document["current_service_external_sources"]==build["current_service_external_sources"]
        and document["current_service_helper_image_profile"]==build["current_service_helper_image_profile"],
        "current compiler owner or service source relation differs")
    binding_pin=p["source_binding"]
    require(build["source_binding_sha256"]==binding_pin["sha256"]
        and document["source_binding"]["manifest_sha256"]==binding_pin["sha256"]
        and invocation["before"]["binding"]=={
            "path":str(ROOT/"native/runtime_mcp_sources.json"),**binding_pin},
        "current build source binding identity differs")
    _current_read(ROOT/"native/runtime_mcp_sources.json",binding_pin)
    _current_read(Path(p["elf"]["path"]),p["elf"]["pin"])
    _admit_original_transport_fixture()
    _admit_original_read_oracle()

def _admit_original_transport_fixture():
    import importlib.util
    p=_CURRENT_ADMISSION["original_transport_fixture"]
    rows=p["helper_copies"]+[p["bootstrap"]]
    names=["test_local_service","test_multi_service","test_native_read_bootstrap"]
    raw_inputs=[_current_read(Path(row["path"]),row["pin"]) for row in rows]
    for row,raw in zip(rows,raw_inputs):
        if hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=row["git_blob"]:
            raise ValueError("complete original transport fixture Git identity differs")
    _current_read(Path(p["native_loader"]["path"]),p["native_loader"]["pin"])
    saved_env={key:os.environ.get(key) for key in ("HIA_RUNTIME_REPO","HIA_RUNTIME_REFERENCE")}
    saved_path=list(sys.path)
    try:
        os.environ["HIA_RUNTIME_REPO"]=str(ROOT)
        os.environ["HIA_RUNTIME_REFERENCE"]=str(ROOT)
        for name,row,raw in zip(names,rows,raw_inputs):
            path=Path(row["path"])
            if name in sys.modules:
                module=sys.modules[name]
                if Path(module.__file__).resolve(strict=True)!=path:
                    raise ValueError("original transport fixture module owner differs")
            else:
                spec=importlib.util.spec_from_file_location(name,path)
                module=importlib.util.module_from_spec(spec)
                sys.modules[name]=module
                try:
                    exec(compile(raw,str(path),"exec",dont_inherit=True),module.__dict__)
                except BaseException:
                    del sys.modules[name]
                    raise
        shared=sys.modules["test_local_service"]
        multi=sys.modules["test_multi_service"]
        bootstrap=sys.modules["test_native_read_bootstrap"]
        if shared.ROOT!=ROOT or shared.REFERENCE!=ROOT or multi.shared is not shared or bootstrap.shared is not shared or bootstrap.multi is not multi:
            raise ValueError("original fixture source root or imports differ")
        native=sys.modules["hia_native_loader"]
        if Path(native.__file__).resolve(strict=True)!=Path(p["native_loader"]["path"]) or bootstrap.NativeModule is not native.NativeModule:
            raise ValueError("original fixture native loader owner differs")
    finally:
        sys.path[:]=saved_path
        for key,value in saved_env.items():
            if value is None:os.environ.pop(key,None)
            else:os.environ[key]=value
    for row,raw in zip(rows,raw_inputs):
        if _current_read(Path(row["path"]),row["pin"])!=raw:
            raise ValueError("original transport fixture changed during import")

def _admit_original_read_oracle():
    p=_CURRENT_ADMISSION["original_read_oracle"]
    for row in p["files"]:
        original=_current_read(Path(row["source_path"]),row["pin"])
        copied=_current_read(Path(row["path"]),row["pin"])
        if copied!=original or hashlib.sha1(b"blob "+str(len(copied)).encode()+b"\0"+copied).hexdigest()!=row["git_blob"]:
            raise ValueError("complete original read oracle differs")
