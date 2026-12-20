"""Freeze sources/host metadata for one reviewed gate. No numerical imports or calls."""
from pathlib import Path
import ast,datetime,hashlib,json,os,platform,shlex,stat,sys

ROOT=Path(__file__).resolve().parent
BASE=ROOT.parent
SOURCE_PACKAGE=BASE/"dual_block_source_preparation_v1"
SOURCE=SOURCE_PACKAGE/"source"
COMPILER=BASE/"execution_preparation_v2/compiler"
KEY="wsp601614-dual-coordinate-block-functional-20261220-v1"
EXECUTION=Path("/tmp")/KEY
DURABLE=BASE/"dual_block_execution_claim_v1"
def digest(raw):return hashlib.sha256(raw).hexdigest()
def read(path,maximum=32<<20):
    path=Path(path)
    if not path.is_absolute() or path.resolve()!=path:raise ValueError("absolute canonical source")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or not 0<=a.st_size<=maximum:
            raise ValueError("bounded single-link file")
        raw=bytearray()
        while True:
            chunk=os.read(fd,min(65536,maximum+1-len(raw)))
            if not chunk:break
            raw.extend(chunk)
            if len(raw)>maximum:raise ValueError("file bound")
        b=os.fstat(fd)
        fields=("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_nlink")
        if any(getattr(a,k)!=getattr(b,k) for k in fields) or len(raw)!=a.st_size:
            raise ValueError("stable complete read")
        return bytes(raw)
    finally:os.close(fd)
def pin(path,relative=None):
    raw=read(path)
    return {"path":str(path) if relative is None else relative,"bytes":len(raw),"sha256":digest(raw)}
def write(name,value):
    raw=(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
    with (ROOT/name).open("xb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return {"path":name,"bytes":len(raw),"sha256":digest(raw)}
def main():
    if EXECUTION.exists() or EXECUTION.is_symlink() or DURABLE.exists() or DURABLE.is_symlink():
        raise ValueError("same-key target/claim already exists; read-only reconcile")
    source_protocol_pin=pin(SOURCE_PACKAGE/"SOURCE_ONLY_PROTOCOL.json")
    if (source_protocol_pin["bytes"],source_protocol_pin["sha256"])!=(5712,"d67bdff8dace290a4ea82621a0f540526c6a6c9757e8b184a2654d6b8c8900ac"):
        raise ValueError("reviewed source-only protocol")
    source_protocol=json.loads(read(source_protocol_pin["path"]))
    source_files=[];bound=[]
    for old in source_protocol["all_files"]:
        actual=pin(SOURCE_PACKAGE/old["path"],old["path"])
        if actual!=old:raise ValueError("source-only complete file identity: "+old["path"])
        if old["path"].startswith("source/"):
            source_files.append({**old,"path":old["path"].removeprefix("source/")})
        else:
            bound.append(pin(SOURCE_PACKAGE/old["path"]))
    if len(source_files)!=16:raise ValueError("16 retained source files")
    compiler_manifest=json.loads(read(SOURCE_PACKAGE/"RETAINED_COMPILER_BINDING.json"))
    compiler_files=compiler_manifest["files"]
    if len(compiler_files)!=52 or compiler_manifest["total_bytes"]!=695781:
        raise ValueError("original compiler closure")
    for old in compiler_files:
        if pin(COMPILER/old["path"],old["path"])!=old:raise ValueError("compiler unchanged")
    drivers=[]
    for name in ("qualify_dual_block.py","launch_dual_once.py","io_support.py"):
        raw=read(ROOT/name);ast.parse(raw,filename=str(ROOT/name));drivers.append(pin(ROOT/name,name))
    for name in ("EXECUTION_METHOD_ZH.md","REFERENCE_OPERATION_COUNT_DERIVATION.md",
                 "RETAINED_LAUNCHER_TO_DUAL_DIFF.patch","freeze_execution_preparation.py",
                 "retained_driver/qualify_b49_chain.py","retained_driver/launch_b49_once.py"):
        bound.append(pin(ROOT/name))
    tree=ast.parse(read(ROOT/"qualify_dual_block.py"))
    observer=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="install_entry_observer")
    specs=next(n.value for n in observer.body if isinstance(n,ast.Assign) and
               any(isinstance(t,ast.Name) and t.id=="specs" for t in n.targets))
    caps={ast.literal_eval(t.elts[2]):ast.literal_eval(t.elts[3]) for t in specs.elts}
    plan=json.loads(read(SOURCE_PACKAGE/"FUNCTIONAL_GATE_PLAN.json"))
    case_names=[x["name"] for x in plan["case_order"]]
    expected={x["name"]:x["core_return"] for x in plan["case_order"]}
    oldhost=json.loads(read(BASE/"belief_chain_execution_preparation_v1/PROTOCOL_FROZEN.json"))["host_files"]
    host={}
    for name,old in sorted(oldhost.items()):
        path=Path(old["path"])
        host[name]={**pin(path),"nlink":path.stat().st_nlink}
    if platform.system()!="Linux" or platform.machine()!="x86_64" or sys.byteorder!="little":
        raise ValueError("current native platform")
    if str(Path(sys.executable).resolve())!=host["python"]["path"] or 8 not in os.sched_getaffinity(0):
        raise ValueError("frozen Python/CPU8")
    readiness={
        "source_only_byte_preparation":True,"compiler_or_native_reference_calls":0,
        "Python_version":sys.version,"machine":platform.machine(),"system":platform.system(),
        "byteorder":sys.byteorder,"affinity":sorted(os.sched_getaffinity(0)),
        "current_nice":os.getpriority(os.PRIO_PROCESS,0),
        "persistent_available_bytes":os.statvfs(ROOT).f_bavail*os.statvfs(ROOT).f_frsize,
        "temporary_available_bytes":os.statvfs(EXECUTION.parent).f_bavail*os.statvfs(EXECUTION.parent).f_frsize,
        "execution_root_exists":EXECUTION.exists(),"durable_claim_exists":DURABLE.exists(),
        "host_files_equal_previous_qualified_gate":host==oldhost,
        "current_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    if readiness["persistent_available_bytes"]<(1<<20) or readiness["temporary_available_bytes"]<(32<<20):
        raise ValueError("preparation resource floor")
    readiness_pin=write("HOST_READINESS.json",readiness)
    bound.append({**readiness_pin,"path":str(ROOT/readiness_pin["path"])})
    protocol={
        "schema":"hepta.dual-block.native-functional.v1","execution_key":KEY,
        "preparation_root":str(ROOT),"source_root":str(SOURCE),"compiler_root":str(COMPILER),
        "execution_root":str(EXECUTION),"durable_claim_root":str(DURABLE),
        "cpu":8,"nice":15,"host_files":host,"driver_files":drivers,"source_files":source_files,
        "compiler_files":compiler_files,"bound_files":bound,"source_only_protocol":source_protocol_pin,
        "compiler_implementation_sha256":"1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275",
        "generated_source":next(x for x in source_files if x["path"]=="dual_coordinate_block.hepta"),
        "all_ELF_public_exports":["b49_reciprocal_one_two_rne","hia_dual_coordinate_block_v1"],
        "foreign_buffer_exports":[["hia_dual_coordinate_block_v1",1048576]],
        "source_entry_caps":caps,"case_names":case_names,"expected_core_returns":expected,
        "fixed_case_numbers":{"target":32,"reference":32,"normal":10,"zero_contradiction":1,
            "numerical_refusal":3,"pre_store_refusal":18,"row_attempts":527,"row_commits":523,
            "fegetenv":97,"fesetenv":33,"hostile_MXCSR_install":1,"mprotect":64,"mmap":96},
        "new_assembly_calls":1,"top_level_emits":1,"total_actual_emits_including_internal":2,
        "compile_wrapper_calls":1,"linker_identity_queries":1,"linker_shared_links":1,
        "target_ELF_loads":1,"external_scalar_helper_calls":0,
        "same_key_automatic_retry":False,"old_qualifications_replayed":False,
        "runtime_limits":{"worker_CPU_seconds":30,"worker_AS_bytes":512<<20,
            "worker_wall_seconds":45,"outer_wall_seconds":55,"launcher_CPU_seconds":10,
            "launcher_AS_bytes":256<<20,"per_file_limit_bytes":8<<20,
            "worker_tracked_output_limit_bytes":8<<20,"normal_output_limit_bytes":(8<<20)-262144,
            "terminal_result_limit_bytes":131072,"persistent_event_limit_bytes":524288,
            "aggregate_Cgroup_CPU_or_memory_cap":False},
        "claim_scope":"finite synthetic proposer functionality; fixed given linear domain only",
        "global_NDU_optimality":False,"new_weight_artifacts":0,"model_quality_admission":False,
        "production_admission":False,"real_model_body_head_argmax_DP_training_or_original_QP_calls":0,
        "source_git_commit":"60148dd50e47be1c015d10c3cd0ca38b8b912d68",
        "source_Library_file_id":"libfile_fde3_f-dc7d0521e930819197c11e4f8a9b3c75_8da960a3c0b48191a74898256d846263",
        "source_Library_archive_sha256":"6a0b57916a4ef0972d5203ba66ede1568265ca43e107f982031392dcf8b9d5fb",
        "source_text_generation_is_not_repeated":True,
    }
    protocol_pin=write("PROTOCOL_FROZEN.json",protocol)
    argv=[host["timeout"]["path"],"--signal=KILL","55s",host["python"]["path"],"-I","-S",
          str(ROOT/"launch_dual_once.py"),str(ROOT/"PROTOCOL_FROZEN.json"),
          protocol_pin["sha256"],str(EXECUTION)]
    request={"schema":"hepta.dual-block.unique-execution-request.v1","execution_key":KEY,
             "protocol_sha256":protocol_pin["sha256"],"argv":argv,"automatic_retry":False,
             "tool_request":{"cmd":shlex.join(argv),"workdir":str(ROOT),"yield_time_ms":1000,"max_output_tokens":3000}}
    request_pin=write("REQUEST_FROZEN.json",request)
    return {"protocol":protocol_pin,"request":request_pin,"host_readiness":readiness_pin,
            "source_files":len(source_files),"compiler_files":len(compiler_files),
            "driver_files":len(drivers),"bound_files":len(bound),"host_files":len(host),
            "source_oracle_compiler_native_model_calls":0,"actual_execution_started":False}
if __name__=="__main__":
    print(json.dumps(main(),sort_keys=True))

