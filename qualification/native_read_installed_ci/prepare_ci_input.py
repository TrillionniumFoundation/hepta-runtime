"""Prepare closed CI inputs from the actual frozen build and complete sources."""
import hashlib,os,stat,sys,types
from pathlib import Path
_COMMON=Path(__file__).absolute().with_name("ci_common.py")
_fd=os.open(_COMMON,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
_primary=None
try:
    _before=os.fstat(_fd)
    if not stat.S_ISREG(_before.st_mode)or _before.st_nlink!=1 or _before.st_size!=14115:raise ValueError("fixed common source shape")
    _raw=b""
    while len(_raw)<14115:
        _part=os.read(_fd,14115-len(_raw))
        if not _part:raise ValueError("short common source")
        _raw+=_part
    if os.read(_fd,1)or hashlib.sha256(_raw).hexdigest()!="3ba471607a801d9617920d5e916d05e5742c48e890f6e84d962d3c45eaef17f5":raise ValueError("fixed common source pin")
    _stamp=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    if _stamp(_before)!=_stamp(os.fstat(_fd))or _stamp(_before)!=_stamp(_COMMON.lstat()):raise ValueError("common source custody")
except BaseException as _error:_primary=_error;raise
finally:
    try:os.close(_fd)
    except BaseException as _error:
        if _primary is None:raise
        _primary.add_note("common source close: "+repr(_error))
C=types.ModuleType("_native_ci_common_"+Path(__file__).stem);C.__file__=str(_COMMON);C.__package__=""
sys.modules[C.__name__]=C
exec(compile(_raw,str(_COMMON),"exec",dont_inherit=True,optimize=0),C.__dict__)

import argparse,json,subprocess,traceback
SCHEMA="hepta.audit.native-read-disposable-ci-input.v1"
TOOL_ALIASES=("/usr/bin/git","/usr/bin/ssh","/usr/bin/ssh-keygen","/usr/sbin/sshd",
 "/usr/bin/systemctl","/usr/bin/loginctl","/usr/bin/setpriv","/usr/sbin/useradd","/usr/sbin/userdel",
 "/usr/bin/sudo","/usr/sbin/visudo","/usr/bin/gcc","/usr/bin/cc","/usr/bin/ld","/usr/bin/clang-20",
 "/usr/bin/python3","/usr/bin/env","/bin/bash")
def expected_source(row,kind,path):
    C.closed(row,("path","commit","tree","file_count"),kind+" source")
    C.require(row==C.selected_source(path,kind),"actual build "+kind+" selection differs")
def file_reference(captures,row,cap=64<<20):
    C.closed(row,("path","bytes","sha256"),"retained file reference")
    return captures.reference(row,cap=cap)
def actual_build(captures,receipt_path,pair):
    raw=captures.read(receipt_path,cap=8<<20);value=C.decode(raw)
    C.require(value.get("schema")=="hepta.audit.native-read-ci-release-build.v1"
      and value.get("passed")is True and value.get("actual_build_completed")is True
      and value.get("source_unchanged")is True and value.get("original_inputs_unchanged")is True
      and value.get("errors")==[] and value.get("full_product_qualified")is False
      and value.get("build_seconds")==1800 and value.get("cleanup_seconds")==3,"actual complete original release build required")
    C.require(value["source_pair"]==pair,"build/source pair differs")
    before={n:C.decode(file_reference(captures,value["source_before"][n],64<<20))for n in("core","runtime")}
    after={n:C.decode(file_reference(captures,value["source_after"][n],64<<20))for n in("core","runtime")}
    C.require(before==after,"actual build complete source/physical closure differs")
    for name,key in(("hepta-runtime","binary"),("hepta-runtime-jobctl","jobctl_binary")):
        row=value[key]
        C.closed(row,("path","bytes","sha256","source_commit","source_tree"),"built binary")
        C.require(row["source_commit"]==C.RUNTIME["commit"]and row["source_tree"]==C.RUNTIME["tree"],"binary source identity")
        binary=captures.read(row["path"],row,cap=512<<20)
        C.require(binary[:4]==b"\x7fELF"and len(binary)>4096,"actual Rust ELF required")
        C.require(stat.S_IMODE(captures.files[row["path"]][1][2])==0o500,"retained ELF mode")
        C.require(value["cargo_outputs"][name]["retained"]==row,"retained Cargo binary relationship")
    owners=value["owners"]
    C.require(type(owners)is list and [r["name"]for r in owners]==["cargo-version","rustc-version","cargo-release"],"all original build owners required")
    for row,seconds in zip(owners,(30,30,1800)):
        C.require(row["qualification_seconds"]==seconds and row["cleanup_seconds"]==3,"original build owner budget")
        C.closed(row["original_files"],("receipt","request","supervisor_stdout","supervisor_stderr","stdout","stderr"),"complete build owner files")
        bodies={k:file_reference(captures,v,64<<20)for k,v in row["original_files"].items()}
        owner=C.decode(bodies["receipt"]);request=C.decode(bodies["request"]);observed=row["observed"]
        C.require(owner=={k:v for k,v in observed.items()if k not in("receipt_sha256","supervisor_returncode")}
          and C.sha(bodies["receipt"])==observed["receipt_sha256"]and C.sha(bodies["request"])==observed["request_sha256"],"original owner returned/retained pins")
        C.require(owner["status"]=="OWNED_PROCESS_COMPLETED"and type(owner["returncode"])is int and owner["returncode"]==0
          and type(observed["supervisor_returncode"])is int and observed["supervisor_returncode"]==0
          and owner["timed_out"]is False and owner["exit_observed_before_deadline"]is True
          and owner["cleanup"]["complete"]is True and owner["cleanup"]["observed_echild"]is True
          and owner["cleanup"]["remaining_direct_children"]==[] and owner["cleanup"]["errors"]==[]
          and owner["interrupted_signals"]==[],"original completed build owner")
        C.require(request["command"]==row["argv"]and request["cwd"]==row["cwd"]==pair["runtime"]["path"]
          and request["qualification_seconds"]==owner["qualification_seconds"]==seconds
          and request["cleanup_seconds"]==owner["cleanup_seconds"]==3
          and request["deadline_ns"]==request["started_ns"]+seconds*1_000_000_000,"original build invocation binding")
        C.require(bodies["supervisor_stdout"]==bodies["supervisor_stderr"]==b"","original supervisor diagnostics")
    C.require(owners[-1]["argv"]==value["build_argv"]
      and value["build_argv"][1:]==["build","--locked","--release","--bins","--all-features"],"unchanged original Cargo arguments")
    return value,before
def tool_capture(captures,alias):
    path=Path(alias);chain=[]
    while path.is_symlink():
        info=path.lstat();target=os.readlink(path)
        chain.append({"path":str(path),"target":target,"physical":list(C.stamp(info))})
        path=(path.parent/target).resolve(strict=True)if not Path(target).is_absolute()else Path(target).resolve(strict=True)
    path=path.resolve(strict=True);raw=captures.read(path,cap=256<<20,links=None)
    C.require(stat.S_IMODE(captures.files[str(path)][1][2])&0o111,"executable tool required")
    return {"alias":alias,"resolved":{"path":str(path),**C.data_pin(raw)},"symlinks":chain}
def verify_tool_aliases(tools):
    for row in tools:
        C.require(str(Path(row["alias"]).resolve(strict=True))==row["resolved"]["path"],"tool resolved path drift")
        for link in row["symlinks"]:
            C.require(Path(link["path"]).is_symlink()and os.readlink(link["path"])==link["target"]
              and list(C.stamp(Path(link["path"]).lstat()))==link["physical"],"tool alias physical drift")
def prepare(args):
    captures=C.Capture();captures.read(_COMMON,{"bytes":14115,"sha256":"3ba471607a801d9617920d5e916d05e5742c48e890f6e84d962d3c45eaef17f5"})
    C.require(captures.files[str(_COMMON)][1]==_stamp(_before),"first common custody")
    captures.modules.append((C.__name__,C,str(_COMMON)))
    runtime=C.absolute(args.runtime);core=C.absolute(args.core);harness=C.absolute(args.harness)
    output=C.absolute(args.output);C.require(not output.exists(),"fresh input output required");output.mkdir(mode=0o700)
    pair={"runtime":C.selected_source(runtime,"runtime"),"core":C.selected_source(core,"core")}
    report={"schema":SCHEMA+".preparation","status":"STARTED","source_pair":pair,"errors":[],
      "account_created":False,"manager_started":False,"native_executed":False,"product_qualified":False}
    primary=None;driver=None;before=None;tools=[]
    try:
        C.require(Path(__file__).absolute()==harness/"qualification/native_read_installed_ci/prepare_ci_input.py","actual harness entry path")
        harness_before=C.harness_snapshot(harness,captures)
        harness_pin=C.publish(output/"HARNESS_SOURCE.json",C.pretty(harness_before),0o600)
        report["harness_source"]=harness_pin
        build,build_source=actual_build(captures,C.absolute(args.build_receipt),pair)
        report["build_receipt"]=captures.pin(args.build_receipt,cap=8<<20)
        driver=C.source_driver(captures,runtime)
        before={n:driver.source_snapshot(pair[n])for n in("core","runtime")}
        C.require(before==build_source,"current sources differ from actual build closure")
        rows={}
        for name in("core","runtime"):
            encoded=C.pretty(C.source_rows(before[name]));expected={"core":C.CORE_ROWS_PIN,"runtime":C.RUNTIME_ROWS_PIN}[name]
            C.require(C.data_pin(encoded)==expected,"complete original "+name+" source rows differ")
            rows[name]=C.publish(output/(name.upper()+"_SOURCE_ROWS.json"),encoded,0o600)
        original_dir=harness/"qualification/native_read_installed_ci/originals-r2"
        assets_raw=captures.read(original_dir/"ORIGINAL_ASSETS.json",cap=1<<20);assets=C.decode(assets_raw)
        C.require(assets["schema"]=="hepta.audit.native-read-ci-original-assets.v1"and assets["status"]=="PASS"
          and assets["file_count"]==27 and len(assets["files"])==27
          and assets["native_executed"]is False and assets["project_executed"]is False,"complete original adapter assets")
        original_refs={}
        for name,row in assets["files"].items():
            C.require(Path(name).name==name,"flat original asset")
            data=captures.read(original_dir/name,row,cap=2<<20)
            original_refs[name]={"path":str(original_dir/name),**C.data_pin(data)}
        C.require({k:original_refs["B3.image.bin"][k]for k in("bytes","sha256")}==C.B3_PIN,"original retained compiler")
        py_alias=os.environ.get("HIA_CI_PYTHON")
        C.require(type(py_alias)is str and Path(py_alias).is_absolute(),"explicit CI qualification Python required")
        python=tool_capture(captures,py_alias);tools.append(python)
        for alias in TOOL_ALIASES:tools.append(tool_capture(captures,alias))
        command=[python["resolved"]["path"],"-I","-B","-c",
          "import importlib.metadata,json,os,sys;print(json.dumps({'path':sys.executable,'version':list(sys.version_info[:3]),'memfd_create':hasattr(os,'memfd_create'),'jsonschema':importlib.metadata.version('jsonschema'),'isolated':sys.flags.isolated},sort_keys=True))"]
        result=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
        report["python_observation"]={"argv":command,"returncode":result.returncode,
          "stdout":C.publish(output/"python.stdout",result.stdout,0o600),"stderr":C.publish(output/"python.stderr",result.stderr,0o600)}
        C.require(result.returncode==0 and result.stderr==b"","actual qualification Python observation")
        py=C.decode(result.stdout)
        C.require(py["path"]==python["resolved"]["path"]and py["version"][:2]==[3,14]
          and py["memfd_create"]is True and py["jsonschema"]=="4.26.0"and py["isolated"]==1,"actual Python original host prerequisites")
        state={"schema":SCHEMA,"runtime_source":pair["runtime"],"core_source":pair["core"],
          "harness":{"path":str(harness),"commit":harness_before["commit"],"tree":harness_before["tree"],"source_manifest":harness_pin},
          "build_receipt":report["build_receipt"],"binary":build["binary"],"jobctl_binary":build["jobctl_binary"],
          "source_rows":rows,"original_assets":{"manifest":{"path":str(original_dir/"ORIGINAL_ASSETS.json"),**C.data_pin(assets_raw)},"files":original_refs},
          "python":python["resolved"],"tools":tools,"evidence_root":str(output/"evidence"),
          "workflow":{"repository":os.environ.get("GITHUB_REPOSITORY"),"sha":os.environ.get("GITHUB_SHA"),
            "run_id":os.environ.get("GITHUB_RUN_ID"),"run_attempt":os.environ.get("GITHUB_RUN_ATTEMPT")}}
        C.require(state["workflow"]["repository"]=="TrillionniumFoundation/hepta-runtime"
          and state["workflow"]["sha"]==harness_before["commit"]
          and all(type(state["workflow"][k])is str and state["workflow"][k].isdigit()for k in("run_id","run_attempt")),"actual disposable workflow identity")
        after={n:driver.source_snapshot(pair[n])for n in("core","runtime")}
        C.require(after==before,"complete sources changed during input preparation")
        C.require(C.harness_snapshot(harness,captures)==harness_before,"complete harness changed")
        verify_tool_aliases(tools);captures.recheck()
        report["input"]=C.publish(output/"CI_INPUT.json",C.pretty(state),0o600)
        C.publish(output/"CI_INPUT.sha256",(report["input"]["sha256"]+"\n").encode(),0o600)
        report["status"]="PASS";report["inputs_unchanged"]=True
    except BaseException as error:primary=error;report["status"]="FAIL";report["errors"].append(repr(error))
    finally:
        try:verify_tool_aliases(tools);captures.recheck()
        except BaseException as error:
            report["status"]="FAIL";report["errors"].append("finally: "+repr(error))
            if primary is None:primary=error
            else:primary.add_note("prepare finally: "+repr(error))
        try:record=C.publish(output/"PREPARATION_REPORT.json",C.pretty(report),0o600)
        except BaseException as error:
            if primary is None:primary=error
            else:primary.add_note("prepare report: "+repr(error))
    if primary is not None:raise primary
    print(json.dumps({"status":"PASS","input":report["input"],"report":record},sort_keys=True))
def main():
    p=argparse.ArgumentParser()
    for name in("runtime","core","harness","build-receipt","output"):p.add_argument("--"+name,required=True)
    prepare(p.parse_args())
if __name__=="__main__":main()
