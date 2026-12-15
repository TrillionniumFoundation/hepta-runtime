"""Future one-shot isolated NumPy metadata probe; no model, data, seed or phase dispatch."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import argparse,os,platform,resource,shutil,signal,struct,sysconfig,time,traceback
from probe_common import need,read,parse,ident,file_identity,Evidence,verify_source,syncdir
from wheel_unpack import download,unpack,verify_target
def alarm(signum,frame):raise TimeoutError("fixed metadata deadline or CPU budget")
def image(path,cap=64*1024*1024):
    p=Path(path).resolve(strict=True)
    with p.open("rb") as f:header=f.read(5)
    need(header==b"\x7fELF\x02","ELF64 runtime image")
    return {"path":str(p),**file_identity(p,cap)}
def main():
    p=argparse.ArgumentParser();p.add_argument("--work",required=True)
    p.add_argument("--seal-bytes",required=True,type=int);p.add_argument("--seal-sha256",required=True)
    a=p.parse_args();started=time.monotonic();cpu0=time.process_time()
    source=Path(__file__).resolve().parent;work=Path(a.work)
    need(work.is_absolute() and work.is_dir() and not work.is_symlink(),"owned absolute work directory")
    signal.signal(signal.SIGALRM,alarm);signal.signal(signal.SIGXCPU,alarm)
    resource.setrlimit(resource.RLIMIT_AS,(1024**3,1024**3))
    resource.setrlimit(resource.RLIMIT_CPU,(30,31))
    inherited_fsize=resource.getrlimit(resource.RLIMIT_FSIZE)
    finite_fsize=[x for x in inherited_fsize if x!=resource.RLIM_INFINITY]
    effective_fsize=min([64*1024**2]+finite_fsize)
    need(effective_fsize>=0,"nonnegative inherited FSIZE")
    resource.setrlimit(resource.RLIMIT_FSIZE,(effective_fsize,effective_fsize));signal.alarm(120)
    ev=Evidence(work/"evidence")
    cost={"HTTP_GET_attempts":0,"downloaded_bytes":0,"wheel_downloads_verified":0,
          "wheel_members_unpacked":0,"uncompressed_bytes":0,"postimport_target_member_rehashes":0,
          "numpy_metadata_imports_started":0,"numpy_metadata_imports_completed":0,
          "original_numeric_profile_calls_started":0,"original_numeric_profile_calls_completed":0,
          "task_checkpoint_reads":0,"task_array_decodes":0,"model_forward":0,"DP":0,
          "solver":0,"native_WSP_calls":0,"fresh_seeds":0,"world_generation":0,
          "prior_qualification_reruns":0,"system_package_writes":0}
    def check():
        need(time.monotonic()-started<=100,"metadata acceptance deadline")
    try:
        ev.save("INHERITED_FSIZE.json",{"observed_soft_hard":list(inherited_fsize),
            "requested_ceiling_bytes":64*1024**2,"effective_soft_hard":[effective_fsize,effective_fsize],
            "soft_or_hard_limit_raised":False,"managed_route_changed":False})
        seal=verify_source(source,{"bytes":a.seal_bytes,"sha256":a.seal_sha256})
        protocol=parse(read(source/"PROTOCOL_FROZEN.json",seal["files"]["PROTOCOL_FROZEN.json"]))
        wheels=parse(read(source/"WHEEL_PINS.json",seal["files"]["WHEEL_PINS.json"]))
        need(sys.implementation.name=="cpython" and list(sys.version_info[:3])==[3,13,18],
             "actual fixed CPython 3.13.18")
        need(sys.platform=="linux" and platform.machine()=="x86_64" and sys.byteorder=="little"
             and struct.calcsize("P")==8,"Linux x86_64 little LP64")
        need(sysconfig.get_config_var("Py_GIL_DISABLED") in (None,0) and sys.abiflags==""
             and sys.implementation.cache_tag=="cpython-313","normal cp313, never cp313t")
        need(sysconfig.get_config_var("SOABI")=="cpython-313-x86_64-linux-gnu","normal extension ABI")
        need(sys.flags.isolated==1 and sys.flags.no_site==1 and sys.flags.dont_write_bytecode==1,
             "fresh -I -S -B subprocess")
        executable=image(sys.executable)
        need({k:executable[k] for k in ("bytes","sha256")}==protocol["python_pin"],"previously observed Python ELF")
        need(0 in os.sched_getaffinity(0),"CPU0 available")
        os.sched_setaffinity(0,{0});need(os.sched_getaffinity(0)=={0},"one CPU")
        envkeys=protocol["thread_variables"]
        for k in envkeys:os.environ[k]="1"
        need(shutil.disk_usage(work).free>=256*1024**2,"bounded isolated installation reserve")
        need("numpy" not in sys.modules and "threadpoolctl" not in sys.modules,"fresh numerical import namespace")
        ev.save("SOURCE_BINDING.json",{"source_seal":{"bytes":a.seal_bytes,"sha256":a.seal_sha256},
             "protocol":seal["files"]["PROTOCOL_FROZEN.json"],
             "original_numeric_profile_source":seal["files"]["upstream/original.py"],
             "exact_upstream_import_closure":{n:v for n,v in seal["files"].items() if n.startswith("upstream/")},
             "original_18_checks_reused_not_rerun":True,"old_numpy_2_4_6_observation":protocol["prior_observation"]})
        downloads=work/"downloads";target=work/"isolated_site"
        downloads.mkdir(mode=0o700);target.mkdir(mode=0o700);syncdir(work)
        installs={};members={}
        for spec in wheels["wheels"]:
            check();path,receipt=download(spec,downloads,check,cost)
            ev.save("downloads/"+spec["distribution"]+".json",receipt)
            installs[spec["distribution"]]=unpack(spec,path,target,ev,check,cost,members)
        ev.save("WHEEL_INSTALLATION.json",{"method":"exact-whole-wheel-SHA_and_RECORD_checked_safe_unpack",
               "target":str(target),"wheels":installs,"global_package_changes":False})
        # -S suppresses system site and .pth; only these two explicit directories are added.
        original_root=source/"upstream"
        sys.path.insert(0,str(original_root));sys.path.insert(0,str(target))
        need(all("site-packages" not in x and "dist-packages" not in x for x in sys.path[2:]),
             "no system package search directory")
        cost["numpy_metadata_imports_started"]+=1
        import numpy as np
        import threadpoolctl
        cost["numpy_metadata_imports_completed"]+=1
        need(np.__version__=="2.3.5" and threadpoolctl.__version__=="3.6.0","exact isolated versions")
        need(Path(np.__file__).resolve().is_relative_to(target)
             and Path(threadpoolctl.__file__).resolve().is_relative_to(target),"isolated module origins")
        need(all(Path(x).resolve().is_relative_to(target) for x in np.__path__),"isolated NumPy namespace")
        from original import numeric_profile
        cost["original_numeric_profile_calls_started"]+=1
        profile=numeric_profile(np)
        cost["original_numeric_profile_calls_completed"]+=1
        need(profile["numpy"]=="2.3.5" and profile["affinity"]==[0],"exact required numerical version and CPU")
        from threadpoolctl import threadpool_info
        pools=threadpool_info() # metadata readback, no BLAS computation is requested
        core=Path(np._core._multiarray_umath.__file__).resolve()
        for path in [core]+[Path(x["filepath"]).resolve() for x in pools]:
            need(path.is_relative_to(target),"every reported numerical image is from the pinned wheels")
            n=path.relative_to(target).as_posix()
            need(n in members and file_identity(path,64*1024**2)=={k:members[n][k] for k in ("bytes","sha256")},
                 "loaded numerical image equals validated wheel member")
        # procfs reports size zero, so bounded streaming is used for this one metadata pseudo-file.
        with open("/proc/self/maps","rb") as f:maps_raw=f.read(512*1024+1)
        need(len(maps_raw)<=512*1024,"bounded process map metadata")
        libpaths=set()
        for line in maps_raw.decode("utf-8").splitlines():
            fields=line.split(None,5)
            if len(fields)==6 and fields[5].startswith("/") and "libpython3.13.so" in Path(fields[5]).name:
                need(not fields[5].endswith(" (deleted)"),"stable Python shared image")
                libpaths.add(fields[5])
        need(len(libpaths)<=1,"zero or one separate libpython3.13 mapped image")
        libpython=image(next(iter(libpaths))) if libpaths else None
        linkage=("separate_libpython_mapping_observed" if libpaths else
                 "no_separate_libpython_mapping_observed_python_ELF_pinned")
        elf_modules={"python":executable,"libpython":libpython,
                     "numpy_core":image(core),
                     "blas":[image(x["filepath"]) for x in pools]}
        ev.save("RUNTIME_IMAGES.json",{"images":elf_modules,"libc":list(platform.libc_ver()),
               "libpython_linkage_observation":linkage,"separate_libpython_mapped_count":len(libpaths),
               "no_separate_map_is_not_itself_proof_of_static_linking":not bool(libpaths),
               "SOABI":sysconfig.get_config_var("SOABI"),"EXT_SUFFIX":sysconfig.get_config_var("EXT_SUFFIX"),
               "Py_GIL_DISABLED":sysconfig.get_config_var("Py_GIL_DISABLED"),
               "system_package_directories_disabled":True,"threadpoolctl_module":{
                  "path":str(Path(threadpoolctl.__file__).resolve()),
                  **file_identity(Path(threadpoolctl.__file__).resolve(),1024*1024)},
               "threadpoolctl_version":threadpoolctl.__version__})
        verify_target(target,members,check,cost)
        # Fail if any imported numerical package image or source came from the old system tree.
        ev.save("NUMERIC_PROFILE.json",profile)
        candidate={"kind":"root-observed-runtime-manifest","numerical_contract":profile}
        ev.save("PROFILE_CANDIDATE.json",{"status":"OBSERVED_METADATA_REQUIRES_ROOT_FREEZE",
               "runtime_binding_candidate":candidate,
               "not_a_whole_compute_image_digest":True,"seed_authorized":False,
               "model_authorized":False,"production_adoption":False})
        check();accept=time.monotonic()-started
        result={"status":"COMPLETE_ISOLATED_NUMPY235_METADATA","counts":cost,
                "acceptance_elapsed_seconds":accept,"CPU_seconds":time.process_time()-cpu0,
                "maxRSS_KiB":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                "inherited_FSIZE_soft_hard":list(inherited_fsize),
                "effective_FSIZE_soft_hard":[effective_fsize,effective_fsize],
                "numerical_profile":profile,"existing_18_qualification_checks_not_repeated":True,
                "old_2_4_6_metadata_retained_not_relabelled":True,
                "installation_is_task_local_and_runtime_ephemeral":True,
                "future_EVALUATE_must_recreate_identical_target_and_match_frozen_profile":True}
        rp=ev.save("RESULTS.json",result)
        mp=ev.save("MANIFEST.json",{"files":dict(ev.files),"stored_bytes":ev.total})
        ev.save("COMPLETE.json",{"status":result["status"],"results":rp,"manifest":mp,
             "metadata_acceptance_elapsed_seconds":accept,
             "completion_fsync_window_seconds":120,"acceptance_deadline_seconds":100,
             "counts":cost})
        print("COMPLETE_ISOLATED_NUMPY235_METADATA",flush=True)
        return 0
    except BaseException as e:
        failure={"status":"FAILED_NO_RETRY","error_type":type(e).__name__,"message":str(e),
                 "traceback":traceback.format_exc(limit=16),"counts":cost,
                 "elapsed_seconds":time.monotonic()-started,"CPU_seconds":time.process_time()-cpu0,
                 "maxRSS_KiB":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
        try:ev.save("FAILURE.json",failure)
        except BaseException as write_error:print("FAILURE_EVIDENCE_WRITE_ERROR",repr(write_error),flush=True)
        print("FAILED_NO_RETRY",type(e).__name__,str(e),flush=True)
        return 1
    finally:signal.alarm(0)
if __name__=="__main__":raise SystemExit(main())
