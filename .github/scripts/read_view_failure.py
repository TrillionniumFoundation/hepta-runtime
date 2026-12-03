#!/usr/bin/env python3
"""Read the exact original view failure artifact without running its contents."""
import base64, hashlib, importlib.util, json, os, pathlib, signal, stat, sys, tarfile, time, urllib.request, zipfile
EXPECTED_BYTES = 246830191
EXPECTED_SHA = "597aa43f51274a56751b48256e3f573cd339d7f93a829e8cd2b2691f53f4913a"
BASE = pathlib.Path(os.environ["RUNNER_TEMP"])
OUT = BASE / "root-fs-v4-original-view-readback-v1"
def digest(data): return hashlib.sha256(data).hexdigest()
def publish(name, value):
    raw=(json.dumps(value, sort_keys=True, separators=(",", ":"))+"\n").encode()
    path=OUT/name
    with path.open("xb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    os.chmod(path, 0o600)
    return {"path":str(path),"bytes":len(raw),"sha256":digest(raw)}
def timed_out(_sig,_frame): raise TimeoutError("diagnostic original artifact readback exceeded 600 seconds")
signal.signal(signal.SIGALRM,timed_out)
signal.alarm(600)
started=time.monotonic()
OUT.mkdir(mode=0o700,exist_ok=False)
report={"schema":"hepta.runtime.original-view-artifact-readback.v1","status":"HOLD","product_execution":False,
        "original_failure_reclassified_as_pass":False,"original_gate_budget_changed":False,
        "artifact":{"id":15703783459,"bytes":EXPECTED_BYTES,"sha256":EXPECTED_SHA},
        "observer_budget_seconds":600}
try:
    with open(sys.argv[1],"rb") as stream: request=json.load(stream)
    if set(request)!={"download_url","expected_bytes","expected_sha256"}: raise ValueError("request fields differ")
    if request["expected_bytes"]!=EXPECTED_BYTES or request["expected_sha256"]!=EXPECTED_SHA: raise ValueError("request identity differs")
    if not request["download_url"].startswith("https://"): raise ValueError("HTTPS artifact URL required")
    path=OUT/"failure.zip"; total=0; hasher=hashlib.sha256()
    with urllib.request.urlopen(request["download_url"],timeout=30) as response, path.open("xb") as writer:
        while True:
            chunk=response.read(1024*1024)
            if not chunk: break
            total+=len(chunk)
            if total>EXPECTED_BYTES: raise ValueError("artifact larger than expected")
            writer.write(chunk);hasher.update(chunk)
        writer.flush();os.fsync(writer.fileno())
    os.chmod(path,0o400)
    if total!=EXPECTED_BYTES or hasher.hexdigest()!=EXPECTED_SHA: raise ValueError("artifact full bytes/SHA differ")
    before=path.stat()
    reread=hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda:stream.read(1024*1024),b""): reread.update(chunk)
    if reread.hexdigest()!=EXPECTED_SHA: raise ValueError("saved artifact reread differs")
    report["download_elapsed_seconds"]=time.monotonic()-started
    print(json.dumps({"stage":"download_complete","bytes":total,"sha256":EXPECTED_SHA}),flush=True)
    outer=[];texts={};nested_name=None
    selected_test_names={
      "test_view_call_read.py","test_view_call_params.py","test_text_editor_params.py",
      "test_text_editor_params_evidence.py","test_view_call_sync.py","test_view_call_wide.py",
      "test_view_call_resources.py","test_view_call_evidence.py","test_view_search.py",
      "test_view_search_native_evidence.py","test_view_regex_search.py",
      "test_view_regex_search_native_evidence.py","test_runtime_mcp.py","test_runtime_mcp_evidence.py",
      "test_view_search_public.py","test_view_regex_search_public.py",
      "test_view_regex_search_public_evidence.py","test_runtime_mcp_raw_value.py",
      "test_runtime_mcp_raw_value_evidence.py","test_filesystem_public.py",
      "hia_native_pipeline.py","hia_native_partition.py","hia_native_preparation.py",
      "hia_native_filesystem_hex_profile.py","qualify_hia_native.py","hia_native_evidence_snapshot.py",
      "evidence_snapshot.py","frozen_source.py","source_evidence.py","qualification_common.py"}
    with zipfile.ZipFile(path) as archive:
        if len(archive.infolist())!=61: raise ValueError("original ZIP member count differs")
        for member in archive.infolist():
            count=0;h=hashlib.sha256();small=[]
            with archive.open(member) as stream:
                while True:
                    chunk=stream.read(1024*1024)
                    if not chunk:break
                    count+=len(chunk);h.update(chunk)
                    if member.filename in {"manifest.json","diagnostics/result.json","diagnostics/prepared-report.json","diagnostics/native-build.json","diagnostics/historical-public-source.json","diagnostics/compiler-cold.json"}:
                        small.append(chunk)
            if count!=member.file_size: raise ValueError("ZIP member length differs")
            outer.append({"path":member.filename,"bytes":count,"sha256":h.hexdigest(),"crc32":f"{member.CRC:08x}"})
            if small:
                raw=b"".join(small); value=json.loads(raw)
                key=member.filename.replace("/","--")
                texts[member.filename]=publish(key,value)
                if member.filename=="manifest.json":
                    report["manifest_keys"]=sorted(value)
                    report["manifest_scalars"]={k:v for k,v in value.items() if type(v) in (str,bool,int,float) or v is None}
            if member.filename.endswith(".tar.zst"):
                if nested_name is not None:raise ValueError("multiple nested tar archives")
                nested_name=member.filename
        report["outer_members"]=publish("outer-members.json",outer)
        report["diagnostic_documents"]=texts
        print(json.dumps({"stage":"outer_crc_sha_complete","members":len(outer),"nested":nested_name}),flush=True)
        if nested_name is None:raise ValueError("nested original evidence archive missing")
        try:
            import compression.zstd as codec
            decoder=lambda stream:codec.ZstdFile(stream,mode="rb")
            report["decoder"]="Python compression.zstd.ZstdFile"
        except ImportError:
            import zstandard as codec
            decoder=lambda stream:codec.ZstdDecompressor().stream_reader(stream)
            report["decoder"]="zstandard.ZstdDecompressor.stream_reader"
        inventory=[];selected=[];logical=0;selected_bytes=0
        with archive.open(nested_name) as compressed, decoder(compressed) as decoded, tarfile.open(fileobj=decoded,mode="r|") as tar:
            for member in tar:
                row={"path":member.name,"bytes":member.size,"mode":member.mode,"mtime":member.mtime,"type":member.type.decode("ascii","backslashreplace")}
                if member.isfile():
                    logical+=member.size
                    if logical>12*1024**3: raise ValueError("diagnostic tar logical cap exceeded")
                    h=hashlib.sha256();chunks=[]
                    selected_file=pathlib.PurePosixPath(member.name).name in selected_test_names
                    if selected_file and member.size>4*1024**2:raise ValueError("selected source cap exceeded")
                    stream=tar.extractfile(member); count=0
                    while True:
                        chunk=stream.read(1024*1024)
                        if not chunk:break
                        h.update(chunk);count+=len(chunk)
                        if selected_file:chunks.append(chunk)
                    if count!=member.size:raise ValueError("tar member length differs")
                    row["sha256"]=h.hexdigest()
                    if selected_file:
                        raw=b"".join(chunks);selected_bytes+=len(raw)
                        if selected_bytes>12*1024**2:raise ValueError("selected source total cap exceeded")
                        selected.append({**row,"data_base64":base64.b64encode(raw).decode()})
                inventory.append(row)
                if len(inventory)>200000:raise ValueError("tar member count cap exceeded")
            while decoded.read(1024*1024):pass
        report["tar_inventory"]=publish("tar-inventory.json",inventory)
        report["selected_sources"]=publish("selected-sources.json",selected)
        report["tar_members"]=len(inventory);report["tar_regular_bytes"]=logical
        report["selected_source_count"]=len(selected);report["selected_source_bytes"]=selected_bytes
        report["path_examples"]=[r["path"] for r in inventory[:12]]
        report["selected_paths"]=[r["path"] for r in selected]
    after=path.stat()
    stable_fields=("st_dev","st_ino","st_mode","st_uid","st_nlink","st_size","st_mtime_ns","st_ctime_ns")
    if any(getattr(before,k)!=getattr(after,k) for k in stable_fields):raise ValueError("saved original artifact identity changed")
    report["saved_original_file_stable"]=True
    report["status"]="ORIGINAL_FAILURE_ARTIFACT_FULLY_READ"
except BaseException as error:
    report["error_type"]=type(error).__name__
    # Keep diagnostics free of download URLs or request secrets.
    report["error"]="artifact readback incomplete; inspect the named exception type"
    raise
finally:
    signal.alarm(0)
    report["elapsed_seconds"]=time.monotonic()-started
    receipt=publish("report.json",report)
    print(json.dumps({"status":report["status"],"report":receipt,"elapsed_seconds":report["elapsed_seconds"]}),flush=True)
