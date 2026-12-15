# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read the existing mac OpenSSH dev expansion; never connect or modify config."""
import hashlib,json,os,pathlib,subprocess,time
started=time.monotonic()
result={"schema":"wsp-p1-existing-dev-config-metadata-v1","requested_alias":"dev",
        "config_modified":False,"ssh_remote_sessions_started":0,"Rust_build_test_calls":0,
        "native_model_solver_DP_calls":0,"installed_or_downloaded":False}
p=subprocess.run(["/usr/bin/ssh","-G","-o","BatchMode=yes","dev"],
                 stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                 timeout=8,check=False)
result["ssh_config_exit_code"]=p.returncode
result["effective_config_bytes"]=len(p.stdout)
result["effective_config_sha256"]=hashlib.sha256(p.stdout).hexdigest()
result["stderr_bytes"]=len(p.stderr)
result["stderr_sha256"]=hashlib.sha256(p.stderr).hexdigest()
if len(p.stdout)>131072 or len(p.stderr)>16384:
    raise ValueError("bounded SSH config metadata output")
if p.returncode==0:
    values={}
    for line in p.stdout.decode("utf-8","strict").splitlines():
        key,separator,value=line.partition(" ")
        if separator and key not in values:values[key]=value
    result["hostname_field_present"]="hostname" in values
    result["hostname_is_literal_dev"]=values.get("hostname")=="dev"
    result["existing_dev_target_mapping_observed"]=bool(values.get("hostname")) and values["hostname"]!="dev"
    result["effective_batch_mode"]=values.get("batchmode")
    result["proxyjump_configured"]=values.get("proxyjump","none")!="none"
    result["proxycommand_configured"]=values.get("proxycommand","none")!="none"
cwd=pathlib.Path.cwd()
result["original_operator_cwd"]=str(cwd)
result["cwd_only_crate_metadata"]=[]
for name in ("Cargo.toml","Cargo.lock","rust-toolchain.toml","AGENTS.md"):
    f=cwd/name
    if f.is_file() and not f.is_symlink():
        s=f.stat()
        if s.st_size<=1048576:
            raw=f.read_bytes()
            result["cwd_only_crate_metadata"].append({"name":name,"bytes":len(raw),
                "sha256":hashlib.sha256(raw).hexdigest()})
result["wall_seconds"]=time.monotonic()-started
print(json.dumps(result,sort_keys=True,separators=(",",":")))
