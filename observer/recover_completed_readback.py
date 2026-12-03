# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Recover only the already-complete small readback artifact; no original gate rerun."""
from __future__ import annotations
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import urllib.error
import urllib.request
import zipfile
sys.path.insert(0,str(Path(__file__).resolve().parent))
import read_fixed_evidence as old

ITEM=("completed-readback",15744380262,14659805,
      "9611c712f23e4cf01003423a5d4235517f2eafd91b67cc4e17aacda8d29a4e1b",
      "fixed-R4-prepare-R3-archive-readback-1305c28ad79d30dcfd8a86adef8a82cdfbee2850")
OLD_RUN=47138229749
OLD_JOB=144366161263
OLD_HEAD="1305c28ad79d30dcfd8a86adef8a82cdfbee2850"
DATA_REF="evidence/hia-r4-prepare-r3-manifest-custody-20261203-a0c846c577cc-v2"
PARENT=OLD_HEAD

class GitHub(old.GitHub):
    def api(self,endpoint,method="GET",value=None,missing=False):
        self.clock.remaining()
        data=None if value is None else old.encoded(value)
        request=urllib.request.Request("https://api.github.com/repos/"+old.REPO+endpoint,
            data=data,method=method,headers=self.headers)
        try:
            with self.opener.open(request,timeout=min(60,self.clock.remaining())) as response:
                raw=response.read((4<<20)+1)
                old.need(len(raw)<=4<<20,"bounded API response required")
        except urllib.error.HTTPError as error:
            if error.code==404 and missing:return None
            detail=error.read(8193)
            old.need(len(detail)<=8192,"bounded official API error body")
            raise RuntimeError("fixed GitHub "+method+" "+endpoint+" HTTP "+str(error.code)+
                               ": "+detail.decode("utf-8","replace")) from None
        self.clock.remaining()
        return old.decode(raw)

def custody(github,raw):
    old.need(github.api("/git/ref/heads/"+DATA_REF,missing=True) is None,"new custody ref must be absent")
    chunks=[]
    entries=[]
    for index,offset in enumerate(range(0,len(raw),512<<10)):
        block=raw[offset:offset+(512<<10)]
        text=base64.b64encode(block)+b"\n"
        old.need(len(text)<=700<<10,"per-blob original bound")
        created=github.api("/git/blobs","POST",{"encoding":"utf-8","content":text.decode("ascii")})
        name=format(index,"04d")+".base64"
        entries.append({"path":name,"mode":"100644","type":"blob","sha":created["sha"]})
        chunks.append({"index":index,"offset":offset,"path":"packet/"+name,
                       "git_blob":created["sha"],"raw":old.pin(block),"ascii":old.pin(text)})
    index_raw=old.encoded({"schema":"hepta.runtime.completed-readback-recovery-custody.v1",
        "packet":old.pin(raw),"chunks":chunks,"original_readback_run":OLD_RUN,
        "original_custody_failure_preserved":True,"original_artifacts_redownloaded":False,
        "original_product_reexecuted":False})
    item=github.api("/git/blobs","POST",{"encoding":"utf-8","content":index_raw.decode()})
    packet_tree=github.api("/git/trees","POST",{"tree":entries})
    tree=github.api("/git/trees","POST",{"tree":[
        {"path":"packet","mode":"040000","type":"tree","sha":packet_tree["sha"]},
        {"path":"index.json","mode":"100644","type":"blob","sha":item["sha"]}]})
    commit=github.api("/git/commits","POST",{"tree":tree["sha"],"parents":[PARENT],
        "message":"evidence: recover completed R4 artifact and original R3 archive readback after custody failure"})
    github.api("/git/refs","POST",{"ref":"refs/heads/"+DATA_REF,"sha":commit["sha"]})
    fresh=github.api("/git/ref/heads/"+DATA_REF)
    old.need(fresh["object"]["sha"]==commit["sha"],"custody ref differs")
    return {"branch":DATA_REF,"commit":commit["sha"],"tree":tree["sha"],"index_git":item["sha"],
            "index":old.pin(index_raw),"packet":old.pin(raw),"chunks":len(chunks)}

def emit(prefix,raw):
    text=base64.b64encode(raw).decode("ascii")
    parts=[text[i:i+12000] for i in range(0,len(text),12000)]
    print(prefix+"_PACKET "+json.dumps({"pin":old.pin(raw),"parts":len(parts)},sort_keys=True),flush=True)
    for i,part in enumerate(parts):print(prefix+"_PART "+str(i)+" "+part,flush=True)

def main():
    os.umask(0o077)
    clock=old.Clock(900)
    github=GitHub(clock)
    output=Path("recovered-output").absolute()
    output.mkdir(mode=0o700)
    receipt={"schema":"hepta.runtime.completed-readback-recovery.v1","status":"HOLD",
             "original_run_failure_preserved":True,"original_product_or_gate_rerun":False,
             "original_R4_434MB_artifacts_redownloaded":False,
             "original_R3_4GB_archive_redownloaded":False}
    try:
        job=github.api("/actions/jobs/"+str(OLD_JOB))
        run=github.api("/actions/runs/"+str(OLD_RUN))
        old.need(job["run_id"]==OLD_RUN and job["status"]=="completed" and job["conclusion"]=="failure"
                 and run["head_sha"]==OLD_HEAD,"exact failed custody job required")
        metadata=github.artifact(ITEM,OLD_RUN,OLD_HEAD)
        path=old.download(github,ITEM,output)
        before=path.lstat()
        old.need(stat.S_ISREG(before.st_mode) and not path.is_symlink(),"ordinary held ZIP required")
        with path.open("rb") as stream:
            fd_before=os.fstat(stream.fileno())
            old.need(old.identity(before)==old.identity(fd_before),"ZIP descriptor identity differs")
            first=hashlib.file_digest(stream,"sha256").hexdigest()
            stream.seek(0)
            with zipfile.ZipFile(stream) as archive:
                members=archive.infolist()
                old.need(len(members)==1 and members[0].filename=="complete-readback.json"
                         and not members[0].is_dir(),"one complete original report required")
                row=old.zip_row(members[0])
                mode=row["unix_mode"]
                old.need(not stat.S_ISLNK(mode) and stat.S_IFMT(mode) in (0,stat.S_IFREG),
                         "ordinary report member required")
                old.need(0<members[0].file_size<=320<<20,"complete report transport logical bound")
                raw=archive.read(members[0])
                old.need(len(raw)==members[0].file_size,"full original report read required")
            stream.seek(0)
            last=hashlib.file_digest(stream,"sha256").hexdigest()
            old.need(first==last==ITEM[3] and old.identity(fd_before)==old.identity(os.fstat(stream.fileno()))
                     ==old.identity(path.lstat()),"full held ZIP changed")
        original=old.decode(raw)
        old.need(original["schema"]=="hepta.runtime.r4-prepare-r3-archive-readback.v1"
                 and original["status"]=="COMPLETE_FIXED_ZIP_AND_ORIGINAL_ARCHIVE_RECEIPT_READBACK"
                 and "error" not in original and original["original_gates_rerun"] is False
                 and original["product_executed"] is False,"original read did not complete")
        old.need(set(original["full_zip_reads"])=={"preparation","build","source"},"three original full reads required")
        for name,ident,size,digest,artifact_name in old.ARTIFACTS:
            row=original["full_zip_reads"][name]
            old.need(row["downloaded_zip"]=={"bytes":size,"sha256":digest}
                     and row["whole_zip_before_after_sha256"]==digest
                     and row["all_member_crc_and_sha256"] is True,"fixed full original ZIP scope differs")
        archive=original["r3_original_archive"]
        old.need(archive["manifest"]["status"]=="COMPLETE"
                 and archive["manifest"]["archive"]["complete"] is True,
                 "original archive manifest not complete")
        old.need(github.artifact(ITEM,OLD_RUN,OLD_HEAD)==metadata,"secondary artifact changed")
        receipt.update(status="COMPLETE_ORIGINAL_READBACK_RECOVERED",artifact=metadata,
            whole_zip=old.pin(path.read_bytes()),members=1,member=old.zip_row(members[0]),
            original_report=old.pin(raw),original_read_seconds=original["seconds"],
            original_R4={name:{"members":row["members"],"logical_bytes":row["logical_bytes"],
                "full_zip":row["downloaded_zip"],"selected_reports":len(row["selected_full_members"])}
                for name,row in original["full_zip_reads"].items()},
            original_R3_archive=archive)
        small={"receipt":receipt,"preparation_members":{
            name:value for name,value in original["full_zip_reads"]["preparation"]["selected_full_members"].items()
            if value.get("bytes",0)<=131072}}
        small_raw=old.encoded(small)
        old.durable(output/"recovered-summary.json",small_raw)
        print("HIA_RECOVERED_ORIGINAL_READ "+json.dumps({"status":receipt["status"],
            "original_report":old.pin(raw),"secondary_member_bytes":len(raw),
            "read_seconds":original["seconds"],"R4":receipt["original_R4"],
            "R3_archive_duration_seconds":archive["manifest"]["archive"]["duration_seconds"]},sort_keys=True),flush=True)
        emit("HIA_RECOVERED_SMALL",small_raw)
        clock.remaining()
        bound=custody(github,raw)
        receipt["custody"]=bound
        print("HIA_RECOVERED_CUSTODY "+json.dumps(bound,sort_keys=True),flush=True)
        clock.remaining()
    except BaseException as error:
        receipt["error"]={"type":type(error).__name__,"message":str(error)}
        raise
    finally:
        receipt["seconds"]=__import__("time").monotonic()-clock.started
        old.durable(output/"recovery.json",old.encoded(receipt))
    clock.remaining()
if __name__=="__main__":main()
