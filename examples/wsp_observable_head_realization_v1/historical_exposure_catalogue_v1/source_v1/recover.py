"""Recover pinned public bytes; no model/data reconstruction or code import."""
from pathlib import Path
import concurrent.futures, gzip, hashlib, io, os, re, stat, tarfile, urllib.request, zipfile
from catalog_common import (LIMITS, need, identity, checked_file, file_identity,
                            parse, put, safe_name, write_new)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("unregistered HTTP redirect")

def validate_pins(pins):
    need(pins["schema"]=="historical-public-exposure-recovery-pins-v1", "pin schema")
    sources=pins["sources"]; ids=[x["id"] for x in sources]; bounds=pins["count_bounds"]
    need(len(sources)==bounds["sources"]==91 and len(ids)==len(set(ids)), "source count/identity")
    need(sum(x["bytes"] for x in sources)==bounds["download_bytes"]==43342798,
         "download byte budget")
    for s in sources:
        need(re.fullmatch(r"[a-z0-9_]{1,64}",s["id"]), "source identifier")
        need(s["repository"] in ("TrillionniumFoundation/hepta-private-ci",
             "TrillionniumFoundation/hepta-runtime"), "fixed public repository")
        need(re.fullmatch(r"[0-9a-f]{40}",s["ref"]), "immutable commit")
        safe_name(s["path"])
        need(type(s["bytes"]) is int and 0<s["bytes"]<=2*1024**2, "single HTTP object cap")
        need("sha256" in s or "git_blob_sha" in s, "source content identity")
        for key,length in (("sha256",64),("git_blob_sha",40)):
            if key in s: need(re.fullmatch("[0-9a-f]{"+str(length)+"}",s[key]), "digest syntax")
    need(pins["network"]==dict(scheme="https",host="raw.githubusercontent.com",
         maximum_parallel_requests=2, attempts_per_source=1, redirects=0,
         per_request_timeout_seconds=15, authorization_headers=False), "network fixed limits")
    need(len(pins["archives"])==2 and len(pins["containers"])==58, "container counts")
    return {x["id"]:x for x in sources}

def fetch_one(s, root, budget, all_bytes):
    """One GET, no redirect/retry, partial file and per-attempt receipt retained."""
    path=root/"objects"/s["id"]; path.parent.mkdir(exist_ok=True)
    url="https://raw.githubusercontent.com/"+s["repository"]+"/"+s["ref"]+"/"+s["path"]
    budget.add("HTTP_attempts",1,91)
    put(root/"fetch_intents"/(s["id"]+".json"),dict(source=s,url=url,attempt=1))
    h256=hashlib.sha256(); hgit=hashlib.sha1(b"blob "+str(s["bytes"]).encode()+b"\0")
    count=0; status=None; error=None
    try:
        opener=urllib.request.build_opener(NoRedirect())
        req=urllib.request.Request(url, headers={"Accept":"application/octet-stream",
                  "User-Agent":"Hepta-existing-public-history-audit/1"})
        with opener.open(req, timeout=15) as response, path.open("xb") as out:
            status=response.status
            need(status==200 and response.geturl()==url, "one exact anonymous response")
            declared=response.headers.get("Content-Length")
            if declared is not None: need(int(declared)==s["bytes"], "HTTP declared bytes")
            while True:
                chunk=response.read(min(65536,s["bytes"]+1-count))
                if not chunk: break
                count+=len(chunk)
                budget.add("HTTP_received_bytes",len(chunk),all_bytes+91)
                need(count<=s["bytes"], "response over fixed object bytes")
                h256.update(chunk); hgit.update(chunk); out.write(chunk)
            out.flush(); os.fsync(out.fileno())
        need(count==s["bytes"], "response truncated")
        if "sha256" in s: need(h256.hexdigest()==s["sha256"], "source SHA256 mismatch")
        if "git_blob_sha" in s: need(hgit.hexdigest()==s["git_blob_sha"], "source Git blob mismatch")
        budget.add("HTTP_objects_verified",1,91)
        return path
    except BaseException as exc:
        error=type(exc).__name__+": "+str(exc)
        raise
    finally:
        put(root/"fetch_receipts"/(s["id"]+".json"),
            dict(source_id=s["id"],status=status,bytes=count,sha256_observed=h256.hexdigest(),
                 git_blob_observed=hgit.hexdigest(),verified=error is None,error=error,
                 attempted_once=True,partial_bytes_preserved=True))

def acquire_all(pins, root, budget):
    """At most two in-flight GETs; cancel not-started work on the first failure."""
    sources=pins["sources"]; todo=iter(sources); pending={}; results={}
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        def fill():
            while len(pending)<2:
                try: s=next(todo)
                except StopIteration: break
                f=pool.submit(fetch_one,s,root,budget,pins["count_bounds"]["download_bytes"])
                pending[f]=s["id"]
        fill()
        try:
            while pending:
                done,_=concurrent.futures.wait(pending,return_when=concurrent.futures.FIRST_COMPLETED)
                for f in done:
                    sid=pending.pop(f); results[sid]=f.result()
                budget.check(); fill()
        except BaseException:
            for f in pending: f.cancel()
            raise
    need(set(results)=={x["id"] for x in sources}, "all original objects recovered")
    return results

class CappedReader:
    """Counts uncompressed gzip/tar stream bytes, including headers and padding."""
    def __init__(self, base, cap, budget):
        self.base=base; self.cap=cap; self.n=0; self.budget=budget
    def read(self, n=-1):
        need(n>=0, "unbounded decompression request")
        data=self.base.read(min(n,self.cap+1-self.n)); self.n+=len(data)
        self.budget.add("expanded_bytes",len(data),LIMITS["expanded_bytes"])
        need(self.n<=self.cap, "decompression stream cap")
        return data

def read_container(path, compression, cap, budget):
    if compression=="none":
        data=path.read_bytes(); need(len(data)<=cap, "plain JSON container cap")
        return data
    need(compression=="gzip", "registered container compression")
    with gzip.open(path,"rb") as gz:
        r=CappedReader(gz,cap,budget); chunks=[]
        while True:
            chunk=r.read(65536)
            if not chunk: break
            chunks.append(chunk)
    return b"".join(chunks)

def join_archive(archive, objects, root, source_pins, budget):
    target=root/"archives"/archive["filename"]; target.parent.mkdir(exist_ok=True)
    h=hashlib.sha256(); count=0
    with target.open("xb") as out:
        for part in archive["parts"]:
            need(part["offset"]==count, "archive part offset/order")
            sid=part["source_id"]; raw=checked_file(objects[sid],source_pins[sid],2*1024**2)
            out.write(raw); h.update(raw); count+=len(raw); budget.check()
        out.flush(); os.fsync(out.fileno())
    need(dict(bytes=count,sha256=h.hexdigest())==
         {k:archive[k] for k in ("bytes","sha256")}, "whole original archive identity")
    budget.add("archives_verified",1,2)
    return target

def audit_tar(archive, objects, root, source_pins, budget):
    target=join_archive(archive,objects,root,source_pins,budget)
    index=parse(checked_file(objects[archive["index_source_id"]],
          source_pins[archive["index_source_id"]],2*1024**2),2*1024**2)
    if archive["index_format"]=="member_files_list":
        rows=index["member_files"]
        expected={x["path"]:{k:x[k] for k in ("bytes","sha256")} for x in rows}
        need(len(expected)==len(rows), "index unique members")
        need(index["archive"]==archive["filename"] and index["bytes"]==archive["bytes"]
             and index["sha256"]==archive["sha256"], "training index archive binding")
    else:
        need(archive["index_format"]=="members_map", "known index shape")
        expected=index["members"]
        need(index["archive"]==dict(name=archive["filename"],bytes=archive["bytes"],
             sha256=archive["sha256"]), "confirmation index archive binding")
    need(len(expected)==archive["regular_members"] and
         sum(x["bytes"] for x in expected.values())==archive["logical_payload_bytes"],
         "full index member/payload budget")
    selected={x["path"]:{k:x[k] for k in ("bytes","sha256")} for x in archive["public_members"]}
    need(len(selected)==400 and all(expected.get(k)==v for k,v in selected.items()),
         "400 original selected public member pins")
    seen=set(); public_files={}; total=0; headers=0; all_receipts=[]
    with gzip.open(target,"rb") as gz:
        bounded=CappedReader(gz,archive["decompressed_stream_cap_bytes"],budget)
        with tarfile.open(fileobj=bounded,mode="r|") as tf:
            for member in tf:
                headers+=1; need(headers<=20000, "tar header cap")
                if member.isdir() and member.name==".": continue
                name=safe_name(member.name.rstrip("/") if member.isdir() else member.name)
                if member.isdir(): continue
                need(member.isfile() and not member.issparse(), "regular nonsparse tar member")
                need(name in expected and name not in seen, "unexpected/duplicate archive member")
                pin=expected[name]; need(member.size==pin["bytes"], "tar indexed size")
                seen.add(name); total+=member.size; h=hashlib.sha256(); count=0
                selected_path=root/"public_members"/archive["id"]/name if name in selected else None
                out=None
                try:
                    if selected_path is not None:
                        selected_path.parent.mkdir(parents=True,exist_ok=True)
                        out=selected_path.open("xb")
                    stream=tf.extractfile(member); need(stream is not None,"regular member reader")
                    with stream:
                        while True:
                            b=stream.read(65536)
                            if not b: break
                            count+=len(b); need(count<=member.size,"member read bound")
                            h.update(b)
                            if out is not None: out.write(b)
                            budget.check()
                    need(dict(bytes=count,sha256=h.hexdigest())==pin,"indexed member SHA256")
                    if out is not None:
                        out.flush(); os.fsync(out.fileno())
                        public_files[name]=selected_path
                        budget.add("selected_public_members_verified",1,800)
                finally:
                    if out is not None: out.close()
                all_receipts.append(dict(path=name,**pin))
                budget.add("tar_regular_members_verified",1,8224)
        while bounded.read(65536): pass
    need(seen==set(expected) and total==archive["logical_payload_bytes"], "all indexed members covered")
    need(set(public_files)==set(selected), "all original public members restored")
    put(root/"archive_receipts"/(archive["id"]+".json"),
        dict(archive={k:archive[k] for k in ("filename","bytes","sha256")},
             tar_headers=headers,regular_members=len(seen),logical_payload_bytes=total,
             selected_public_members=len(public_files),all_members=all_receipts,
             selected_only_JSON_decode=True,checkpoint_NPZ_deserializations=0))
    return public_files

def audit_public_zip(spec, objects, root, budget):
    expected=spec["members"]; selected=spec["selected_member"]; seen=set(); total=0; data=None
    with zipfile.ZipFile(objects[spec["source_id"]]) as z:
        infos=z.infolist()
        need(len(infos)==spec["member_count"]==40, "original public ZIP40")
        for item in infos:
            name=safe_name(item.filename)
            need(name in expected and name not in seen and not item.is_dir()
                 and not (item.flag_bits&1), "registered plain ZIP member")
            need(stat.S_IFMT(item.external_attr>>16)!=stat.S_IFLNK, "ZIP symlink")
            pin=expected[name]; need(item.file_size==pin["bytes"], "ZIP indexed size")
            seen.add(name); total+=item.file_size
            need(total<=spec["logical_payload_bytes"], "ZIP expanded bound")
            h=hashlib.sha256(); chunks=[]; n=0
            with z.open(item) as f:
                while True:
                    b=f.read(65536)
                    if not b: break
                    n+=len(b); need(n<=item.file_size, "ZIP member bound"); h.update(b)
                    budget.add("expanded_bytes",len(b),LIMITS["expanded_bytes"])
                    if name==selected: chunks.append(b)
            need(dict(bytes=n,sha256=h.hexdigest())==pin,"original public ZIP member identity")
            budget.add("public_ZIP_members_verified",1,40)
            if name==selected: data=b"".join(chunks)
    need(seen==set(expected) and total==spec["logical_payload_bytes"] and data is not None,
         "public ZIP complete")
    path=root/"selected_current32"/selected; write_new(path,data)
    put(root/"archive_receipts/current32_public_zip.json",
        dict(source_id=spec["source_id"],members=expected,selected_decoded_member=selected,
             JSON_decodes_of_other_members=0,logical_payload_bytes=total))
    return path
