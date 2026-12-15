"""Two exact official wheels; safe isolated unpack, no pip/build/global writes."""
from pathlib import Path
from email.parser import BytesParser
import base64,csv,hashlib,io,os,resource,stat,urllib.request,zipfile
from probe_common import need,relname,ident,read,put,syncdir,file_identity
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError("redirect forbidden for fixed wheel URL")
def file_cap(ceiling):
    current=resource.getrlimit(resource.RLIMIT_FSIZE)
    return min([ceiling]+[x for x in current if x!=resource.RLIM_INFINITY])
def download(spec,directory,check,cost):
    p=Path(directory)/spec["filename"];partial=p.with_suffix(p.suffix+".partial")
    cap=file_cap(spec["download_cap"])
    cost["HTTP_GET_attempts"]+=1;check()
    opener=urllib.request.build_opener(NoRedirect())
    req=urllib.request.Request(spec["url"],headers={"User-Agent":"Hepta-WSP-fixed-wheel-profile/1","Accept-Encoding":"identity"})
    h=hashlib.sha256();total=0
    # One request only. Any response/network/SHA failure is retained, not retried.
    with partial.open("xb") as out:
        with opener.open(req,timeout=20) as r:
            need(r.status==200 and r.geturl()==spec["url"],"exact wheel response")
            need(r.headers.get("Content-Encoding","identity")=="identity","no transport encoding")
            declared=r.headers.get("Content-Length")
            if declared is not None:
                need(declared.isdecimal() and 0<int(declared)<=cap,"bounded Content-Length")
            while True:
                check();b=r.read(65536)
                if not b:break
                total+=len(b);cost["downloaded_bytes"]+=len(b)
                need(total<=cap,"wheel download and inherited FSIZE cap")
                h.update(b);out.write(b)
            if declared is not None:need(total==int(declared),"complete declared download")
        out.flush();os.fsync(out.fileno())
    need(total>0 and h.hexdigest()==spec["sha256"],"whole fixed wheel SHA256")
    need(not p.exists(),"final wheel absent")
    os.link(partial,p);syncdir(p.parent) # retain the immutable download and its original partial name
    cost["wheel_downloads_verified"]+=1
    return p,{"bytes":total,"sha256":h.hexdigest(),"url":spec["url"],"filename":spec["filename"],
              "partial_retained":True,"request_attempts":1,"effective_download_cap":cap}
def unpack(spec,path,target,evidence,check,cost,already):
    raw=read(path,cap=spec["download_cap"]);need(ident(raw)["sha256"]==spec["sha256"],"wheel identity before parse")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist();need(0<len(infos)<=4096,"bounded wheel directory")
        names=[i.filename for i in infos];need(len(names)==len(set(names)),"unique wheel entries")
        regular={};total=0
        for info in infos:
            n=info.filename
            relname(n[:-1] if n.endswith("/") else n)
            need(not (info.flag_bits&1),"no encrypted member")
            mode=(info.external_attr>>16)&0xffff
            if n.endswith("/"):
                need(info.is_dir() and info.file_size==0 and stat.S_IFMT(mode) in (0,stat.S_IFDIR),"ordinary empty directory")
                continue
            need(not info.is_dir() and stat.S_IFMT(mode) in (0,stat.S_IFREG),"regular wheel member")
            need(not n.endswith((".pth",".pyc")) and ".data" not in n.split("/"),"no site hook or relocation")
            need(n.split("/")[0] in spec["allowed_roots"],"fixed wheel root namespace")
            need(0<=info.file_size<=file_cap(64*1024*1024),
                 "wheel member exceeds bounded inherited FSIZE: "+n+" size="+str(info.file_size)+" cap="+str(file_cap(64*1024*1024)))
            total+=info.file_size;need(total<=spec["uncompressed_cap"],"wheel uncompressed cap")
            need(n not in already,"no overlap with prior wheel")
            regular[n]=info
        di=spec["dist_info"];record_name=di+"/RECORD"
        need(record_name in regular and di+"/WHEEL" in regular and di+"/METADATA" in regular,"wheel metadata closure")
        meta_raw=z.read(di+"/METADATA");meta=BytesParser().parsebytes(meta_raw)
        need(meta["Name"].lower().replace("-","_")==spec["distribution"].replace("-","_")
             and meta["Version"]==spec["version"],"exact distribution/version")
        wheel_raw=z.read(di+"/WHEEL");wh=BytesParser().parsebytes(wheel_raw)
        tags=wh.get_all("Tag",[])
        need(wh["Wheel-Version"]=="1.0" and 0<len(tags)<=4 and set(tags)<=set(spec["allowed_tags"]),"fixed ABI wheel tags")
        need(wh["Root-Is-Purelib"].lower()==spec["purelib"],"declared purelib identity")
        rec_raw=z.read(record_name);records={}
        for row in csv.reader(io.StringIO(rec_raw.decode("utf-8"))):
            need(len(row)==3 and row[0] in regular and row[0] not in records,"exact unique RECORD role")
            n,digest,size=row
            if n==record_name:need(digest==size=="","RECORD self entry")
            else:
                need(digest.startswith("sha256=") and size.isdecimal() and int(size)==regular[n].file_size,"RECORD size/SHA256")
                word=digest[7:];pad="="*((-len(word))%4)
                d=base64.b64decode(word+pad,altchars=b"-_",validate=True)
                need(len(d)==32 and base64.urlsafe_b64encode(d).decode().rstrip("=")==word,"canonical RECORD digest")
            records[n]=row
        need(set(records)==set(regular),"all regular members covered by RECORD")
        licenses=[n for n in regular if n.startswith(di+"/") and
                  ("LICENSE" in Path(n).name.upper() or "COPYING" in Path(n).name.upper())]
        need(0<len(licenses)<=32,"retained distribution licence files")
        result={}
        for n in sorted(regular):
            check();b=z.read(n) # zipfile independently verifies each CRC
            need(len(b)==regular[n].file_size,"member complete")
            if n!=record_name:need(hashlib.sha256(b).digest()==base64.urlsafe_b64decode(records[n][1][7:]+"="*((-len(records[n][1][7:]))%4)),"RECORD member SHA")
            put(Path(target)/n,b)
            result[n]={**ident(b),"CRC32":regular[n].CRC}
            cost["wheel_members_unpacked"]+=1;cost["uncompressed_bytes"]+=len(b)
        for n in [di+"/WHEEL",di+"/METADATA",record_name]+licenses:
            evidence.raw("wheel_metadata/"+n,z.read(n))
        already.update(result)
        return {"whole_wheel":ident(raw),"members":result,"regular_count":len(result),
                "directory_count":len(infos)-len(result),"uncompressed_bytes":total,
                "tags":tags,"license_roles":licenses}
def verify_target(target,manifest,check,cost):
    root=Path(target);actual=set()
    for p in root.rglob("*"):
        need(not p.is_symlink(),"no target link")
        if p.is_file():actual.add(p.relative_to(root).as_posix())
        else:need(p.is_dir(),"ordinary target node")
    need(actual==set(manifest),"unchanged exact target membership")
    for n,pin in manifest.items():
        check();p=file_identity(root/n,64*1024*1024)
        need(p=={k:pin[k] for k in ("bytes","sha256")},"target full member rehash")
        cost["postimport_target_member_rehashes"]+=1
