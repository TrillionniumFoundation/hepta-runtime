"""Read each original bank230 role once; retain INPUTS bytes for one second decode."""
from pathlib import Path
import hashlib, os, stat, zipfile
from bank_common import (WORLDS,PUBLIC_GLOBAL,PRIVATE_SELECTED,ALL_PRIVATE,need,
    record,parse,relative,regular_bytes,stable_id,bump,MAX_FILE)

def wanted_names():
    names=list(PUBLIC_GLOBAL)
    for w in WORLDS:
        names.append("worlds/"+w+".json")
        names.extend("private/"+w+"/"+f for f in ALL_PRIVATE)
    return tuple(names)

class SelectedInputs:
    def __init__(self,private_zip,public_root,whole_manifest,selection,c,check):
        self.c,self.check=c,check
        self.root=Path(public_root)
        rs=self.root.lstat()
        need(stat.S_ISDIR(rs.st_mode),"public root must be a real directory")
        self.root_id=(rs.st_dev,rs.st_ino,rs.st_mode)
        self.records=whole_manifest["files"]
        expected=set(PUBLIC_GLOBAL)|{"PROGRESS.json","RESEARCH_READBACK.json"}
        for w in WORLDS:
            expected.add("worlds/"+w+".json")
            expected.update("private/"+w+"/"+f for f in ALL_PRIVATE)
        need(set(self.records)==expected and len(expected)==232,"original232 roles")
        names=wanted_names()
        need(len(names)==230 and set(selection["files"])==set(names),"selected230 roles")
        need(all(selection["files"][n]==self.records[n] for n in names),"subset original identities")
        need(sum(self.records[n]["bytes"] for n in names)==186961395,"selected payload byte budget")
        need(whole_manifest["original_result_sha256"]==
             self.records["RESULTS.json"]["sha256"],"original result link")
        self.selected=frozenset(names);self.seen=set();self.raw_cache={};self.cached_seen=set()
        self.path=Path(private_zip)
        self.fd=None;self.stream=None;self.zip=None
        archive=whole_manifest["archives"]["PRIVATE_ORIGINALS.zip"]
        need(archive==selection["private_zip"],"whole private ZIP identity")
        try:
            self.fd=os.open(self.path,os.O_RDONLY|os.O_NOFOLLOW)
            a=os.fstat(self.fd)
            need(stat.S_ISREG(a.st_mode) and a.st_size==archive["bytes"],"private ZIP regular size")
            self.archive_id=stable_id(a)
            bump(c,"private_zip_hash_passes_started")
            hh=hashlib.sha256()
            with os.fdopen(os.dup(self.fd),"rb") as f:
                while True:
                    check()
                    chunk=f.read(1024*1024)
                    if not chunk:break
                    hh.update(chunk);bump(c,"private_zip_bytes_hashed",len(chunk))
            need(hh.hexdigest()==archive["sha256"],"whole private ZIP SHA")
            self._stable_archive()
            bump(c,"private_zip_hash_passes_completed")
            self.stream=os.fdopen(os.dup(self.fd),"rb");self.stream.seek(0)
            self.zip=zipfile.ZipFile(self.stream,"r")
            infos=self.zip.infolist()
            private={n for n in self.records if n.startswith("private/")}
            need(len(private)==192 and len(infos)==192,"exact192 private ZIP members")
            self.members={}
            for z in infos:
                relative(z.filename)
                kind=stat.S_IFMT(z.external_attr>>16)
                need(not z.is_dir() and kind in (0,stat.S_IFREG)
                     and not z.flag_bits&1 and z.compress_type in (0,8),"regular unencrypted ZIP member")
                need(z.filename in private and z.filename not in self.members,"exact ZIP member names")
                need(z.file_size==self.records[z.filename]["bytes"]
                     and 0<=z.compress_size<=archive["bytes"]
                     and 0<=z.header_offset<archive["bytes"],"ZIP central sizes")
                self.members[z.filename]=z
            need(set(self.members)==private,"complete private central directory")
            c["private_central_directory_entries"]=len(infos)
            self.selected_compressed_bytes=sum(self.members[n].compress_size
                for n in self.selected if n.startswith("private/"))
        except BaseException:
            self.close()
            raise
    def _stable_archive(self):
        need(self.fd is not None and stable_id(os.fstat(self.fd))==self.archive_id,
             "open private ZIP changed")
        need(stable_id(self.path.lstat())==self.archive_id,"private ZIP path identity changed")
    def read(self,name):
        self.check();relative(name)
        need(name in self.selected and name not in self.seen,"read each selected role exactly once")
        rr=self.records[name]
        need(rr["bytes"]<=MAX_FILE,"bounded selected payload")
        bump(self.c,"data_file_reads_started")
        private=name.startswith("private/")
        kind="private_member" if private else "public_data"
        bump(self.c,kind+"_reads_started")
        if private:
            self._stable_archive()
            with self.zip.open(self.members[name],"r") as f:
                raw=f.read(rr["bytes"]+1)
            bump(self.c,"selected_private_CRC_completed")
            need(record(raw)==rr,"private member full bytes/SHA")
            self._stable_archive()
        else:
            rs=self.root.lstat()
            need((rs.st_dev,rs.st_ino,rs.st_mode)==self.root_id,"public root identity")
            raw=regular_bytes(self.root/name,rr)
        self.seen.add(name)
        bump(self.c,kind+"_reads_completed")
        bump(self.c,"data_file_reads_completed")
        bump(self.c,"data_payload_bytes_completed",len(raw))
        bump(self.c,"JSON_decodes_started")
        if name.startswith("private/") and name.endswith("/INPUTS.json"):
            self.raw_cache[name]=raw
        obj=parse(raw)
        bump(self.c,"JSON_decodes_completed")
        self.check()
        return obj
    def cached_inputs(self,world):
        name="private/"+world+"/INPUTS.json"
        need(name in self.raw_cache and name not in self.cached_seen,"single cached INPUTS decode")
        self.check();self.cached_seen.add(name)
        bump(self.c,"JSON_decodes_started");bump(self.c,"cached_INPUTS_JSON_decodes")
        obj=parse(self.raw_cache.pop(name));bump(self.c,"JSON_decodes_completed")
        self.check();return obj
    def finish(self):
        need(self.seen==self.selected,"all230 selected inputs read")
        self._stable_archive()
        rs=self.root.lstat()
        need((rs.st_dev,rs.st_ino,rs.st_mode)==self.root_id,"public root retained")
        return {"selected_payload_files":230,"selected_logical_payload_bytes":186961395,
                "public_files_read":38,"private_selected_members_read_and_CRC":192,
                "private_whole_archive_sha_verified":True,"private_central_entries":192,
                "unselected_private_members_decompressed":0,
                "selected_declared_compressed_bytes":self.selected_compressed_bytes,
                "ZIP_underlying_physical_reads_not_instrumented":True,
                "whole_archive_hash_bytes_separate":self.c["private_zip_bytes_hashed"],
                "no_full_ZIP_extraction":True}
    def close(self):
        if self.zip is not None:
            self.zip.close();self.zip=None
        if self.stream is not None:
            self.stream.close();self.stream=None
        if self.fd is not None:
            os.close(self.fd);self.fd=None
