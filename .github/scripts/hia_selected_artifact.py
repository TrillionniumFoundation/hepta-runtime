"""Read selected original CI evidence by bounded HTTP ZIP ranges.

This verifies each selected member's ZIP CRC and records its SHA-256.
It deliberately does not claim to have verified the complete archive digest.
"""
from hashlib import sha256
import io
import json
from pathlib import Path, PurePosixPath
import re
import urllib.request
import zipfile


class RangeFile(io.RawIOBase):
    def __init__(self, url, size):
        self.url, self.size, self.position = url, size, 0
        self.cache, self.requests, self.downloaded = [], 0, 0

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        self.position = (0 if whence == 0 else self.position if whence == 1 else self.size) + offset
        if self.position < 0:
            raise ValueError('negative ZIP position')
        return self.position

    def read(self, count=-1):
        stop = self.size if count < 0 else min(self.size, self.position + count)
        start = min(self.position, self.size)
        if stop <= start:
            return b''
        assert stop - start <= 2 * 1024**2, 'selected read exceeded diagnostic bound'
        for a, raw in self.cache:
            if a <= start and stop <= a + len(raw):
                self.position = stop
                return raw[start-a:stop-a]
        a = start // 65536 * 65536
        b = min(self.size, ((stop + 65535) // 65536) * 65536)
        assert self.downloaded + b - a <= 16 * 1024**2, 'bounded evidence download exceeded'
        req = urllib.request.Request(self.url, headers={'Range': f'bytes={a}-{b-1}'})
        with urllib.request.urlopen(req, timeout=30) as response:
            assert response.status == 206, response.status
            assert response.headers['Content-Range'] == f'bytes {a}-{b-1}/{self.size}'
            raw = response.read(b-a+1)
        assert len(raw) == b-a
        self.requests += 1
        self.downloaded += len(raw)
        self.cache.append((a, raw))
        assert self.downloaded <= 16 * 1024**2, 'bounded evidence download exceeded'
        self.position = stop
        return raw[start-a:stop-a]


import argparse
import os
import urllib.error

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, newurl):
        return None

def main():
    parser=argparse.ArgumentParser(description="Read only explicitly selected original Actions artifact ZIP members.")
    parser.add_argument("--repository",required=True)
    parser.add_argument("--artifact",type=int,required=True)
    parser.add_argument("--expected-run",type=int,required=True)
    parser.add_argument("--expected-head",required=True)
    parser.add_argument("--expected-size",type=int,required=True)
    parser.add_argument("--expected-digest",required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--member",action="append",default=[])
    parser.add_argument("--member-bytes",type=int,default=2*1024**2)
    args=parser.parse_args()
    assert 0 < args.member_bytes <= 32*1024**2
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",args.repository):
        raise ValueError("invalid repository")
    token=os.environ.get("GITHUB_TOKEN")
    if not token:
        raise ValueError("Actions read token is required in GITHUB_TOKEN")
    endpoint=f"https://api.github.com/repos/{args.repository}/actions/artifacts/{args.artifact}"
    opener=urllib.request.build_opener(NoRedirect())
    headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json",
             "X-GitHub-Api-Version":"2022-11-28","User-Agent":"hia-selected-original-evidence"}
    with opener.open(urllib.request.Request(endpoint,headers=headers),timeout=30) as response:
        metadata_raw=response.read(1<<20)
        assert response.status==200
    metadata=json.loads(metadata_raw)
    assert metadata["id"]==args.artifact and metadata["expired"] is False
    assert metadata["workflow_run"]["id"]==args.expected_run
    assert metadata["workflow_run"]["head_sha"]==args.expected_head
    assert metadata["size_in_bytes"]==args.expected_size
    assert metadata["digest"]==args.expected_digest
    try:
        response=opener.open(urllib.request.Request(endpoint+"/zip",headers=headers),timeout=30)
    except urllib.error.HTTPError as response:
        assert response.code in (301,302,303,307,308)
        location=response.headers["Location"]
    else:
        response.close()
        raise ValueError("expected a signed artifact location")
    assert location.startswith("https://")
    # No GitHub token or other authorization header is forwarded to the blob.
    stream=RangeFile(location,metadata["size_in_bytes"])
    out=args.output.absolute()
    out.mkdir(mode=0o700,parents=False,exist_ok=False)
    result={"schema":"hia.selected-original-actions-artifact.v1",
            "repository":args.repository,"artifact_id":args.artifact,
            "artifact_size":metadata["size_in_bytes"],"advertised_digest":metadata.get("digest"),
            "artifact_metadata_sha256":sha256(metadata_raw).hexdigest(),
            "whole_zip_digest_verified":False,"selected_members":[]}
    with zipfile.ZipFile(stream) as archive:
        members=archive.infolist()
        names=[m.filename for m in members]
        assert len(names)==len(set(names))
        for name in names:
            assert not name.startswith("/") and all(p not in ("",".","..") for p in name.split("/"))
        index=[{"name":m.filename,"bytes":m.file_size,"compressed_bytes":m.compress_size,
                "zip_crc32":f"{m.CRC:08x}","offset":m.header_offset} for m in members]
        (out/"central-directory.json").write_text(json.dumps(index,indent=2)+"\n")
        (out/"artifact-metadata.json").write_bytes(metadata_raw)
        # The complete central directory is persisted before any member is selected.
        print(json.dumps({"event":"central-directory-read","members":len(index),
                          "candidate_reports":[r for r in index if
                             PurePosixPath(r["name"]).name in
                             ("manifest.json","summary.json","evidence.json","tar.process.json",
                              "archive-owner.process.json","archive-owner.stdout","archive-owner.stderr",
                              "archive-stream-copy.json","archive-stream-copy.stderr",
                              "archive-readback.stderr","archive-members.stderr","tar.stderr",
                              "zstd.stderr","result.json")]}),flush=True)
        assert len(args.member)==len(set(args.member))<=40
        assert set(args.member)<=set(names)
        for name in args.member:
            info=archive.getinfo(name)
            assert info.file_size<=args.member_bytes and info.compress_size<=args.member_bytes
            target=out/"selected"/name
            target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            digest, count=sha256(), 0
            with archive.open(info) as source, target.open("xb") as output:
                while raw:=source.read(65536):
                    count+=len(raw)
                    assert count<=args.member_bytes
                    digest.update(raw)
                    output.write(raw)
            # Reaching member EOF verifies the complete original ZIP CRC.
            assert count==info.file_size
            result["selected_members"].append({"name":name,"bytes":count,
                "sha256":digest.hexdigest(),"zip_crc32":f"{info.CRC:08x}"})
    result["downloaded_bytes"]=stream.downloaded
    result["range_requests"]=stream.requests
    (out/"selected-readback.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result),flush=True)

if __name__=="__main__":
    main()
