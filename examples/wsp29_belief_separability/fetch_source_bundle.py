"""Anonymous, SHA-pinned public-source fetcher. No model upload or credentials.

Downloads only the protocol's allowlisted files. Caller should place destination
in an ephemeral /tmp tree; some historical public files contain synthetic weights.
"""
from pathlib import Path, PurePosixPath
from concurrent.futures import ThreadPoolExecutor
import argparse
import hashlib
import json
import re
import urllib.parse
import urllib.request


def sha(data):return hashlib.sha256(data).hexdigest()


def valid_relative(name):
    path=PurePosixPath(name)
    if path.is_absolute() or not path.parts or any(p in ("", ".", "..") for p in path.parts):
        raise ValueError("unsafe source-relative path")
    if "\\" in name or str(path)!=name:
        raise ValueError("noncanonical source-relative path")
    return path


def raw_url(repository,commit,relative):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repository):
        raise ValueError("invalid public GitHub repository")
    if not re.fullmatch(r"[0-9a-f]{40}",commit):
        raise ValueError("an immutable full lowercase commit SHA is required")
    valid_relative(relative)
    return "https://raw.githubusercontent.com/"+repository+"/"+commit+"/"+urllib.parse.quote(relative,safe="/")


def public_bytes(url,limit=2097152):
    request=urllib.request.Request(url,headers={"User-Agent":"Hepta-fit53-frozen-research/1"})
    with urllib.request.urlopen(request,timeout=30) as response:
        final=urllib.parse.urlsplit(response.geturl())
        if final.scheme!="https" or final.hostname!="raw.githubusercontent.com" or final.query or final.fragment:
            raise ValueError("unexpected public-source redirect")
        data=response.read(limit+1)
    if len(data)>limit:raise ValueError("source exceeds per-file bound")
    return data


def materialize(protocol,runtime_commit,destination,bundle_dir=None):
    destination=Path(destination)
    destination.mkdir(parents=True,exist_ok=False)
    binding=protocol["source_binding"]
    raw_url(binding["research_repository"],runtime_commit,"placeholder")
    local=None if bundle_dir is None else Path(bundle_dir).resolve()
    tasks=[]
    for relative,expected in binding["research_files"].items():
        valid_relative(relative)
        url=raw_url(binding["research_repository"],runtime_commit,binding["research_prefix"]+relative)
        tasks.append((relative,expected,url,None if local is None else local/relative))
    for relative,expected in binding["historical_files"].items():
        valid_relative(relative)
        url=raw_url(binding["historical_repository"],binding["historical_commit"],binding["historical_prefix"]+relative)
        tasks.append(("fit53_historical/value_edit/"+relative,expected,url,None))
    def fetch(task):
        relative,expected,url,local_path=task
        data=public_bytes(url) if local_path is None else local_path.read_bytes()
        if sha(data)!=expected:raise ValueError("source digest mismatch: "+relative)
        target=destination/relative
        target.parent.mkdir(parents=True,exist_ok=True)
        with target.open("xb") as stream:stream.write(data)
        return dict(relative_path=relative,sha256=expected,bytes=len(data),public_url=url,
                    transport="public_https" if local_path is None else "local_bundle_with_frozen_file_hash")
    with ThreadPoolExecutor(max_workers=4) as pool:
        records=list(pool.map(fetch,tasks))
    return dict(research_repository=binding["research_repository"],research_commit=runtime_commit,
                historical_repository=binding["historical_repository"],historical_commit=binding["historical_commit"],
                files=records,network_credentials_used=False,private_checkpoint_upload=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol",type=Path,default=Path(__file__).with_name("PROTOCOL_FROZEN.json"))
    parser.add_argument("--runtime-commit",required=True)
    parser.add_argument("--destination",type=Path,required=True)
    parser.add_argument("--bundle-dir",type=Path)
    parser.add_argument("--receipt",type=Path,required=True)
    args=parser.parse_args()
    receipt=materialize(json.loads(args.protocol.read_text()),args.runtime_commit,args.destination,args.bundle_dir)
    with args.receipt.open("x") as stream:json.dump(receipt,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps(dict(files=len(receipt["files"]),receipt=str(args.receipt))))

if __name__=="__main__":main()
