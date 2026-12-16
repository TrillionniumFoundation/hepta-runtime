# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only official byte staging. Never imports NumPy or opens an NPZ."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import resource
import signal
import sys
import tarfile
import time
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import HERE, ROOT, fsync_dir, pin, python_identity, read_bytes, read_json, relative
from common import require, save_new, verify_checkout, verify_package, write_new

CHUNK = 1 << 20


class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, url):
        require(urllib.parse.urlparse(url).scheme == "https", "non-HTTPS redirect")
        return super().redirect_request(request, fp, code, message, headers, url)


def timeout(signum, frame):
    raise TimeoutError("byte-stage wall deadline")


def stream_new(stream, dest, cap, expected_sha=None, expected_bytes=None):
    partial = dest.with_name(dest.name + ".partial")
    dest.parent.mkdir(parents=True, exist_ok=True)
    total, digest = 0, hashlib.sha256()
    with open(partial, "xb") as out:
        while True:
            block = stream.read(min(CHUNK, cap - total + 1))
            if not block:
                break
            total += len(block)
            require(total <= cap, "download byte cap")
            digest.update(block)
            out.write(block)
        out.flush()
        os.fsync(out.fileno())
    got = {"bytes": total, "sha256": digest.hexdigest()}
    require(expected_sha is None or got["sha256"] == expected_sha, "download SHA mismatch")
    require(expected_bytes is None or total == expected_bytes, "download size mismatch")
    require(not dest.exists(), "destination already exists")
    os.rename(partial, dest)
    fsync_dir(dest.parent)
    return got


def fetch(url, dest, cap, expected_sha=None, expected_bytes=None, mirror=None):
    if mirror is not None and mirror.exists():
        raw = read_bytes(mirror, cap)
        actual = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        require(expected_sha is not None and actual["sha256"] == expected_sha, "retained mirror SHA mismatch")
        require(expected_bytes is None or len(raw) == expected_bytes, "retained mirror size mismatch")
        write_new(dest, raw)
        return actual, {"kind": "original_byte_copy", "source": str(mirror)}
    require(urllib.parse.urlparse(url).scheme == "https", "source URL is not HTTPS")
    request = urllib.request.Request(url, headers={"User-Agent": "hepta-weightcode-scan-pinned-stage/1"})
    opener = urllib.request.build_opener(HTTPSOnly())
    with opener.open(request, timeout=60) as response:
        declared = response.headers.get("Content-Length")
        if declared is not None:
            require(0 <= int(declared) <= cap, "HTTP content length exceeds cap")
        got = stream_new(response, dest, cap, expected_sha, expected_bytes)
        return got, {"kind": "official_https", "requested_url": url, "final_url": response.geturl()}


def parse_sums(raw):
    sums = {}
    for line in raw.decode("utf-8").splitlines():
        if not line.strip():
            continue
        digest, separator, name = line.partition("  ")
        if name.startswith("*"):
            name = name[1:]
        require(separator and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest),
                "invalid manifest digest")
        require(name not in sums, "duplicate manifest path")
        sums[name] = digest
    return sums


def main():
    started = time.monotonic()
    source_seal = verify_package()
    image = python_identity()
    allowed = os.sched_getaffinity(0)
    require(0 in allowed, "frozen CPU 0 is not available")
    os.sched_setaffinity(0, {0})
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (60, 61))
    resource.setrlimit(resource.RLIMIT_FSIZE, (64 << 20, 64 << 20))
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(240)
    ROOT.mkdir(mode=0o700, exist_ok=False)
    fsync_dir(ROOT.parent)
    save_new(ROOT / "STAGE_STARTED.json", {"kind": "bytes_only", "source_seal": source_seal, "python": image})
    files = []
    try:
        contract = read_json(HERE / "DOWNLOAD_CONTRACT.json")
        upstream = contract["upstream"]
        archive = ROOT / "downloads" / "upstream.tar.gz"
        actual, origin = fetch(upstream["archive_url"], archive, upstream["archive_max_bytes"])
        files.append({"path": str(archive.relative_to(ROOT)), **actual, "origin": origin})
        tree = read_json(HERE / "UPSTREAM_TREE.json")
        expected = {x["path"]: x for x in tree["files"]}
        prefix = "WeightCode-" + upstream["commit"]
        source_root = ROOT / "upstream"
        source_root.mkdir()
        seen = set()
        with tarfile.open(archive, mode="r|gz") as source:
            for member in source:
                name = member.name.rstrip("/")
                if name == prefix:
                    require(member.isdir(), "archive root is not directory")
                    continue
                require(name.startswith(prefix + "/"), "wrong archive namespace")
                rel = name[len(prefix) + 1:]
                relative(rel)
                if member.isdir():
                    require(any(x.startswith(rel + "/") for x in expected), "unexpected archive directory")
                    continue
                require(member.isreg() and rel in expected and rel not in seen, "unexpected archive member")
                item = expected[rel]
                require(member.size == item["bytes"], "source member size mismatch")
                stream = source.extractfile(member)
                require(stream is not None, "source member missing body")
                raw = stream.read(member.size + 1)
                require(len(raw) == item["bytes"], "short source member")
                require(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
                        == item["git_blob"], "source Git object mismatch")
                write_new(source_root / rel, raw, int(item["mode"][-3:], 8))
                seen.add(rel)
        require(seen == set(expected), "source archive incomplete")
        source_identity = verify_checkout(source_root)
        hf = contract["huggingface"]
        mirror = Path(hf["existing_readonly_root"])
        hfroot = ROOT / "paper_out" / "downloads" / "hf"
        manifest = hf["manifest"]
        dest = hfroot / manifest["path"]
        actual, origin = fetch(manifest["url"], dest, 8 << 20, manifest["sha256"], manifest["actual_bytes"],
                               mirror / manifest["path"])
        files.append({"path": str(dest.relative_to(ROOT)), **actual, "origin": origin})
        sums = parse_sums(read_bytes(dest, 8 << 20))
        chosen = {}
        for prefix in hf["selection_prefixes"]:
            hits = {name: digest for name, digest in sums.items() if name == prefix or name.startswith(prefix)}
            require(hits, "fixed author prefix has no entries")
            chosen.update(hits)
        require(len(chosen) <= 64, "selected HF file count exceeds frozen cap")
        audited = {x["path"]: x for x in hf["reviewed_files"]}
        require(set(audited) <= set(chosen), "audited original absent from author manifest")
        for name, item in audited.items():
            require(chosen[name] == item["sha256"], "manifest disagrees with reviewed original")
        hf_bytes = 0
        for name, digest in sorted(chosen.items()):
            relative(name)
            item = audited.get(name)
            dest = hfroot / name
            actual, origin = fetch(hf["base_url"] + urllib.parse.quote(name, safe="/"), dest, 32 << 20,
                                   digest, item["bytes"] if item else None, mirror / name)
            hf_bytes += actual["bytes"]
            require(hf_bytes <= 64 << 20, "selected HF total exceeds frozen cap")
            files.append({"path": str(dest.relative_to(ROOT)), **actual, "origin": origin})
        for item in contract["scan"]["files"]:
            dest = ROOT / "paper_out" / "downloads" / "scan" / relative(item["path"])
            actual, origin = fetch(item["url"], dest, item["bytes"], item["sha256"], item["bytes"])
            files.append({"path": str(dest.relative_to(ROOT)), **actual, "origin": origin})
        wheel = contract["numpy_wheel"]
        dest = ROOT / "wheels" / wheel["filename"]
        actual, origin = fetch(wheel["url"], dest, wheel["bytes"], wheel["sha256"], wheel["bytes"])
        files.append({"path": str(dest.relative_to(ROOT)), **actual, "origin": origin})
        uv = contract["uv_bootstrap"]
        uvarchive = ROOT / "downloads" / uv["filename"]
        actual, origin = fetch(uv["url"], uvarchive, uv["bytes"], uv["sha256"], uv["bytes"])
        files.append({"path": str(uvarchive.relative_to(ROOT)), **actual, "origin": origin})
        uv_seen, uv_total = set(), 0
        uv_prefix = "uv-x86_64-unknown-linux-gnu/"
        with tarfile.open(uvarchive, mode="r|gz") as packed:
            for member in packed:
                name = member.name.rstrip("/")
                if name == uv_prefix.rstrip("/"):
                    require(member.isdir(), "uv root is not directory")
                    continue
                require(name.startswith(uv_prefix), "uv archive namespace differs")
                name = name[len(uv_prefix):]
                require(member.isreg() and name in {"uv", "uvx", "LICENSE-APACHE", "LICENSE-MIT"}
                        and name not in uv_seen, "unexpected uv archive member")
                require(0 <= member.size <= 64 << 20, "uv member size exceeds cap")
                uv_total += member.size
                require(uv_total <= 128 << 20, "uv expanded total exceeds cap")
                body = packed.extractfile(member)
                require(body is not None, "uv member body missing")
                dest = ROOT / "tools" / "uv" / name
                raw = body.read(member.size + 1)
                require(len(raw) == member.size, "uv body length differs")
                write_new(dest, raw, 0o700 if name in {"uv", "uvx"} else 0o600)
                files.append({"path": str(dest.relative_to(ROOT)), **pin(dest, 64 << 20),
                              "origin": {"kind": "pinned_official_uv_archive", "archive_sha256": uv["sha256"]}})
                uv_seen.add(name)
        require({"uv", "uvx"} <= uv_seen, "uv executables absent")
        receipt = {"status": "STAGED_BYTES_ONLY", "files": files, "source": source_identity,
                   "source_seal": source_seal, "python": image, "hf_selected_files": len(chosen),
                   "hf_selected_bytes": hf_bytes, "elapsed_seconds": time.monotonic() - started,
                   "imports_numpy": 0, "npz_decodes": 0, "program_calls": 0, "forward_calls": 0,
                   "retries": 0, "shared_environment_modified": False}
        save_new(ROOT / "ASSET_RECEIPT.json", receipt)
        print("STAGED_BYTES_ONLY", flush=True)
        return 0
    except BaseException as error:
        save_new(ROOT / "STAGE_FAILURE.json", {"type": type(error).__name__, "message": str(error)[:4000],
                   "elapsed_seconds": time.monotonic() - started, "completed_files": files,
                   "partial_files_retained": True, "scientific_calls": 0})
        raise
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    raise SystemExit(main())
