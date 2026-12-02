# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read one exact completed Actions artifact; never compile or execute its sources."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

import control_support as C


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, newurl):
        return None


class Fetch:
    def __init__(self, root, token, deadline):
        self.root, self.token, self.deadline = Path(root), token, deadline
        self.calls = 0
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def check(self):
        C.require(time.monotonic() < self.deadline, "fixed transport admission wall cap")
        return max(0.1, min(20.0, self.deadline - time.monotonic()))

    def open(self, url, authorized):
        self.calls += 1
        C.require(self.calls <= 6, "fixed four metadata reads, one redirect and one body; no retry")
        headers = {"User-Agent": "hepta-public-cold-artifact-reader-v1", "Accept-Encoding": "identity"}
        if authorized:
            parsed = urllib.parse.urlsplit(url)
            C.require(parsed.scheme == "https" and parsed.netloc == "api.github.com",
                      "API credential cannot leave exact official API host")
            headers.update(Authorization="Bearer " + self.token,
                Accept="application/vnd.github+json", **{"X-GitHub-Api-Version": "2022-11-28"})
        request = urllib.request.Request(url, headers=headers)
        try:
            return self.opener.open(request, timeout=self.check())
        except urllib.error.HTTPError as error:
            return error

    def stream(self, response, path, cap):
        count, digest = 0, hashlib.sha256()
        with Path(path).open("xb") as output:
            try:
                while True:
                    self.check()
                    try:
                        chunk = response.read(min(1 << 20, cap + 1 - count))
                    except BaseException as error:
                        partial = getattr(error, "partial", b"")
                        if isinstance(partial, bytes):
                            output.write(partial[:cap + 1 - count])
                        raise
                    if not chunk:
                        break
                    output.write(chunk)
                    digest.update(chunk)
                    count += len(chunk)
                    C.require(count <= cap, "bounded complete HTTP body")
            finally:
                output.flush()
                os.fsync(output.fileno())
        return dict(bytes=count, sha256=digest.hexdigest())

    def metadata(self, name, url):
        C.save(self.root / (name + ".intent.json"), dict(url=url, retry=False))
        with self.open(url, True) as response:
            C.save(self.root / (name + ".http.json"), dict(status=response.status))
            self.stream(response, self.root / (name + ".json"), 1 << 20)
            C.require(response.status == 200, "official metadata HTTP refusal: " + name)
        return json.loads(C.read(self.root / (name + ".json"), cap=1 << 20))

    def artifact(self, url, expected, allowed_suffixes):
        C.save(self.root / "DOWNLOAD_INTENT.json", dict(api_url=url, expected=expected, retry=False))
        with self.open(url, True) as response:
            location = response.headers.get("Location", "")
            C.save(self.root / "REDIRECT.json", dict(status=response.status,
                location_sha256=C.digest(location.encode()), authorization_forwarded=False))
            C.require(response.status == 302, "one official artifact redirect required")
        parsed = urllib.parse.urlsplit(location)
        C.require(parsed.scheme == "https" and parsed.hostname
                  and parsed.port in (None, 443) and parsed.username is None and parsed.password is None
                  and any(parsed.hostname.endswith(suffix) for suffix in allowed_suffixes),
                  "unqualified artifact delivery host; no substitute route")
        path = self.root.parent / "ORIGINAL_BUILD_ARTIFACT.zip"
        with self.open(location, False) as response:
            C.save(self.root / "DOWNLOAD_HTTP.json", dict(status=response.status,
                content_length=response.headers.get("Content-Length"),
                host=parsed.hostname, signed_url_retained=False, authorization_forwarded=False))
            C.require(response.status == 200 and response.headers.get("Content-Encoding") in (None, "identity"),
                      "original artifact HTTP status/encoding")
            C.require(response.headers.get("Content-Length") == str(expected["bytes"]),
                      "original complete Content-Length")
            actual = self.stream(response, path, expected["bytes"])
        C.require(actual == expected, "original whole artifact bytes/SHA mismatch")
        C.save(self.root / "DOWNLOAD_COMPLETE.json", dict(archive=actual, source="original fixed artifact",
            current_transport_verified=True, original_science_repeated=False))
        return path


def admit(repo, plan, output, token):
    old = plan["original_build"]
    p = plan["execution"]
    api = "https://api.github.com/repos/" + p["repository"]
    directory = output / "transport"
    directory.mkdir(mode=0o700)
    fetch = Fetch(directory, token, time.monotonic() + plan["limits"]["transport_wall_seconds"])
    run = fetch.metadata("ORIGINAL_RUN", api + "/actions/runs/" + str(old["run_id"]))
    jobs = fetch.metadata("ORIGINAL_JOB", api + "/actions/jobs/" + str(old["job_id"]))
    listing = fetch.metadata("ORIGINAL_ARTIFACTS", api + "/actions/runs/" + str(old["run_id"]) + "/artifacts?per_page=100")
    current = fetch.metadata("CURRENT_RUN", api + "/actions/runs/" + os.environ["GITHUB_RUN_ID"])
    C.require(run["id"] == old["run_id"] and run["run_attempt"] == 1
              and run["head_sha"] == old["source_commit"] and run["status"] == "completed"
              and run["conclusion"] == "success" and run["repository"]["id"] == p["repository_id"],
              "original official run identity/terminal")
    C.require(jobs["id"] == old["job_id"] and jobs["run_id"] == old["run_id"]
              and jobs["name"] == "build" and jobs["status"] == "completed"
              and jobs["conclusion"] == "success", "original official job identity/terminal")
    C.require(listing["total_count"] == 1 and len(listing["artifacts"]) == 1, "exact one original artifact")
    artifact = listing["artifacts"][0]
    C.require(artifact["id"] == old["artifact_id"] and artifact["name"] == old["artifact_name"]
              and artifact["expired"] is False and artifact["size_in_bytes"] == old["archive"]["bytes"]
              and artifact["digest"] == "sha256:" + old["archive"]["sha256"], "original artifact identity")
    authority = artifact["workflow_run"]
    C.require(authority["id"] == old["run_id"] and authority["head_sha"] == old["source_commit"]
              and authority["repository_id"] == p["repository_id"]
              and authority["head_repository_id"] == p["repository_id"], "artifact belongs to original build")
    C.require(current["id"] == int(os.environ["GITHUB_RUN_ID"]) and current["run_attempt"] == 1
              and current["run_number"] == 1 and current["head_sha"] == os.environ["GITHUB_SHA"]
              and current["head_branch"] == p["branch"] and current["path"] == p["workflow"]
              and current["event"] == "push" and current["status"] == "in_progress"
              and current["repository"]["id"] == p["repository_id"]
              and current["head_repository"]["id"] == p["repository_id"], "new unique official control identity")
    prior = json.loads(C.read(repo / old["independent_readback"]["path"],
                             old["independent_readback"]["pin"], cap=65536))
    C.require(prior["complete"] is True and prior["archive"] == old["archive"]
              and prior["binary"] == old["elf"] and prior["build_result"] == old["members"]["BUILD_RESULT.json"]
              and prior["source_archive"] == old["members"]["source.tar.gz"]
              and prior["source_commit"] == old["source_commit"], "original independent whole-byte bridge")
    C.save(directory / "ORIGINAL_READBACK_BRIDGE.json", prior)
    archive_path = fetch.artifact(api + "/actions/artifacts/" + str(old["artifact_id"]) + "/zip",
                                  old["archive"], plan["delivery_host_suffixes"])
    pins, selected, total = {}, {}, 0
    with zipfile.ZipFile(archive_path) as archive:
        infos = archive.infolist()
        C.require(len(infos) <= plan["limits"]["original_archive_members"], "original member count cap")
        names = [i.filename for i in infos]
        C.require(len(names) == len(set(names)), "unique original ZIP names")
        for info in infos:
            name, path = info.filename, PurePosixPath(info.filename)
            C.require(name and not path.is_absolute() and ".." not in path.parts
                      and "\\" not in name and "\0" not in name, "safe original ZIP name")
            mode = info.external_attr >> 16
            C.require(stat.S_IFMT(mode) in (0, stat.S_IFREG, stat.S_IFDIR)
                      and not info.flag_bits & 1, "regular unencrypted original ZIP member")
            if info.is_dir():
                C.require(info.file_size == 0, "empty ZIP directory")
                continue
            total += info.file_size
            C.require(info.file_size <= 128 << 20 and total <= 256 << 20, "complete original expanded byte cap")
            digest, count, chunks = hashlib.sha256(), 0, []
            with archive.open(info) as stream:
                while True:
                    fetch.check()
                    chunk = stream.read(1 << 20)
                    if not chunk:
                        break
                    count += len(chunk)
                    digest.update(chunk)
                    if name in ("BUILD_RESULT.json", "ROOT_BINARY.json", "bin/hepta-runtime"):
                        chunks.append(chunk)
            C.require(count == info.file_size, "whole member including ZIP CRC")
            pins[name] = dict(bytes=count, sha256=digest.hexdigest())
            if chunks:
                selected[name] = b"".join(chunks)
        for name, pin in old["members"].items():
            C.require(pins.get(name) == pin, "original selected complete member: " + name)
    build, manifest = (json.loads(selected[n]) for n in ("BUILD_RESULT.json", "ROOT_BINARY.json"))
    C.require(build["complete"] is True and build["source_commit"] == old["source_commit"]
              and build["source_tree"] == old["source_tree"] and build["root_build_attempts"] == 1
              and build["root_executable_invocations"] == 0 and build["test_invocations"] == 0,
              "original complete build result required independently of binary manifest")
    C.require(build["artifacts"] == {n: v for n, v in pins.items() if n != "BUILD_RESULT.json"},
              "original BUILD_RESULT covers all actual members")
    C.require(build["sources_before"] == build["sources_after"], "original source stability")
    C.require(manifest["source_commit"] == old["source_commit"] and manifest["source_tree"] == old["source_tree"]
              and manifest["math_source_sha256"] == old["math_source_sha256"]
              and manifest["run_id"] == str(old["run_id"]) and manifest["run_attempt"] == "1"
              and manifest["source_archive"] == old["members"]["source.tar.gz"], "original root source manifest")
    body = selected["bin/hepta-runtime"]
    C.require(body[:6] == b"\x7fELF\x02\x01" and int.from_bytes(body[18:20], "little") == 62,
              "original x86_64 little-endian ELF")
    binary = output / "hepta-runtime"
    C.put(binary, body)
    os.chmod(binary, 0o755)
    C.read(binary, old["elf"], cap=32 << 20)
    for name in ("BUILD_RESULT.json", "ROOT_BINARY.json"):
        C.put(directory / name, selected[name])
    C.save(directory / "ARCHIVE_READBACK.json", dict(archive=old["archive"], members=pins,
        source_commit=old["source_commit"], source_tree=old["source_tree"],
        original_independent_readback=old["independent_readback"]["pin"],
        current_all_member_crc_size_sha=True, extracted_executable=old["elf"],
        original_runtime_invocations=0, original_qualification_runs=0, new_builds=0))
    return binary
