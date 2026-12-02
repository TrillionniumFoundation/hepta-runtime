# Copyright (c) Trillionnium Foundation. Licensed under the Apache License, Version 2.0.
"""Read two already completed public CI artifacts; never compile or rerun them."""
import hashlib
import io
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

REPO = "TrillionniumFoundation/hepta-runtime"
HEAD = "b2e269ac9f98a5cd4651e94275ff83b5df206fc5"
RUN = 46466311974
ARTIFACTS = (
    (15401031713, 162787, "41f7fccf1f8e746d09768cd93b61ea6087002d2b93e09028d56b2fce45872fc3"),
    (15400757520, 162818, "4e433be352dca10610660168c12b8e6189439c184cb0a731c872fdcab35aaafc"),
)
CAP = 4 << 20

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def api(path):
    request = urllib.request.Request("https://api.github.com/repos/" + REPO + path,
        headers={"Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
                 "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
    return urllib.request.build_opener(NoRedirect).open(request, timeout=30)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def read_one(identity):
    artifact, size, sha = identity
    with api("/actions/artifacts/" + str(artifact)) as response:
        meta = json.loads(response.read(CAP + 1))
    assert meta["workflow_run"]["id"] == RUN and meta["workflow_run"]["head_sha"] == HEAD
    assert meta["size_in_bytes"] == size and meta["digest"] == "sha256:" + sha
    try:
        with api("/actions/artifacts/" + str(artifact) + "/zip"):
            raise RuntimeError("expected official archive redirect")
    except urllib.error.HTTPError as redirect:
        assert redirect.code == 302
        location = redirect.headers["Location"]
    target = urllib.parse.urlsplit(location)
    assert target.scheme == "https" and target.hostname and target.username is None
    assert target.hostname.endswith((".blob.core.windows.net", ".actions.githubusercontent.com"))
    # The storage request has no API Authorization header.
    with urllib.request.urlopen(urllib.request.Request(location), timeout=30) as response:
        raw = response.read(size + 1)
    assert len(raw) == size and digest(raw) == sha
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        assert len(infos) == 10 and len({x.filename for x in infos}) == 10
        assert sum(x.file_size for x in infos) <= CAP and archive.testzip() is None
        assert all("/" not in x.filename and not x.is_dir() and x.file_size <= CAP for x in infos)
        members = {x.filename: archive.read(x) for x in infos}
    assert members["source-commit.txt"].decode().strip() == HEAD
    return {
        "artifact_id": artifact, "archive_bytes": size, "archive_sha256": sha,
        "whole_archive_and_all_members_verified": True,
        "members": {n: {"bytes": len(v), "sha256": digest(v)} for n, v in members.items()},
        "original_error": members["metadata.stderr"].decode(),
        "repair_diagnostic": members["lock-repair.stderr"].decode(),
        "rustc": members["rustc.txt"].decode(), "cargo": members["cargo.txt"].decode(),
    }, members["proposed-Cargo.lock"], members["retained-input-Cargo.lock"]

cpu, wall = time.process_time(), time.monotonic()
record = {"schema": "hepta-public-existing-lifecycle-artifact-readback-v1",
          "source": HEAD, "original_run": RUN, "complete": False,
          "builds": 0, "tests": 0, "model_calls": 0, "records": []}
try:
    first, proposed, original = read_one(ARTIFACTS[0])
    record["records"].append(first)
    second, proposed_two, original_two = read_one(ARTIFACTS[1])
    record["records"].append(second)
    assert proposed == proposed_two and original == original_two
    record.update(complete=True, proposals_identical=True,
                  proposed_lock_sha256=digest(proposed), original_lock_sha256=digest(original),
                  proposed_lock=proposed.decode(), original_lock=original.decode())
finally:
    record["reader_cpu_seconds"] = time.process_time() - cpu
    record["reader_wall_seconds"] = time.monotonic() - wall
    print("LIFECYCLE_ARTIFACT_READBACK=" + json.dumps(record, separators=(",", ":")), flush=True)
