#!/usr/bin/env python3
"""Extract only the original seven roots for the current Worker component gate.

The selected source or sole-child distribution comes from the Runtime tuple admission. These historical
bytes are construction inputs, never reused cold or installation qualification.
No executable is selected from the current distribution or an arbitrary path.
"""
from __future__ import annotations

import argparse
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess


CARRIER = "10d5d035788cf61cad9db5cb83063d4d0e777fa7"
PARENT = "5622dafbcfa10ad0c6f99214994ee7dcf71523e0"
PARENT_TREE = "3987d656b5baf0138abe2ad8500f798a72bd45f5"
ROOTS = (
    ("hia-seed-assembly", 2253647, "671a968198e651e79e87a17a1ca3cf2fddcfaaf37572666479b9057ff670968c"),
    ("hia-seed-projector", 418284, "bded06c364aa15811da6f3d005b31e06342df6261705db636692d73f41e37369"),
    ("hia-seed-backend", 150975, "d7d02d3dcd889c18e95645857df2b36871319ed11734df2ab4d9a8f42a1b66fb"),
    ("hia-seed-filter-pack", 14373, "bd9f7c5d09a044737c549f860a581bb44e9d5e007fd9dd1ce15524cafff918f0"),
    ("hia-cold-qualification-driver", 515477, "a741e4a0bc27f7f5bd4820080913f80a999957e4fa51b49df1655c26977693de"),
    ("hia-independent-subprocess", 155730, "85d1e1a6b05351a4bc35ec210b69fa86d32ea7f63dfb629c477d93af606ee99b"),
    ("hia-cold-process-owner", 169691, "c1afe45376530e8a59b40164b85ee54a129d158fccf33fc45d0f7f91818d49c6"),
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def strict_json(raw):
    def unique(rows):
        result = {}
        for key, value in rows:
            require(key not in result, "duplicate JSON field: " + key)
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)


def git(source, *args):
    return subprocess.check_output(
        ["/usr/bin/git", "--no-replace-objects", "-C", str(source), *args],
        stderr=subprocess.PIPE, timeout=30)


def object_bytes(source, kind, identity):
    require(re.fullmatch("[0-9a-f]{40}", identity) is not None, "invalid Git object identity")
    raw = git(source, "cat-file", kind, identity)
    header = kind.encode("ascii") + b" " + str(len(raw)).encode("ascii") + b"\0"
    require(sha1(header + raw).hexdigest() == identity, "Git object bytes differ: " + identity)
    return raw


def source_identity(source):
    return {"commit": git(source, "rev-parse", "HEAD").decode("ascii").strip(),
            "tree": git(source, "rev-parse", "HEAD^{tree}").decode("ascii").strip(),
            "tracked_status": git(source, "status", "--porcelain=v1", "--untracked-files=no").decode()}


def write_new(path, raw, mode=0o400):
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(mode)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == mode
            and info.st_nlink == 1 and info.st_uid == os.getuid()
            and path.read_bytes() == raw, "new file custody differs: " + str(path))


def admit_component_source(source, admitted, source_role):
    require(admitted["schema"] == "hepta.runtime.common-native-tuple-admission.v1"
            and admitted["status"] == "ADMITTED"
            and admitted["selection"]["classification"] == "current_candidate",
            "the current Runtime source tuple must be admitted first")
    require(source_role in ("hepta_source", "bootstrap_distribution"),
            "unknown Worker construction source role")
    parent = admitted["selection"]["hepta_source"]
    expected = admitted["selection"][source_role]
    require(type(expected) is dict, "selected Worker construction source is absent")
    before = source_identity(source)
    require(before == {"commit": expected["commit"], "tree": expected["tree"],
                       "tracked_status": ""}, "selected Worker construction source identity differs")
    relation = None
    if source_role == "bootstrap_distribution":
        require(expected["commit"] != parent["commit"]
                and expected["parent"] == parent["commit"],
                "selected distribution must declare the current source as its sole parent")
        child_raw = object_bytes(source, "commit", expected["commit"])
        headers = child_raw.split(b"\n\n", 1)[0].splitlines()
        require(headers[0] == b"tree " + expected["tree"].encode("ascii")
                and [line[7:].decode("ascii") for line in headers if line.startswith(b"parent ")]
                == [parent["commit"]], "actual distribution tree or sole parent differs")
        parent_raw = object_bytes(source, "commit", parent["commit"])
        require(parent_raw.split(b"\n", 1)[0] == b"tree " + parent["tree"].encode("ascii"),
                "actual source parent tree differs")
        relation = {"distribution": expected, "source_parent": parent,
                    "distribution_commit_object": pin(child_raw),
                    "source_parent_commit_object": pin(parent_raw)}
    catalog_name = "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
    catalog = (source / catalog_name).read_bytes()
    require(catalog == git(source, "show", expected["commit"] + ":" + catalog_name)
            == git(source, "show", parent["commit"] + ":" + catalog_name)
            and sha256(catalog).hexdigest() == parent["catalog_sha256"]
            == admitted["runtime_catalog_sha256"], "current catalog bytes differ")
    return before, relation


def extract(source, selection, output, source_role="hepta_source"):
    source = Path(source).resolve(strict=True)
    selection = Path(selection).resolve(strict=True)
    output = Path(output).absolute()
    require(not output.exists() and not output.is_symlink(), "root output already exists")
    require(output.parent.resolve(strict=True) == output.parent,
            "root output parent must be a physical absolute directory")
    require(not output.is_relative_to(source) and not source.is_relative_to(output),
            "root output overlaps the selected source")
    selection_raw = selection.read_bytes()
    admitted = strict_json(selection_raw)
    before, relation = admit_component_source(source, admitted, source_role)

    commit = object_bytes(source, "commit", CARRIER)
    headers = commit.split(b"\n\n", 1)[0].splitlines()
    require([line[7:].decode("ascii") for line in headers if line.startswith(b"parent ")]
            == [PARENT], "original carrier parent differs")
    parent = object_bytes(source, "commit", PARENT)
    require(parent.split(b"\n", 1)[0] == b"tree " + PARENT_TREE.encode("ascii"),
            "original source tree differs")
    output.mkdir(mode=0o700)
    rows, custody = [], []
    for name, size, digest in ROOTS:
        member = "native/bootstrap/linux-x86_64/bin/" + name
        blob = git(source, "rev-parse", CARRIER + ":" + member).decode("ascii").strip()
        raw = object_bytes(source, "blob", blob)
        require(pin(raw) == {"bytes": size, "sha256": digest}, "original root differs: " + name)
        path = output / name
        write_new(path, raw, 0o500)
        rows.append({"name": name, "path": str(path), **pin(raw)})
        custody.append({"name": name, "member": member, "git_blob": blob, **pin(raw)})
    require(source_identity(source) == before and selection.read_bytes() == selection_raw,
            "source or tuple admission changed during root extraction")
    receipt = {"schema": "hepta.hia.native-cold-bootstrap-inputs.v1",
               "historical_qualification_reused": False, "bootstrap": rows}
    raw = (json.dumps(receipt, indent=2) + "\n").encode("utf-8")
    write_new(output / "original-roots.json", raw)
    record = {"schema": "hepta.runtime.worker-component-root-custody.v1",
              "component_only": True, "qualification_executed": False,
              "historical_qualification_reused": False, "source": before,
              "source_role": source_role, "distribution_relation": relation,
              "selection": pin(selection_raw), "carrier_commit": CARRIER,
              "carrier_commit_object": pin(commit), "original_parent": PARENT,
              "original_parent_tree": PARENT_TREE, "files": custody,
              "receipt": pin(raw)}
    write_new(output / "custody.json", (json.dumps(record, indent=2) + "\n").encode("utf-8"))
    print(json.dumps({"source": before, "original_root_count": len(rows), "receipt": pin(raw)}))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "selection", "output"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--source-role", default="hepta_source",
                        choices=("hepta_source", "bootstrap_distribution"))
    args = parser.parse_args()
    extract(args.source, args.selection, args.output, args.source_role)


if __name__ == "__main__":
    main()
