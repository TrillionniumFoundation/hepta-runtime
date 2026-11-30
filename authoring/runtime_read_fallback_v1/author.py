"""Restore settled file selection mappings with their original read future.

The complete predecessor mechanical products come from the unchanged v1
author. The installed subject supplies no bytes to the forward transform.
Both edited files have an exact complete byte inverse.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path, PurePosixPath
import stat

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DELTA_BYTES = 7741
DELTA_SHA256 = "088c29bec51f6917c89f186a97c005258f3c2d4c85f9153bc642aecd2eecd663"
SSH = "scripts/runtime_mcp_task_ssh.S"
PIPELINE = "authoring/public_filebytes_combined_v1/rebuild_all.py"
PREDECESSOR = "authoring/runtime_filebytes_mechanical_v1/"


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            "mode": "100644"}


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def physical(path):
    path = path.absolute()
    require(path.resolve(strict=True) == path, "redirected author input: " + str(path))
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o644
            and before.st_nlink == 1, "nonphysical or wrong-mode author input: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fingerprint = lambda item: (item.st_dev, item.st_ino, item.st_mode, item.st_nlink,
                                item.st_size, item.st_mtime_ns, item.st_ctime_ns)
    require(fingerprint(before) == fingerprint(after) and len(raw) == after.st_size,
            "author input changed while reading: " + str(path))
    return raw


def transform(original, row):
    require(identity(original) == row["input"], "complete repair preimage differs: " + row["path"])
    text = original.decode("utf-8")
    for edit in row["edits"]:
        require(identity(text.encode()) == edit["before_identity"], "repair edit preimage differs")
        before, after, offset = edit["before"], edit["after"], edit["offset"]
        require(before and text.count(before) == 1 and text.index(before) == offset,
                "repair edit occurrence or offset differs")
        text = text[:offset] + after + text[offset + len(before):]
        require(identity(text.encode()) == edit["after_identity"], "repair edit postimage differs")
    generated = text.encode()
    require(identity(generated) == row["output"], "complete repair output differs")
    for edit in reversed(row["edits"]):
        require(identity(text.encode()) == edit["after_identity"], "repair inverse postimage differs")
        offset = edit["offset"]
        require(text[offset:offset + len(edit["after"])] == edit["after"], "repair inverse slice differs")
        text = text[:offset] + edit["before"] + text[offset + len(edit["after"]):]
        require(identity(text.encode()) == edit["before_identity"], "repair inverse preimage differs")
    require(text.encode() == original, "complete repair inverse bytes differ")
    if row["path"].endswith(".py"):
        ast.parse(generated, filename=row["path"])
        require(ast.dump(ast.parse(text), include_attributes=True)
                == ast.dump(ast.parse(original), include_attributes=True), "complete pipeline inverse AST differs")
    return generated


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mechanical", type=Path, required=True)
    parser.add_argument("--source", type=Path, help="Optional installed comparison subject")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    mechanical = args.mechanical.absolute()
    require(mechanical.resolve(strict=True) == mechanical and mechanical.is_dir(),
            "complete physical predecessor directory required")
    source = args.source.absolute() if args.source is not None else None
    if source is not None:
        require(source.resolve(strict=True) == source and source.is_dir(), "physical comparison subject required")
    output = args.output.absolute()
    require(not output.exists() and not output.is_symlink(), "repair output already exists")
    require(output.parent.resolve(strict=True) == output.parent, "repair output parent is redirected")
    require(not output.is_relative_to(mechanical) and not output.is_relative_to(ROOT)
            and (source is None or not output.is_relative_to(source)), "repair output overlaps an input tree")
    watched = {}

    def take(path):
        path = path.absolute()
        raw = physical(path)
        if path in watched:
            require(watched[path] == raw, "author input changed between reads")
        watched[path] = raw
        return raw

    delta_raw = take(HERE / "DELTA.json")
    require(len(delta_raw) == DELTA_BYTES and hashlib.sha256(delta_raw).hexdigest() == DELTA_SHA256,
            "complete repair delta identity differs")
    delta = json.loads(delta_raw)
    require(delta["schema"] == "hepta.runtime.read-fallback-restore-author.v1"
            and [row["path"] for row in delta["products"]] == [SSH, PIPELINE]
            and [len(row["edits"]) for row in delta["products"]] == [3, 2], "repair product inventory differs")
    own_author = take(HERE / "author.py")
    old_author = take(ROOT / (PREDECESSOR + "author.py"))
    old_delta_raw = take(ROOT / (PREDECESSOR + "delta.json"))
    require(identity(old_author) == delta["mechanical_predecessor"]["author"]
            and identity(old_delta_raw) == delta["mechanical_predecessor"]["delta"],
            "unchanged original mechanical author identity differs")
    old_delta = json.loads(old_delta_raw)
    receipt_raw = take(mechanical / "MECHANICAL_REPRODUCTION.json")
    receipt = json.loads(receipt_raw)
    require(receipt["schema"] == "hepta.runtime.filebytes-mechanical-reproduction.v1"
            and receipt["status"] == "PASS" and receipt["complete_inverse_bytes_equal"] is True
            and receipt["comparison_subject_used_as_generation_input"] is False
            and receipt["inputs"] == old_delta["inputs"] and receipt["outputs"] == old_delta["outputs"],
            "complete original mechanical reproduction differs")
    require(receipt["author"] == {key: identity(old_author)[key] for key in ("bytes", "sha256")}
            and receipt["delta"] == {key: identity(old_delta_raw)[key] for key in ("bytes", "sha256")},
            "original mechanical receipt author or delta differs")
    require(len(old_delta["outputs"]) == 12 and len({row["path"] for row in old_delta["outputs"]}) == 12,
            "complete mechanical output domain differs")
    originals = {}
    for row in old_delta["outputs"]:
        name = row["path"]
        relative = PurePosixPath(name)
        require(name.startswith("scripts/") and name.endswith(".S") and not relative.is_absolute()
                and ".." not in relative.parts and str(relative) == name, "noncanonical predecessor path")
        raw = take(mechanical / name)
        require(identity(raw) == {key: row[key] for key in ("bytes", "sha256", "git_blob", "mode")},
                "complete mechanical predecessor differs: " + name)
        originals[name] = raw
    originals[PIPELINE] = take(HERE / "original_rebuild_all.py")
    generated = {row["path"]: transform(originals[row["path"]], row) for row in delta["products"]}
    if source is not None:
        for name, raw in generated.items():
            require(take(source / name) == raw, "installed repair product differs: " + name)
    require(all(physical(path) == raw for path, raw in watched.items()), "repair source bookend differs")
    output.mkdir(mode=0o755)
    for name, raw in generated.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(raw)
        path.chmod(0o644)
    require(all(physical(path) == raw for path, raw in watched.items()), "repair source changed at publication")
    report = {"schema": "hepta.runtime.read-fallback-restore-reproduction.v1", "status": "PASS",
              "author": identity(own_author), "delta": identity(delta_raw),
              "mechanical_predecessor_receipt": identity(receipt_raw), "complete_mechanical_predecessor_files": 12,
              "products": {name: identity(raw) for name, raw in generated.items()},
              "complete_original_byte_inverse": True, "complete_pipeline_inverse_ast": True,
              "original_mechanical_author_and_delta_unchanged": True, "source_bookends_equal": True,
              "installed_subject_compared": source is not None,
              "installed_subject_used_as_generation_input": False,
              "original_business_bodies_changed": False, "original_deadlines_changed": False,
              "native_executed": False, "whole_runtime_qualified": False}
    receipt_path = output / "READ_FALLBACK_REPRODUCTION.json"
    with receipt_path.open("xb") as stream:
        stream.write(encode(report))
    receipt_path.chmod(0o644)
    print(json.dumps({"status": "PASS", "products": len(generated), "predecessor_files": 12,
                      "complete_original_byte_inverse": True, "receipt": str(receipt_path)}))


if __name__ == "__main__":
    main()
