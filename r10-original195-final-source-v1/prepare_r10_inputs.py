"""Prepare an exact R10 source-control input from complete reviewed Git objects.

No tests or native code run here. The original source-control author remains
bounded by 300 / 60 / 3 seconds. Its changed constants describe complete new
source identities and cardinalities; its original guards and assertions stay.
"""
from pathlib import Path
import ast
import copy
import difflib
import hashlib
import json
import os
import stat
import sys
import time

HERE = Path(__file__).resolve().parent
FIELDS = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
          "st_size", "st_mtime_ns", "st_ctime_ns")
DERIVED = {
    ".github/scripts/hia_native_prepare.py",
    ".github/scripts/test_hia_native_prepare.py",
    ".github/scripts/test_hia_native_prepare_transport.py",
    ".github/scripts/hia_runtime_fusion_source_relation.json",
    ".github/scripts/hia_runtime_fusion_source_relation.pages/0000.json",
    ".github/scripts/hia_runtime_fusion_source_relation.pages/0001.json",
}
READ = {}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def oid(kind, raw):
    return hashlib.sha1(kind.encode() + b" " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": oid("blob", raw)}


def stamp(s):
    return {key: str(getattr(s, key)) for key in FIELDS}


def read(path):
    require(path.is_absolute() and path.resolve(strict=True) == path, "canonical input required")
    named = path.lstat()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        held = os.fstat(stream.fileno())
        require(stat.S_ISREG(held.st_mode) and held.st_nlink == 1
                and stamp(named) == stamp(held), "ordinary stable input required")
        raw = stream.read()
        require(len(raw) == held.st_size and stamp(os.fstat(stream.fileno())) == stamp(held),
                "held input changed")
    require(stamp(path.lstat()) == stamp(held), "named input changed")
    row = {"pin": pin(raw), "stamp": stamp(held)}
    require(str(path) not in READ or READ[str(path)] == row, "repeated input changed")
    READ[str(path)] = row
    return raw


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def put(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644), "wb") as stream:
        require(stream.write(raw) == len(raw), "short exclusive output")
        stream.flush()
        os.fsync(stream.fileno())
    require(path.read_bytes() == raw, "output readback differs")


def literal(raw, name):
    tree = ast.parse(raw)
    nodes = [n for n in tree.body if isinstance(n, ast.Assign)
             and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)
             and n.targets[0].id == name]
    require(len(nodes) == 1, "unique literal required: " + name)
    return ast.literal_eval(nodes[0].value)


def replace_once(text, old, new, edits):
    require(text.count(old) == 1, "exact author edit anchor differs: " + old[:100])
    edits.append({"before": old, "after": new})
    return text.replace(old, new, 1)


def main():
    start = time.monotonic_ns()
    spec_raw = read(HERE / "frozen-preparation-spec.json")
    spec = json.loads(spec_raw)
    require(spec["schema"] == "hepta.runtime.r10.frozen-source-preparation-spec.v1", "spec schema")
    require(spec["product_parent"] == "1159faf8602e7b34fe887af7f87222d88a332eb8",
            "reviewed R9 final parent required")
    baseline = HERE / "baseline"
    originals = {name: read(baseline / name) for name in (
        "git-metadata.json", "base-source-transport.json", "extra-source-transport.json",
        "complete-author-input.json", "generate_r9_final_source_relation.py",
        "materialize_source_snapshots.py", "run_original_195_v2.py", "bundle-manifest.json")}
    require(pin(originals["complete-author-input.json"])["git_blob"]
            == "7d2f84e72cb53a85a8dd2b93a71920ea7883eb05", "original complete author input")
    require(pin(originals["generate_r9_final_source_relation.py"])["git_blob"]
            == "d05dd606b1cee914304c9c01f911074dbf1ec391", "original complete author")
    old = json.loads(originals["complete-author-input.json"])
    metadata = json.loads(originals["git-metadata.json"])
    base = json.loads(originals["base-source-transport.json"])
    extra = json.loads(originals["extra-source-transport.json"])
    for sha, nodes in spec["trees"].items():
        if sha in metadata["trees"]:
            old_nodes = [{k: n[k] for k in ("path", "mode", "type", "sha")
                          if k in n} for n in metadata["trees"][sha]]
            new_nodes = [{k: n[k] for k in ("path", "mode", "type", "sha")
                          if k in n} for n in nodes]
            require(old_nodes == new_nodes, "duplicate complete tree differs")
        metadata["trees"][sha] = nodes
    for sha, raw in spec["raw_commits"].items():
        require(oid("commit", raw.encode()) == sha, "canonical commit bytes differ")
        require(sha not in metadata["raw_commits"] or metadata["raw_commits"][sha] == raw,
                "duplicate commit differs")
        metadata["raw_commits"][sha] = raw
    product_commit = spec["product_commit"]
    product_raw = metadata["raw_commits"][product_commit]
    require(product_raw.startswith("tree " + spec["product_tree"] + "\nparent " + spec["product_parent"] + "\n"),
            "product exact tree/sole parent differs")
    require(len([s for s in product_raw.split("\n\n", 1)[0].splitlines() if s.startswith("parent ")]) == 1,
            "product must have the one reviewed parent")
    for sha, nodes in metadata["trees"].items():
        ordered = sorted(nodes, key=lambda n: (n["path"] + ("/" if n["type"] == "tree" else "")).encode())
        raw = b"".join((n["mode"].lstrip("0") + " " + n["path"]).encode()
                       + b"\0" + bytes.fromhex(n["sha"]) for n in ordered)
        require(oid("tree", raw) == sha, "complete tree ID differs")
    def flatten(sha, prefix=""):
        result = {}
        for node in metadata["trees"][sha]:
            path = prefix + node["path"]
            if node["type"] == "tree":
                result.update(flatten(node["sha"], path + "/"))
            else:
                require(node["type"] == "blob", "non-blob source leaf")
                result[path] = {k: node[k] for k in ("sha", "mode", "size")}
        return result
    before_tree = flatten(old["product_tree"])
    current_tree = flatten(spec["product_tree"])
    native_tree = flatten("8b90da0e6331d50e43175bccceff96da5ce7f915")
    full_delta = [name for name in sorted(set(before_tree) | set(current_tree))
                  if before_tree.get(name) != current_tree.get(name)]
    require(set(full_delta) == set(spec["expected_changed_from_R9_functional"]),
            "whole functional/derived tree delta differs")
    functional_delta = sorted(set(full_delta) - DERIVED)
    require(all(name in current_tree for name in functional_delta), "source deletions not reviewed")
    overlays = sorted({row["path"] for row in old["overlay"]} | set(functional_delta))
    blobs = dict(base["blobs"])
    for sha, text in extra["blobs"].items():
        require(sha not in blobs or blobs[sha] == text, "baseline source blob conflict")
        blobs[sha] = text
    for item in spec["complete_source_files"]:
        raw = read(Path(item["source_path"])) if "source_path" in item else item["text"].encode()
        require(pin(raw) == item["pin"], "new complete source pin differs: " + item["path"])
        row = current_tree[item["path"]]
        require(row == {"sha": item["pin"]["git_blob"], "mode": "100644", "size": len(raw)},
                "new complete physical source differs from product Git")
        require(row["sha"] not in blobs or blobs[row["sha"]] == raw.decode(), "new source conflict")
        blobs[row["sha"]] = raw.decode()
    for sha, text in blobs.items():
        require(oid("blob", text.encode()) == sha, "source whole bytes differ")
    selected_paths = sorted({row["path"] for row in extra["product_selected"]} | set(functional_delta))
    extra["product_selected"] = [{"path": name, **current_tree[name]} for name in selected_paths]
    require(all(row["sha"] in blobs and row["mode"] == "100644"
                for row in extra["product_selected"]), "complete selected product blob missing")
    extra["blobs"] = {sha: text for sha, text in blobs.items() if sha not in base["blobs"]}
    new = copy.deepcopy(old)
    new["product_commit"] = product_commit
    new["product_tree"] = spec["product_tree"]
    new["product_parent"] = spec["product_parent"]
    new["overlay"] = [{"path": name, "git_blob": current_tree[name]["sha"]} for name in overlays]
    new["current_tuple"] = json.loads(blobs[current_tree[".github/hia-current-native-source-tuple.json"]["sha"]])
    require(new["current_tuple"] == spec["current_tuple"], "whole physical current tuple differs")
    comparisons = sorted({row["path"] for row in old["native_comparison"]} | set(functional_delta))
    new["native_comparison"] = []
    for name in comparisons:
        current, native = current_tree[name], native_tree.get(name)
        require(current["mode"] == "100644" and current != native, "relation must describe actual changed source")
        if name not in {row["path"] for row in old["native_comparison"]}:
            require(native is None, "new original native preimage requires an explicit separate review")
        def compare_pin(row):
            return {"bytes": row["size"], "git_blob": row["sha"], "mode": row["mode"]}
        new["native_comparison"].append({
            "path": name, **compare_pin(current),
            "native": compare_pin(native) if native else None,
            "status": "modified" if native else "added"})
    base_selected = {row["path"]: row for row in base["selected_paths"] + extra["base_extra"]}
    reader_raw = blobs[base_selected[".github/scripts/hia_native_prepare.py"]["sha"]]
    root_files, directories = literal(reader_raw, "ROOT_FILES"), literal(reader_raw, "DIRECTORIES")
    docs = set(literal(reader_raw, "FUSION_DOCS"))
    selected = [name for name in comparisons if name in root_files or name.split("/", 1)[0] in directories]
    excluded = sorted(set(comparisons) - set(selected))
    require(set(excluded) == docs and len(excluded) == 8, "unchanged original documentation exclusion differs")
    old_overlay = {row["path"] for row in old["overlay"]}
    old_compare = {row["path"]: row for row in old["native_comparison"]}
    newly_changed_old_rows = [name for name in functional_delta if name in old_compare and name not in old_overlay]
    expected = dict(old["expected"], paths=len(comparisons), selected=len(selected),
                    deleted=sum(native_tree.get(name) is None for name in selected),
                    unchanged=old["expected"]["unchanged"] - len(newly_changed_old_rows),
                    source_files=len(set(new["base_names"]) | set(overlays)))
    require(expected == spec["expected_counts"], "reviewed complete cardinalities differ")
    new["expected"] = expected
    author = originals["generate_r9_final_source_relation.py"].decode()
    input_node = next(n for n in ast.parse(author).body if isinstance(n, ast.Assign)
                      and any(isinstance(t, ast.Name) and t.id == "INPUT" for t in n.targets))
    lines = author.splitlines(keepends=True)
    author_prefix = "".join(lines[:input_node.lineno - 1]) + "INPUT = " + repr(new) + "\n"
    author = "".join(lines[input_node.end_lineno:])
    edits = []
    pairs = [
        ("len(overlay_names) == 32", "len(overlay_names) == " + str(len(overlays))),
        ("len(rows) == 141 and len(selected) == 133 and len(deleted) == 63",
         f'len(rows) == {expected["paths"]} and len(selected) == {expected["selected"]} and len(deleted) == {expected["deleted"]}'),
        ("len(unchanged) == 109", "len(unchanged) == " + str(expected["unchanged"])),
        ('"all 141 changed paths"', f'"all {expected["paths"]} changed paths"'),
        ('"all 133 selected paths"', f'"all {expected["selected"]} selected paths"'),
        ('"len(files) == 141 and len(selected) == 133"', f'"len(files) == {expected["paths"]} and len(selected) == {expected["selected"]}"'),
        ('"complete-fusion-141"', f'"complete-fusion-{expected["paths"]}"'),
        ('"original-domain-fusion-133"', f'"original-domain-fusion-{expected["selected"]}"'),
        ('"test_complete_141_inverse"', f'"test_complete_{expected["paths"]}_inverse"'),
        ('"test_original_133_domain"', f'"test_original_{expected["selected"]}_domain"'),
        ('"len(inverse), 133"', f'"len(inverse), {expected["selected"]}"'),
        ("'receipt[\"observed_member_count\"], 141'", f'\'receipt["observed_member_count"], {expected["paths"]}\''),
        ("'receipt[\"observed_member_count\"], 133'", f'\'receipt["observed_member_count"], {expected["selected"]}\''),
        ('"sum(value is None for value in inverse.values()), 63"', f'"sum(value is None for value in inverse.values()), {expected["deleted"]}"'),
        ('"len(before) - 63"', f'"len(before) - {expected["deleted"]}"'),
        ("len(full_before) == 160", "len(full_before) == " + str(expected["source_files"])),
        ("full_paths=141, original_domain_paths=133", f'full_paths={expected["paths"]}, original_domain_paths={expected["selected"]}'),
    ]
    # Two target labels occur once in reader_changes and once in test_changes.
    for before, after in pairs:
        count = author.count(before)
        require(count == (2 if before in ('"complete-fusion-141"', '"original-domain-fusion-133"') else 1),
                "exact count-only author anchor differs: " + before)
        if before != after:
            edits.append({"before": before, "after": after, "count": count})
            author = author.replace(before, after)
    author = author_prefix + author
    materializer = originals["materialize_source_snapshots.py"].decode()
    materializer = replace_once(materializer, old["product_commit"], product_commit, [])
    materializer = replace_once(materializer, old["product_tree"], spec["product_tree"], [])
    controller = originals["run_original_195_v2.py"].decode()
    controller_edits = []
    for before, after in (
        (old["product_commit"], product_commit), (old["product_tree"], spec["product_tree"]),
        (old["current_tuple"]["hepta_source"], new["current_tuple"]["hepta_source"]),
        (old["current_tuple"]["hepta_distribution"], new["current_tuple"]["hepta_distribution"]),
        ("len(sources['product'])==161", "len(sources['product'])==" + str(len(selected_paths))),
        ("all_311_source_whole_bytes_and_nine_stamps_unchanged",
         "all_" + str(150 + len(selected_paths)) + "_source_whole_bytes_and_nine_stamps_unchanged"),
    ):
        if before != after:
            controller = replace_once(controller, before, after, controller_edits)
    output = HERE / "bundle"
    require(not output.exists(), "fresh bundle required")
    output.mkdir(mode=0o700)
    outputs = {
        "git-metadata.json": encoded(metadata),
        "base-source-transport.json": originals["base-source-transport.json"],
        "extra-source-transport.json": encoded(extra),
        "complete-author-input.json": encoded(new),
        "generate_r9_final_source_relation.py": author.encode(),
        "materialize_source_snapshots.py": materializer.encode(),
        "run_original_195_v2.py": controller.encode(),
    }
    for name, raw in outputs.items():
        put(output / name, raw)
    put(output / "bundle-manifest.json", encoded({name: pin(raw) for name, raw in outputs.items()}))
    for path, before in list(READ.items()):
        read(Path(path))
        require(READ[path] == before, "original input changed")
    report = {
        "schema": "hepta.runtime.r10.complete-source-preparation.v1",
        "status": "PREPARED_NOT_EXECUTED", "tests_or_native_executed": False,
        "product_commit": product_commit, "product_tree": spec["product_tree"],
        "product_parent": spec["product_parent"], "whole_product_leaves": len(current_tree),
        "whole_functional_delta": functional_delta, "complete_tree_delta": full_delta,
        "expected_counts": expected, "overlay_paths": overlays,
        "source_inputs": READ, "all_input_nine_fields_unchanged": True,
        "new_outputs": {name: pin(raw) for name, raw in outputs.items()},
        "original_author_count_and_identity_edits": edits,
        "original_controller_identity_and_count_edits": controller_edits,
        "original_195_methods_or_assertions_removed": False,
        "original_budgets": {"all": 300, "module": 60, "cleanup": 3, "controller_wait": 303},
        "elapsed_ns": str(time.monotonic_ns() - start)}
    put(HERE / "preparation" / "complete-inputs.json", encoded(report))
    print(json.dumps({"status": report["status"], "report": pin(encoded(report)),
                      "expected": expected, "selected_product": len(selected_paths)}, sort_keys=True))


if __name__ == "__main__":
    main()

