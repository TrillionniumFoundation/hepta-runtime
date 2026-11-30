"""Reproduce the joined mechanical sources from exact current/filebytes originals.

The optional --source tree is only a final byte-comparison subject. It never
supplies the source text being transformed. Original-domain admission remains
the caller's independent source-custody obligation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
DELTA_BYTES = 53845
DELTA_SHA256 = "4c21fd14fbbe7f27ea6a1dd5923fdaf617bd88601cedf8eda3f50b491b08e600"
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
ENC = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": SHA(raw),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            "mode": "100644"}


def relative(name):
    require(type(name) is str, "mechanical source path is not text")
    path = PurePosixPath(name)
    require(not path.is_absolute() and ".." not in path.parts and str(path) == name,
            "mechanical source path is not canonical")
    require(name.startswith("scripts/") and name.endswith(".S"), "mechanical source domain differs")
    return name


def physical(root, name):
    path = root / relative(name)
    require(path.resolve(strict=True) == path, "non-physical mechanical input: " + str(path))
    metadata = path.lstat()
    require(stat.S_ISREG(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) == 0o644,
            "mechanical input mode differs: " + str(path))
    return path.read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="Optional combined product tree, compared only after generation")
    parser.add_argument("--current-source", type=Path, required=True)
    parser.add_argument("--filebytes-source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    roots = {"current": args.current_source.resolve(strict=True),
             "filebytes": args.filebytes_source.resolve(strict=True)}
    subject = args.source.resolve(strict=True) if args.source is not None else None
    output = args.output.resolve()
    require(not output.exists(), "mechanical output already exists")
    require(all(not output.is_relative_to(root) for root in roots.values()),
            "mechanical output must be outside original input roots")
    if subject is not None:
        require(not output.is_relative_to(subject), "mechanical output must be outside comparison subject")
    raw_delta = (HERE / "delta.json").read_bytes()
    require(len(raw_delta) == DELTA_BYTES and SHA(raw_delta) == DELTA_SHA256,
            "mechanical delta identity differs")
    delta = json.loads(raw_delta)
    require(delta["schema"] == "hepta.runtime.filebytes-mechanical-author.v1", "mechanical delta schema differs")
    require(len(delta["inputs"]) == 13 and len(delta["seeds"]) == len(delta["outputs"]) == 12,
            "mechanical source inventory differs")
    require([len(stage["edits"]) for stage in delta["stages"]] == [69, 2, 1],
            "mechanical stage inventory differs")
    originals = {}
    for row in delta["inputs"]:
        require(row["origin"] in roots, "mechanical input origin differs")
        key = (row["origin"], relative(row["path"]))
        require(key not in originals, "duplicate mechanical original")
        raw = physical(roots[key[0]], key[1])
        require(identity(raw) == {name: row[name] for name in ("bytes", "sha256", "git_blob", "mode")},
                "exact mechanical original identity differs: " + ":".join(key))
        originals[key] = raw
    states = {}
    for row in delta["seeds"]:
        name = relative(row["path"])
        require(name not in states, "duplicate mechanical output seed")
        states[name] = originals[(row["origin"], name)].decode("utf-8")
    first = dict(states)

    # This retained classifier is imported from the independent filebytes
    # engine, not from either generated mechanical product.
    fragment = delta["retained_fragment"]
    original = originals[(fragment["origin"], fragment["path"])].decode("utf-8")
    require(original.count(fragment["begin"]) == original.count(fragment["end"]) == 1,
            "retained file-parameter classifier boundary differs")
    taken = fragment["begin"] + original.split(fragment["begin"], 1)[1].split(fragment["end"], 1)[0]
    for before, after in fragment["replacements"]:
        require(before in taken, "retained classifier rename anchor missing")
        taken = taken.replace(before, after)
    imported_edit = delta["stages"][fragment["stage"]]["edits"][fragment["edit"]]
    require(imported_edit["before"] == fragment["end"]
            and imported_edit["after"] == taken + fragment["end"],
            "retained file-parameter classifier import differs")

    edits, stages = [], []
    for stage in delta["stages"]:
        for edit in stage["edits"]:
            name = relative(edit["path"])
            text = states[name]
            require(SHA(text.encode()) == edit["before_source_sha256"], "mechanical edit preimage differs")
            before, after = edit["before"], edit["after"]
            require(before and text.count(before) == edit["count"], "mechanical edit occurrence count differs")
            locations = [match.start() for match in re.finditer(re.escape(before), text)]
            require([at + index * (len(after) - len(before)) for index, at in enumerate(locations)] == edit["after_positions"],
                    "mechanical edit position map differs")
            text = text.replace(before, after)
            require(SHA(text.encode()) == edit["after_source_sha256"], "mechanical edit postimage differs")
            states[name] = text
            edits.append(edit)
        stages.append({"name": stage["name"], "edits": len(stage["edits"]),
                       "output_sha256": {name: SHA(text.encode()) for name, text in sorted(states.items())}})

    inverse = dict(states)
    for edit in reversed(edits):
        name = edit["path"]
        text = inverse[name]
        require(SHA(text.encode()) == edit["after_source_sha256"], "mechanical inverse postimage differs")
        for at in reversed(edit["after_positions"]):
            require(text[at:at + len(edit["after"])] == edit["after"], "mechanical inverse slice differs")
            text = text[:at] + edit["before"] + text[at + len(edit["after"]):]
        require(SHA(text.encode()) == edit["before_source_sha256"], "mechanical inverse preimage differs")
        inverse[name] = text
    require(inverse == first, "complete mechanical original inverse differs")
    generated = {name: text.encode() for name, text in states.items()}
    require(set(generated) == {row["path"] for row in delta["outputs"]}, "mechanical final inventory differs")
    for row in delta["outputs"]:
        require(identity(generated[row["path"]]) == {name: row[name] for name in ("bytes", "sha256", "git_blob", "mode")},
                "mechanical final product identity differs: " + row["path"])

    # Read candidate bytes only now, after the complete forward and inverse
    # transformations and expected generated identities have succeeded.
    compared = {name: physical(subject, name) for name in generated} if subject is not None else {}
    if subject is not None:
        require(compared == generated, "combined mechanical subject differs from independent reproduction")
    require(all(physical(roots[origin], name) == raw for (origin, name), raw in originals.items()),
            "mechanical original changed during authoring")
    require((HERE / "delta.json").read_bytes() == raw_delta, "mechanical delta changed during authoring")
    output.mkdir(parents=True, exist_ok=False)
    for name, raw in generated.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(0o644)
    require(all(physical(roots[origin], name) == raw for (origin, name), raw in originals.items()),
            "mechanical original changed at publication")
    if subject is not None:
        require(all(physical(subject, name) == raw for name, raw in compared.items()),
                "mechanical comparison subject changed at publication")
    receipt = {"schema": "hepta.runtime.filebytes-mechanical-reproduction.v1", "status": "PASS",
               "author": {"bytes": Path(__file__).stat().st_size, "sha256": SHA(Path(__file__).read_bytes())},
               "delta": {"bytes": len(raw_delta), "sha256": SHA(raw_delta)},
               "source_roots": {name: str(path) for name, path in roots.items()},
               "predecessors": {"current": delta["current_commit"], "filebytes": delta["filebytes_commit"]},
               "inputs": delta["inputs"], "outputs": delta["outputs"], "stages": stages,
               "complete_inverse_bytes_equal": True, "retained_filebytes_classifier_import_exact": True,
               "comparison_subject": str(subject) if subject is not None else None,
               "comparison_subject_used_as_generation_input": False,
               "comparison_subject_equal": subject is not None,
               "whole_original_domain_admitted": False,
               "native_compiled": False, "native_executed": False, "complete_runtime_qualified": False}
    receipt_path = output / "MECHANICAL_REPRODUCTION.json"
    receipt_path.write_bytes(ENC(receipt))
    receipt_path.chmod(0o644)
    print(json.dumps({"status": "PASS", "original_inputs": len(originals), "outputs": len(generated),
                      "edits": len(edits), "source_compared": subject is not None,
                      "receipt": str(receipt_path), "bytes": receipt_path.stat().st_size,
                      "sha256": SHA(receipt_path.read_bytes())}))


if __name__ == "__main__":
    main()
