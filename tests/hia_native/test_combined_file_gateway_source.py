"""Check complete predecessor identity, deterministic HIA authoring, and source inverse."""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
CANON = lambda value: json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
ENC = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source, compiler = args.source.resolve(strict=True), args.hepta.resolve(strict=True)
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    own = "authoring/public_filebytes_combined_v1/"
    raw_name = "native/filebytes_gateway_combined.hepta"
    metadata_name = "native/filebytes_gateway_combined_composition.json"
    metadata_raw = (source / metadata_name).read_bytes()
    metadata = json.loads(metadata_raw)
    names = [own + "author.py", own + "gateway.pseudo",
             "authoring/public_publication_v1/source_support.py",
             "authoring/public_filebytes_v3/author.py",
             "authoring/public_filebytes_v3/gateway.pseudo",
             "native/filebytes_gateway_v3.hepta",
             "native/filebytes_gateway_v3_composition.json"]
    assert set(metadata["input_files"]) == set(names)
    initial = {name: (source / name).read_bytes() for name in names + [raw_name, metadata_name]}
    for name in names:
        assert metadata["input_files"][name] == {"bytes": len(initial[name]), "sha256": SHA(initial[name])}
    assert metadata["source_sha256"] == SHA(initial[raw_name])
    assert metadata["source_bytes"] == len(initial[raw_name])
    assert metadata["retained_predecessor_commit"] == "9ebe0f5281eb44559b3ec30b0bfdf184df71ef4d"
    controls = []

    support_path = source / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("_combined_gateway_source_control_support", support_path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(compiler)
    before = api[3](initial["native/filebytes_gateway_v3.hepta"]).as_dict()
    after = api[3](initial[raw_name]).as_dict()
    prior = json.loads(initial["native/filebytes_gateway_v3_composition.json"])
    old_functions = {function["name"]: function for function in before["functions"]}
    new_functions = {function["name"]: function for function in after["functions"]}
    changed = {prior["aliases"][name] for name in ("entry", "valid_input", "after_params", "prepare")}
    assert changed == set(metadata["changed_original_functions"])
    assert set(metadata["retained_exact_functions"]) == old_functions.keys() - changed
    for name in old_functions:
        if name in changed:
            assert metadata["changed_original_functions"][name] == {
                "before_ast_sha256": SHA(CANON(old_functions[name])),
                "after_ast_sha256": SHA(CANON(new_functions[name]))}
        else:
            assert new_functions[name] == old_functions[name]
            assert metadata["retained_exact_functions"][name] == SHA(CANON(old_functions[name]))
    assert set(metadata["appended_functions"]) == new_functions.keys() - old_functions.keys()
    inverse = copy.deepcopy(after)
    inverse["module"] = before["module"]
    inverse["functions"] = [old_functions[function["name"]] if function["name"] in changed else function
                            for function in after["functions"] if function["name"] in old_functions]
    assert inverse == before and api[4](inverse).encode() == initial["native/filebytes_gateway_v3.hepta"]
    controls.append({"case": "independent-complete-ast-and-byte-inverse", "passed": True,
                     "retained": len(old_functions) - len(changed), "changed": len(changed),
                     "appended": len(new_functions) - len(old_functions)})

    with tempfile.TemporaryDirectory(prefix="combined-gateway-source-controls-", dir=output.parent) as temporary:
        temporary = Path(temporary)

        def clone(label):
            root = temporary / label
            for name in names:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(initial[name])
                path.chmod(0o644)
            return root

        def run(root):
            return subprocess.run([sys.executable, "-I", "-B", str(root / (own + "author.py")),
                                   "--source", str(root), "--hepta", str(compiler)], capture_output=True)

        admitted = clone("admitted")
        process = run(admitted)
        assert process.returncode == 0, process.stderr.decode()
        assert (admitted / raw_name).read_bytes() == initial[raw_name]
        assert (admitted / metadata_name).read_bytes() == metadata_raw
        controls.append({"case": "normal-author-deterministic-whole-bytes", "passed": True,
                         "stdout_sha256": SHA(process.stdout)})

        def refused(label, root, phrase):
            process = run(root)
            assert process.returncode != 0 and phrase.encode() in process.stderr
            assert not (root / raw_name).exists() and not (root / metadata_name).exists()
            controls.append({"case": label, "passed": True, "returncode": process.returncode,
                             "stderr_sha256": SHA(process.stderr)})

        retained = [name for name in names if not name.startswith(own)]
        for index, name in enumerate(retained):
            root = clone("tampered-" + str(index))
            (root / name).write_bytes(initial[name] + b"\n")
            refused("retained-identity-refusal:" + name, root, "exact retained predecessor identity differs")

        root = clone("paired-source-and-report")
        old_name = "native/filebytes_gateway_v3.hepta"
        changed_raw = initial[old_name].replace(b"runtime_configured_filebytes_gateway", b"runtime_forged_filebytes_gateway", 1)
        assert changed_raw != initial[old_name]
        (root / old_name).write_bytes(changed_raw)
        forged = copy.deepcopy(prior)
        forged.update(source_sha256=SHA(changed_raw), source_bytes=len(changed_raw))
        forged["source"] = {"bytes": len(changed_raw), "sha256": SHA(changed_raw)}
        (root / "native/filebytes_gateway_v3_composition.json").write_bytes(ENC(forged))
        refused("paired-producer-and-source-identity-refusal", root, "exact retained predecessor identity differs")

        root = clone("symlink-predecessor")
        destination = root / "native/predecessor-original.hepta"
        destination.write_bytes(initial[old_name])
        (root / old_name).unlink()
        (root / old_name).symlink_to(destination)
        refused("non-physical-predecessor-refusal", root, "non-physical source")

        root = clone("existing-output")
        previous = b"existing-output-is-not-overwritten\n"
        (root / raw_name).write_bytes(previous)
        process = run(root)
        assert process.returncode != 0 and b"FileExistsError" in process.stderr
        assert (root / raw_name).read_bytes() == previous and not (root / metadata_name).exists()
        controls.append({"case": "existing-output-refusal", "passed": True,
                         "stderr_sha256": SHA(process.stderr)})

    assert all((source / name).read_bytes() == raw for name, raw in initial.items())
    controls.append({"case": "all-original-and-current-inputs-unchanged", "passed": True})
    report = {"schema": "hia.runtime.combined-file-gateway.source-controls.v1", "status": "PASS",
              "controls": controls, "check_count": len(controls),
              "input_files": {name: {"bytes": len(raw), "sha256": SHA(raw)} for name, raw in initial.items()},
              "native_compiled": False, "native_executed": False, "complete_runtime_qualified": False}
    output.write_bytes(ENC(report))
    print(json.dumps({"status": "PASS", "checks": len(controls), "report": str(output),
                      "bytes": output.stat().st_size, "sha256": SHA(output.read_bytes())}))


if __name__ == "__main__":
    main()
