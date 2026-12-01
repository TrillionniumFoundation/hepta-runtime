"""Author the HIA-only configured-file route selection and retained gateway."""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
ENC = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
CANON = lambda value: json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
WORD = lambda value: int.from_bytes(value.encode("ascii"), "little")
RETAINED = {
    "native/filebytes_gateway_v3.hepta": (82974, "1a5bf48b48b303ef0980bda6248cbd39603619688baf1e4d7b2fa9add8dc79fa"),
    "native/filebytes_gateway_v3_composition.json": (5724, "e6b52c437756520663cfd700119e4b7ec01746bd0dd9ece67288c0ab33c2c77c"),
    "authoring/public_filebytes_v3/author.py": (5381, "bfb9886684da023cd5ede30974896bb0762554d5829713517f17d46809719dba"),
    "authoring/public_filebytes_v3/gateway.pseudo": (11031, "3a2314b7ce0b050534f53800bfebf9dc88dd623380ce7cd66e9e810d6e93fd35"),
    "authoring/public_publication_v1/source_support.py": (10613, "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT)
    parser.add_argument("--hepta", type=Path, required=True)
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    own = "authoring/public_filebytes_combined_v1/"
    names = [own + "author.py", own + "gateway.pseudo",
             "authoring/public_publication_v1/source_support.py",
             "authoring/public_filebytes_v3/author.py",
             "authoring/public_filebytes_v3/gateway.pseudo",
             "native/filebytes_gateway_v3.hepta",
             "native/filebytes_gateway_v3_composition.json"]

    def take(name):
        path = source / name
        if path.resolve(strict=True) != path or not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("non-physical source: " + name)
        return path.read_bytes()

    initial = {name: take(name) for name in names}
    for name, expected in RETAINED.items():
        if (len(initial[name]), SHA(initial[name])) != expected:
            raise ValueError("exact retained predecessor identity differs: " + name)
    original = initial["native/filebytes_gateway_v3.hepta"]
    prior = json.loads(initial["native/filebytes_gateway_v3_composition.json"])
    if SHA(original) != prior["source_sha256"] or len(original) != prior["source_bytes"]:
        raise ValueError("complete retained gateway source differs")
    for name in ("authoring/public_filebytes_v3/author.py",
                 "authoring/public_filebytes_v3/gateway.pseudo",
                 "authoring/public_publication_v1/source_support.py"):
        if prior["input_files"][name] != {"bytes": len(initial[name]), "sha256": SHA(initial[name])}:
            raise ValueError("retained gateway author identity differs: " + name)
    path = source / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("_combined_file_gateway_source_support", path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta)
    constants = dict(prior["constants"])
    constants.update(STATE_MAGIC=WORD("HFBGWS04"), INFO_REQUEST=WORD("HRDIQ002"),
                     READ_REQUEST=WORD("HRDRQ002"), SELECTION_RESULT=WORD("HRCFSL01"),
                     SELECTION_FALLBACK=WORD("HFBSEL01"))
    raw, aliases, proof = support.compile_delta(
        api, original, prior["aliases"], initial[own + "gateway.pseudo"].decode(),
        constants, "runtime_combined_configured_filebytes_gateway")
    before = api[3](original).as_dict()
    after = api[3](raw).as_dict()
    old_functions = {function["name"]: function for function in before["functions"]}
    new_functions = {function["name"]: function for function in after["functions"]}
    changed = {name: {"before_ast_sha256": SHA(CANON(function)),
                      "after_ast_sha256": SHA(CANON(new_functions[name]))}
               for name, function in old_functions.items() if function != new_functions[name]}
    restored = copy.deepcopy(after)
    restored["module"] = before["module"]
    restored["functions"] = [old_functions[function["name"]] if function["name"] in changed
                             else function for function in after["functions"]
                             if function["name"] in old_functions]
    if restored != before or api[4](restored).encode() != original:
        raise ValueError("retained complete gateway inverse differs")
    result = {
        "schema": "hepta.runtime.combined-configured-filebytes-gateway.v1",
        **proof, "aliases": aliases, "constants": constants,
        "source_bytes": len(raw), "source_sha256": SHA(raw),
        "input_files": {name: {"bytes": len(data), "sha256": SHA(data)} for name, data in initial.items()},
        "retained_gateway_source": {"bytes": len(original), "sha256": SHA(original)},
        "retained_predecessor_commit": "9ebe0f5281eb44559b3ec30b0bfdf184df71ef4d",
        "changed_original_functions": changed,
        "appended_functions": sorted(new_functions.keys() - old_functions.keys()),
        "original_gateway_inverse_ast_exact": True,
        "original_gateway_inverse_bytes_exact": True,
        "children": prior["children"],
        "configuration_root_operation": 9,
        "configuration_lookup_operation": 17,
        "configuration_file_entry_operation": 19,
        "configuration_selection_operation": 20,
        "selection_reply": {"bytes": 64, "code": 64, "magic": "HRCFSL01", "version": 1, "classes": [0, 1, 2, 3]},
        "fallback_marker": {"bytes": 32, "code": 32, "magic": "HFBSEL01", "classes": [0, 1, 2]},
        "request_frames": ["HFBGWQ01", "HRDIQ002", "HRDRQ002"],
        "request_capture": "complete owned frame, including JSON and caller; byte comparison on captured continuations",
        "selection_before_plan_or_async_effect": True,
        "transport_error_fallback": False,
        "native_compiled": False, "native_executed": False,
        "public_handler_qualified": False, "whole_runtime_qualified": False,
    }
    if any(take(name) != data for name, data in initial.items()):
        raise ValueError("actual author input changed")
    output = source / "native/filebytes_gateway_combined.hepta"
    metadata = source / "native/filebytes_gateway_combined_composition.json"
    for destination in (output, metadata):
        if destination.exists():
            raise FileExistsError(destination)
    output.write_bytes(raw)
    metadata.write_bytes(ENC(result))
    output.chmod(0o644)
    metadata.chmod(0o644)
    if any(take(name) != data for name, data in initial.items()):
        raise ValueError("actual author input changed at publication")
    print(json.dumps({"source": str(output), "bytes": len(raw), "sha256": SHA(raw),
                      "functions": result["functions"], "blocks": result["blocks"],
                      "operations": result["operations"], "retained_functions": len(result["retained_exact_functions"])}))


if __name__ == "__main__":
    main()
