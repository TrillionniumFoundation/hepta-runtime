import argparse
import ast
from datetime import datetime, timezone
import gzip
import io
import json
import os
from pathlib import Path
import resource
import tokenize
from bindings import ANCHORS, IMAGES, ROOT, build_evidence, checked, pin, require, wire

def main(options):
    require(not (ROOT / "SOURCE_FREEZE.json").exists(), "ALREADY_FROZEN")
    configuration = {name: str(value.resolve()) for name, value in vars(options).items()}
    configuration.update(native=str(ROOT.parent), recovery=str(ROOT.parent / "recovery_v1"), affine=str(ROOT.parent / "affine159_v1"))
    dependencies = {
        "owner": (options.runtime / "revision2/owner/wsp_parameter_owner.py", "9e8001d43edfc295c1f8bcec65e4c6bfea86ed0d1c02d6eb552242e6fffa1dcf"),
        "patch_codec": (options.runtime / "revision2/owner/word_patch.py", "6e08bb380f9a80b3be473ba3c8069eb3b270394e5c1afef182f5de45cc82d62a"),
        "patch_HIA": (options.runtime / "revision2/owner/word_patch.hepta", "91605d01e9ecd2cadb718ebb8ad87711b1e9a790155bb531384329c222dc379f"),
        "parameter_contract": (options.runtime / "risk159_owner_v1/parameter_contract.py", "e6e088ff78ed62b54ffbceeeb91db3bf7774c1370d96bb2d406c32557b520a46"),
        "recovery": (ROOT.parent / "recovery_v1/recovery.py", "160b2dc8d50a1e4af224f8fcc8038e0bc6411eb9c2e5c8520fbd8abe3d97f416"),
        "durable_helper": (ROOT.parent / "recovery_v1/qualification_backend.py", "353c43bd13552d8c4d20c9a8347209c9e7397e5115dc81c8a6c70c365a41d075"),
        "quality_codec": (ROOT.parent / "exact_gate.py", "89b97370218f370e1d044780e0aa94d9f56fe02f502e0785b2d222e871f7d994"),
        "quality_HIA": (ROOT.parent / "exact_action.hia", "f2cd154032c3b67992a9e9dc4bf9546b60819634033d326e026670e76ed32784"),
        "affine_codec": (ROOT.parent / "affine159_v1/codec.py", "52a24c6a6ddfa180828cb6939232be5fbccbbce0179951f3775418d4f931ea09"),
        "affine_HIA": (ROOT.parent / "affine159_v1/affine159.hia", "fed59c13b8dc9c69266838769817d31957beb1b360e742c3fc1f12dbf8447048")}
    dependencies["explicit_ray_protocol"] = (ROOT.parent.parent / "ndu_ray_search/PROTOCOL.json", "050d8d4e5bf32ee4d23676152bc41211ec511b134dc993d0a195903aba6be552")
    configuration["dependencies"] = {name: dict(path=str(path.resolve()), **pin(checked(path, expected))) for name, (path, expected) in dependencies.items()}
    ray = json.loads(checked(options.ray_admission / "RESULT.private.json", "eb6daf33d9ca6ad8084f769d96be5b582d5408a60fe053e208a76ffcac176c4b"))
    affine = json.loads(checked(options.affine_admission / "RESULT.private.json", "dea77d760fe3780b91d0ee1ca6cd0e7cbf74c44751b10fce3e6df2c5b11bae0c"))
    configuration["adoptions"] = {"patch": ray["adoptions"]["word-patch"]["adopted"], "quality": affine["adoption"], "affine": affine["adoption"]}
    for name, adoption in configuration["adoptions"].items():
        require(adoption["active_artifact"]["sha256"] == IMAGES[name] and adoption["current"]["generation"] == "1", "FORMAL_ADMISSION_PIN")
    evidence = build_evidence(configuration)
    source_lines = 0
    for path in sorted(ROOT.glob("*.py")):
        source = path.read_text()
        tree = ast.parse(source)
        require(not any(isinstance(node, ast.Name) and len(node.id) == 1 or isinstance(node, ast.arg) and len(node.arg) == 1 for node in ast.walk(tree)), "DESCRIPTIVE_VARIABLES")
        require(not any(token.type == tokenize.COMMENT for token in tokenize.generate_tokens(io.StringIO(source).readline)), "NO_NEW_COMMENTS")
        source_lines += len(source.splitlines())
    for name, body in (("LOCAL_INPUTS.private.json", configuration), ("EVIDENCE.private.json", evidence)):
        with (ROOT / name).open("xb") as stream:
            stream.write(wire(body) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
    names = [path.name for path in ROOT.glob("*.py")] + ["CONTRACT.json", "REVISION.json", "LOCAL_INPUTS.private.json", "EVIDENCE.private.json"]
    record = dict(schema="confirmed-owner-source-freeze.v3", frozen_at=datetime.now(timezone.utc).isoformat(), before_qualification=True, files={name: pin((ROOT / name).read_bytes()) for name in sorted(names)}, dependency_sources={name: {field: entry[field] for field in ("bytes", "sha256")} for name, entry in configuration["dependencies"].items()}, evidence_sha256=pin(wire(evidence))["sha256"], anchors=ANCHORS, images=IMAGES, source_lines=source_lines, production_adoption=False)
    with (ROOT / "SOURCE_FREEZE.json").open("xb") as stream:
        stream.write(wire(record) + b"\n")
    return dict(completed=True, source_freeze=pin((ROOT / "SOURCE_FREEZE.json").read_bytes()), source_lines=source_lines)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("runtime", "review", "fresh", "replay", "fixture", "development", "ray-admission", "affine-admission"):
        parser.add_argument("--" + name, type=Path, required=True)
    options = parser.parse_args()
    result = dict(completed=False)
    try:
        result = main(options)
    except Exception as error:
        result.update(error_type=type(error).__name__, error=str(error))
        raise
    finally:
        result["source_files"] = {path.name: pin(path.read_bytes()) for path in sorted(ROOT.glob("*.py"))}
        if not result["completed"]:
            retained = ROOT / "private_evidence"
            retained.mkdir(exist_ok=True, mode=0o700)
            archive = gzip.compress(wire({path.name: path.read_text() for path in sorted(ROOT.glob("*.py"))}), mtime=0)
            with (retained / ("failed-preparation-" + pin(archive)["sha256"] + ".json.gz")).open("xb") as stream:
                stream.write(archive)
        usage = resource.getrusage(resource.RUSAGE_SELF)
        result["CPU_seconds"] = usage.ru_utime + usage.ru_stime
        with (ROOT / "FREEZE_ATTEMPTS.private.jsonl").open("ab") as stream:
            stream.write(wire(result) + b"\n")
        print(json.dumps(result, sort_keys=True))
