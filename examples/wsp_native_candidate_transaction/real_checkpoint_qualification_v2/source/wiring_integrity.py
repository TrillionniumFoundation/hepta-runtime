"""Verify this wiring and the unchanged core before any native loading."""
from pathlib import Path
from fixture_io import load_json, need, read_bound, sha

HERE = Path(__file__).resolve().parent
CORE_PROTOCOL = "c55cf6aba63e68658d8ce1d742e1e76dd25e329fe40433e8bf5ac2039e4f85ce"
BUILD_BINDING = "a2eeca3c1b88c2291d0b54ebc5cad1e062a53eef092b753e560bcaaf7b6babf9"
IMAGE = "5f0530d42120251ff3a884b707240dbe0464204275a920abf911e5bf35877e2c"
PATCH_IMAGE = "a84a6279b54d13f8f1248710d105f5a113e282278f6f90e8904b86b0bb295225"
PATCH_RECEIPT = "97d92c0033eff970b614749edf4ced101b036a71a7418089c0b986450b14013c"

def wiring_protocol(path, expected_sha):
    path = Path(path)
    need(path.resolve(strict=True).parent == HERE, "source-local qualification protocol")
    raw = path.read_bytes()
    need(sha(raw) == expected_sha, "qualification protocol identity")
    p = load_json(raw)
    need(p["schema"] == "wsp-real-retained-transaction-qualification-v2", "qualification schema")
    need(p["core_source_protocol_sha256"] == CORE_PROTOCOL and
         p["controller_build_binding_sha256"] == BUILD_BINDING and p["controller_image_sha256"] == IMAGE,
         "unchanged native controller binding")
    for name, item in p["files"].items():
        need(Path(name).name == name, "flat source identity")
        read_bound(HERE / name, item)
    need(p["native_hard_cap"] == 53 and p["new_model_solver_training_calls"] == 0, "qualification budget")
    return p, raw

def core_sources(core):
    core = Path(core).resolve(strict=True)
    # Check hashes without importing the controller or its ctypes framing.
    raw = (core / "SOURCE_PROTOCOL.json").read_bytes()
    need(sha(raw) == CORE_PROTOCOL, "core protocol identity")
    p = load_json(raw)
    for name, expected in p["source_sha256"].items():
        need(sha((core / name).read_bytes()) == expected, "unchanged core source: " + name)
    for name, expected in p["support_sha256"].items():
        need(sha((core.parent / name).read_bytes()) == expected, "unchanged core support: " + name)
    return p
