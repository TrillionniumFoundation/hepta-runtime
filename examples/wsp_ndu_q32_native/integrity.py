"""Fixed source and post-build identity checks; no native image is loaded here."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
FILES = (
    "contract.py", "api.py", "reference.py", "cases.py", "integrity.py",
    "q32_path.pseudo", "build.py", "qualify.py", "freeze_protocol.py",
    "README.md", "MATH_NOTES.md",
)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def bound(path, expected, maximum=16*1024*1024):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("regular non-symlink file required")
    if path.stat().st_size > maximum:
        raise ValueError("file extent exceeds declared bound")
    raw = path.read_bytes()
    if sha(raw) != expected:
        raise ValueError("file SHA256 differs: " + path.name)
    return raw


def verify_sources(protocol_path, expected_sha256):
    protocol_path = Path(protocol_path).resolve(strict=True)
    if protocol_path.parent != HERE:
        raise ValueError("protocol must reside with its frozen source")
    raw = bound(protocol_path, expected_sha256)
    protocol = json.loads(raw)
    if protocol["schema"] != "wsp-ndu-q32-source-protocol-v1":
        raise ValueError("source protocol schema")
    if set(protocol["source_sha256"]) != set(FILES):
        raise ValueError("source whitelist differs")
    for name, expected in protocol["source_sha256"].items():
        bound(HERE/name, expected, 262144)
    for name, expected in protocol["support_sha256"].items():
        bound(HERE.parent/name, expected, 262144)
    return protocol


def verify_build(target, binding_path, binding_sha256, protocol_sha256, protocol):
    target = Path(target).resolve(strict=True)
    binding_path = Path(binding_path).resolve(strict=True)
    if binding_path.parent != target:
        raise ValueError("binding must reside in target")
    binding = json.loads(bound(binding_path, binding_sha256))
    if (binding["schema"] != "wsp-ndu-q32-build-binding-v1"
            or binding["source_protocol_sha256"] != protocol_sha256
            or set(binding["files"]) != {"q32_path.hepta", "q32_path.so", "build.json"}):
        raise ValueError("build binding differs")
    data = {}
    for name, record in binding["files"].items():
        raw = bound(target/name, record["sha256"])
        if len(raw) != record["bytes"]:
            raise ValueError("build file extent differs")
        data[name] = raw
    build = json.loads(data["build.json"])
    if (build["compiler_commit"] != protocol["compiler_commit"]
            or build["source_protocol_sha256"] != protocol_sha256
            or build["source_sha256"] != sha(data["q32_path.hepta"])
            or build["integer_contract"] != protocol["integer_contract"]
            or build["entry"] != binding["entry"]
            or build["build"]["artifact_sha256"] != sha(data["q32_path.so"])
            or binding["native_image_sha256"] != sha(data["q32_path.so"])
            or build["build"]["foreign_buffer_exports"] !=
               [[binding["entry"], protocol["foreign_buffer_max_extent"]]]):
        raise ValueError("build identity or ABI differs")
    if (not build["build"]["claims"]["direct_machine_code"]
            or build["build"]["claims"]["fallback_used"]
            or not build["authoring_proof"]["namespace_inverse_ast_exact"]):
        raise ValueError("direct native build and namespace proof required")
    return binding, build
