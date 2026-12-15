"""Frozen source and build bindings; this module never loads a native image."""
import json
from pathlib import Path
from durable import sha

HERE = Path(__file__).resolve().parent
FILES = (
    "contract.py", "api.py", "reference.py", "cases.py", "durable.py",
    "integrity.py", "q32_branch_dag.pseudo", "build.py", "qualify.py",
    "README.md", "MATH_NOTES.md", "QUALIFICATION_MATRIX.md",
)
SUPPORT_FILES = (
    "wsp18_native_ldlt/author_support.py",
    "wsp18_native_ldlt/upstream/finite_binary64.hepta",
    "wsp18_native_ldlt/upstream/provenance.json",
    "wsp_ndu_q32_native/q32_path.pseudo",
)
COMPILER_FILES = (
    "hepta/hia_native_byte_abi.py", "hepta/hia_program_native.py",
    "tools/generate_hia_selfhost.py",
)


def bound(path, expected, maximum=16*1024*1024):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > maximum:
        raise ValueError("bounded regular non-symlink file required: " + path.name)
    raw = path.read_bytes()
    if sha(raw) != expected:
        raise ValueError("SHA256 differs: " + path.name)
    return raw


def verify_sources(protocol_path, expected_sha256):
    protocol_path = Path(protocol_path)
    if protocol_path.is_symlink() or protocol_path.resolve(strict=True).parent != HERE:
        raise ValueError("protocol must be regular and reside with frozen sources")
    protocol = json.loads(bound(protocol_path, expected_sha256, 262144))
    if protocol["schema"] != "wsp-ndu-q32-branch-dag-source-protocol-v1":
        raise ValueError("source protocol schema")
    if (set(protocol["source_sha256"]) != set(FILES)
            or set(protocol["support_sha256"]) != set(SUPPORT_FILES)
            or set(protocol["compiler_source_sha256"]) != set(COMPILER_FILES)):
        raise ValueError("source/support/compiler whitelist differs")
    for name, expected in protocol["source_sha256"].items():
        bound(HERE/name, expected, 262144)
    for name, expected in protocol["support_sha256"].items():
        bound(HERE.parent/name, expected, 262144)
    seal_raw = bound(HERE/"SOURCE_SEAL.json", protocol["source_seal"]["sha256"], 65536)
    if len(seal_raw) != protocol["source_seal"]["bytes"]:
        raise ValueError("source seal extent differs")
    seal = json.loads(seal_raw)
    if set(seal["files"]) != set(FILES):
        raise ValueError("source seal whitelist differs")
    for name, record in seal["files"].items():
        raw = bound(HERE/name, record["sha256"], 262144)
        if len(raw) != record["bytes"] or record["sha256"] != protocol["source_sha256"][name]:
            raise ValueError("source seal and protocol differ")
    return protocol


def verify_build(target, binding_path, binding_sha256, protocol_sha256, protocol):
    target, binding_path = Path(target), Path(binding_path)
    if target.is_symlink() or binding_path.is_symlink():
        raise ValueError("target and binding must not be symlinks")
    target = target.resolve(strict=True)
    if binding_path.resolve(strict=True).parent != target:
        raise ValueError("binding must reside in target")
    binding = json.loads(bound(binding_path, binding_sha256))
    if (binding["schema"] != "wsp-ndu-q32-branch-dag-build-binding-v1"
            or binding["source_protocol_sha256"] != protocol_sha256
            or set(binding["files"]) != {"q32_branch_dag.hepta", "q32_branch_dag.so", "BUILD.json"}):
        raise ValueError("build binding differs")
    data = {}
    for name, record in binding["files"].items():
        raw = bound(target/name, record["sha256"])
        if len(raw) != record["bytes"]:
            raise ValueError("build file extent differs")
        data[name] = raw
    build = json.loads(data["BUILD.json"])
    if (build["compiler_commit"] != protocol["compiler_commit"]
            or build["compiler_repository"] != protocol["compiler_repository"]
            or build["source_protocol_sha256"] != protocol_sha256
            or build["source_sha256"] != sha(data["q32_branch_dag.hepta"])
            or build["integer_contract"] != protocol["integer_contract"]
            or build["support_sha256"] != protocol["support_sha256"]
            or build["compiler_source_sha256"] != protocol["compiler_source_sha256"]
            or build["entry"] != binding["entry"]
            or build["build"]["artifact_sha256"] != sha(data["q32_branch_dag.so"])
            or binding["native_image_sha256"] != sha(data["q32_branch_dag.so"])
            or build["build"]["foreign_buffer_exports"] !=
               [[binding["entry"], protocol["foreign_buffer_max_extent"]]]):
        raise ValueError("build identity or ABI differs")
    if (not build["build"]["claims"]["direct_machine_code"]
            or build["build"]["claims"]["fallback_used"]
            or not build["authoring_proof"]["namespace_inverse_ast_exact"]
            or build["authoring_proof"]["retained_q32_function_asts_equal"] !=
               ["signed_less", "q32_product"]
            or build["build_api_call_intents"] != 1
            or build["build_api_calls_returned"] != 1
            or build["native_calls"] != 0):
        raise ValueError("direct build or retained source proof differs")
    return binding, build
