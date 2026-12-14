"""Source and future build identity checks, with no native loading."""
import hashlib
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent
FILES=(
    "contract.py","api.py","controller.py","fit53_adapter.py","patch_backend.py",
    "artifact_store.py","transaction.pseudo","integrity.py","build.py","freeze_source.py",
    "README.zh-CN.md","MATH_AND_ABI.md","REAL_EVIDENCE_WIRING.md",
    "COMPONENT_INVENTORY.json","AFFINE_CLOCK_STATIC_REVIEW.json",
)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def bound(path,expected,maximum=16*1024*1024):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size>maximum:
        raise ValueError("bounded regular non-symlink file required")
    raw=path.read_bytes()
    if sha(raw)!=expected:raise ValueError("file SHA256 differs: "+path.name)
    return raw

def verify_sources(protocol_path,expected_sha256):
    protocol_path=Path(protocol_path).resolve(strict=True)
    if protocol_path.parent!=HERE:raise ValueError("source-local protocol required")
    protocol=json.loads(bound(protocol_path,expected_sha256))
    if protocol["schema"]!="wsp-native-offline-transaction-source-v1":
        raise ValueError("source protocol schema differs")
    if set(protocol["source_sha256"])!=set(FILES):
        raise ValueError("source whitelist differs")
    for name,digest in protocol["source_sha256"].items():bound(HERE/name,digest,262144)
    for name,digest in protocol["support_sha256"].items():bound(HERE.parent/name,digest,262144)
    return protocol

def verify_build(target,binding_path,binding_sha256,protocol_sha256,protocol):
    target=Path(target).resolve(strict=True)
    binding_path=Path(binding_path).resolve(strict=True)
    if binding_path.parent!=target:raise ValueError("binding must reside in target")
    binding=json.loads(bound(binding_path,binding_sha256))
    names={"transaction.hepta","transaction.so","build.json"}
    if (binding["schema"]!="wsp-native-offline-transaction-build-binding-v1"
            or binding["source_protocol_sha256"]!=protocol_sha256
            or set(binding["files"])!=names):
        raise ValueError("build binding differs")
    data={}
    for name,item in binding["files"].items():
        raw=bound(target/name,item["sha256"])
        if len(raw)!=item["bytes"]:raise ValueError("build file size differs")
        data[name]=raw
    build=json.loads(data["build.json"])
    if (build["compiler_commit"]!=protocol["compiler_commit"]
            or binding["compiler_commit"]!=protocol["compiler_commit"]
            or build["source_protocol_sha256"]!=protocol_sha256
            or build["source_sha256"]!=sha(data["transaction.hepta"])
            or build["integer_contract"]!=protocol["integer_contract"]
            or build["entry"]!=binding["entry"]
            or build["build"]["artifact_sha256"]!=sha(data["transaction.so"])
            or binding["native_image_sha256"]!=sha(data["transaction.so"])
            or build["build"]["foreign_buffer_exports"]!=
               [[binding["entry"],protocol["foreign_buffer_max_extent"]]]
            or not build["build"]["claims"]["direct_machine_code"]
            or build["build"]["claims"]["fallback_used"]
            or not build["authoring_proof"]["namespace_inverse_ast_exact"]):
        raise ValueError("native program, image, ABI or compiler binding differs")
    return binding,build
