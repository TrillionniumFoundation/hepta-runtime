"""Bundle frozen public scientific source; no model or numerical execution."""
from pathlib import Path
import argparse
import ast
import base64
import hashlib
import json
import zlib

HERE = Path(__file__).resolve().parent
FILES = ("certificate.py", "run_margin.py", "PROTOCOL_FROZEN.json",
         "freeze_protocol.py", "test_certificate.py", "fetch_source_bundle.py",
         "CERTIFICATE_QUALIFICATION.json")
PREVIOUS_PAYLOAD_SHA256 = "e602f466938e2fb94734bba399ba0bc09bab951e0dd64b759dec5533f02bffe6"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous-payload", type=Path,
        default=HERE.with_name("wsp25_known_law_weight_planner") / "cloud_payload.py")
    parser.add_argument("--output", type=Path, default=HERE / "cloud_payload.py")
    args = parser.parse_args()
    old = args.previous_payload.read_bytes()
    if sha(old) != PREVIOUS_PAYLOAD_SHA256:
        raise ValueError("pinned previous transport identity differs")
    constants = {}
    for node in ast.parse(old).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            name = getattr(node.targets[0], "id", "")
            if name in ("BUNDLE_BASE64", "BUNDLE_SHA256"):
                constants[name] = ast.literal_eval(node.value)
    raw = zlib.decompress(base64.b64decode(constants["BUNDLE_BASE64"], validate=True))
    if sha(raw) != constants["BUNDLE_SHA256"]:
        raise ValueError("previous public source bundle differs")
    bootstrap = json.loads(raw)["python_bootstrap.py"]
    boot_bytes = base64.b64decode(bootstrap["base64"], validate=True)
    if sha(boot_bytes) != bootstrap["sha256"]:
        raise ValueError("pinned Python bootstrap differs")
    protocol = json.loads((HERE / "PROTOCOL_FROZEN.json").read_bytes())
    for name, expected in protocol["code_sha256"].items():
        if sha((HERE / name).read_bytes()) != expected:
            raise ValueError("scientific source differs after freeze: " + name)
    if sha((HERE / "CERTIFICATE_QUALIFICATION.json").read_bytes()) != protocol["qualification_sha256"]:
        raise ValueError("synthetic qualification differs")
    bundle = {}
    for name in FILES:
        data = (HERE / name).read_bytes()
        bundle[name] = dict(base64=base64.b64encode(data).decode(), sha256=sha(data))
    bundle["python_bootstrap.py"] = bootstrap
    encoded = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode()
    source = (HERE / "cloud_payload_template.py").read_text()
    for token, value in (("__BUNDLE_BASE64__", base64.b64encode(zlib.compress(encoded, 9)).decode()),
                         ("__BUNDLE_SHA256__", sha(encoded))):
        if source.count(token) != 1:
            raise ValueError("unexpected transport template placeholders")
        source = source.replace(token, repr(value))
    ast.parse(source)
    with args.output.open("x") as stream:
        stream.write(source)
    print(json.dumps(dict(status="built_public_source_payload", bytes=args.output.stat().st_size,
        payload_sha256=sha(args.output.read_bytes()), bundle_sha256=sha(encoded),
        protocol_sha256=sha((HERE / "PROTOCOL_FROZEN.json").read_bytes()),
        bootstrap_sha256=sha(boot_bytes), input_model_upload=False,
        collected_evidence_zip_is_private=True)))


if __name__ == "__main__":
    main()
