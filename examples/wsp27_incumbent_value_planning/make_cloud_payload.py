"""Bundle frozen source; the incumbent is a separate private dataset input."""
from pathlib import Path
import argparse
import ast
import base64
import hashlib
import json
import zlib

HERE = Path(__file__).resolve().parent
FILES = ('bridge.py', 'run_incumbent.py', 'freeze_protocol.py',
    'test_qualification.py', 'fetch_source_bundle.py',
    'vendor/wsp25/planner.py', 'vendor/wsp25/run_planner.py',
    'vendor/wsp26/certificate.py', 'vendor/wsp26/run_margin.py',
    'PROTOCOL_FROZEN.json', 'QUALIFICATION.json')
PREVIOUS_PAYLOAD_SHA256 = 'd45ca99ba4375f1a5f0d0d771da4daba38b964fe23fb3180a57ac6337254a2ff'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--previous-payload', type=Path,
        default=HERE.with_name('wsp26_fixed_policy_margin')/'cloud_payload.py')
    parser.add_argument('--output', type=Path, default=HERE/'cloud_payload.py')
    args = parser.parse_args()
    old = args.previous_payload.read_bytes()
    if sha(old) != PREVIOUS_PAYLOAD_SHA256:
        raise ValueError('pinned previous transport differs')
    constants = {}
    for node in ast.parse(old).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            name = getattr(node.targets[0], 'id', '')
            if name in ('BUNDLE_BASE64', 'BUNDLE_SHA256'):
                constants[name] = ast.literal_eval(node.value)
    raw = zlib.decompress(base64.b64decode(constants['BUNDLE_BASE64'], validate=True))
    if sha(raw) != constants['BUNDLE_SHA256']:
        raise ValueError('previous source bundle differs')
    bootstrap = json.loads(raw)['python_bootstrap.py']
    boot_bytes = base64.b64decode(bootstrap['base64'], validate=True)
    if sha(boot_bytes) != bootstrap['sha256']:
        raise ValueError('pinned Python bootstrap differs')
    protocol = json.loads((HERE/'PROTOCOL_FROZEN.json').read_bytes())
    for name, expected in protocol['code_sha256'].items():
        if sha((HERE/name).read_bytes()) != expected:
            raise ValueError('scientific source differs after freeze: '+name)
    if sha((HERE/'QUALIFICATION.json').read_bytes()) != protocol['qualification_sha256']:
        raise ValueError('synthetic qualification differs')
    bundle = {}
    for name in FILES:
        data = (HERE/name).read_bytes()
        bundle[name] = dict(base64=base64.b64encode(data).decode(), sha256=sha(data))
    bundle['python_bootstrap.py'] = bootstrap
    encoded = json.dumps(bundle, sort_keys=True, separators=(',', ':')).encode()
    source = (HERE/'cloud_payload_template.py').read_text()
    for token, value in (('__BUNDLE_BASE64__', base64.b64encode(zlib.compress(encoded, 9)).decode()),
                          ('__BUNDLE_SHA256__', sha(encoded))):
        if source.count(token) != 1:
            raise ValueError('unexpected template placeholders')
        source = source.replace(token, repr(value))
    ast.parse(source)
    with args.output.open('x') as stream:
        stream.write(source)
    print(json.dumps(dict(status='built_source_only_payload_with_private_mount',
        bytes=args.output.stat().st_size, payload_sha256=sha(args.output.read_bytes()),
        bundle_sha256=sha(encoded), protocol_sha256=sha((HERE/'PROTOCOL_FROZEN.json').read_bytes()),
        bootstrap_sha256=sha(boot_bytes), private_complete_fit53_checkpoint_input=True,
        model_bytes_embedded_in_public_payload=False, collected_evidence_zip_is_private=True)))


if __name__ == '__main__':
    main()
