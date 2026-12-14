"""Package frozen source and qualified machine code, never model arrays.

Preparation performs no model forward, LP, native verifier call or training.
The Python bootstrap is byte-identical to the published WSP27 bundle.
"""
from pathlib import Path
import argparse
import ast
import base64
import hashlib
import json
import zlib

HERE = Path(__file__).resolve().parent


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', required=True, type=Path)
    args = parser.parse_args()
    integration_raw = (HERE/'INTEGRATION_PROTOCOL_FROZEN.json').read_bytes()
    kernel_raw = (HERE/'PROTOCOL_FROZEN.json').read_bytes()
    integration = json.loads(integration_raw)
    kernel = json.loads(kernel_raw)
    if sha(integration_raw) != '21035769491d0ef7ad8c9710abd98f1056c4a6c2f0c8752ab0af5dde66ecd80f':
        raise ValueError('integration protocol identity differs')
    if sha(kernel_raw) != integration['kernel_protocol_sha256']:
        raise ValueError('native kernel protocol differs')
    sources = {}
    for protocol in (integration, kernel):
        for name, expected in protocol['source_sha256'].items():
            data = (HERE/name).read_bytes()
            if sha(data) != expected:
                raise ValueError('frozen source mismatch: '+name)
            sources[name] = data
    sources['INTEGRATION_PROTOCOL_FROZEN.json'] = integration_raw
    sources['PROTOCOL_FROZEN.json'] = kernel_raw
    sources['evidence/qualification.json'] = (HERE/'evidence/qualification.json').read_bytes()
    if sha(sources['evidence/qualification.json']) != integration['qualification_sha256']:
        raise ValueError('original qualification differs')
    original = HERE.parent/'wsp27_incumbent_value_planning/kernel_payload.py'
    raw = original.read_bytes()
    if sha(raw) != '206329ed0a06c9b64b9c6088bef4cbb840435f97d510f85aa62f646f9fab25da':
        raise ValueError('original transport source identity differs')
    literals = {}
    for node in ast.parse(raw).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id.startswith('BUNDLE_'):
            literals[node.targets[0].id] = ast.literal_eval(node.value)
    bundle_raw = zlib.decompress(base64.b64decode(literals['BUNDLE_BASE64'], validate=True))
    if sha(bundle_raw) != literals['BUNDLE_SHA256']:
        raise ValueError('original transport source bundle differs')
    original_bundle = json.loads(bundle_raw)
    bootstrap = base64.b64decode(original_bundle['python_bootstrap.py']['base64'], validate=True)
    if sha(bootstrap) != '0e83b35f1664044c03997d59d5e8c0853cc7b42f56de2378fcbf69b3828b35df':
        raise ValueError('original Python bootstrap differs')
    sources['python_bootstrap.py'] = bootstrap
    expected_target = {
        'build.json': kernel['build_receipt_sha256'],
        'affine_margin.so': kernel['native_image_sha256'],
        'affine_margin.o': '2237f4ec9541be2f28b3edc71617dd9ad3d3c3812d5df323670d402f28d5fda0',
    }
    for name, expected in expected_target.items():
        data = (args.target/name).read_bytes()
        if sha(data) != expected:
            raise ValueError('qualified native target differs: '+name)
        sources['target/'+name] = data
    bundle = {name: dict(bytes=len(data), sha256=sha(data), base64=base64.b64encode(data).decode('ascii')) for name, data in sorted(sources.items())}
    encoded = json.dumps(bundle, sort_keys=True, separators=(',', ':')).encode()
    template = (HERE/'cloud_payload_template.py').read_text()
    payload = template.replace('__BUNDLE_BASE64__', repr(base64.b64encode(zlib.compress(encoded, 9)).decode('ascii'))).replace('__BUNDLE_SHA256__', repr(sha(encoded)))
    ast.parse(payload)
    with (HERE/'cloud_payload.py').open('x') as stream:
        stream.write(payload)
    protocol = dict(schema='wsp28-cloud-existing-kernel-input-transport-v1',
        scientific_protocol_sha256=sha(integration_raw), native_protocol_sha256=sha(kernel_raw),
        source_bundle_sha256=sha(encoded), source_bundle_files={name: dict(bytes=len(data), sha256=sha(data)) for name, data in sorted(sources.items())},
        payload_sha256=sha(payload.encode()), payload_bytes=len(payload.encode()),
        template_sha256=sha(template.encode()), builder_sha256=sha(Path(__file__).read_bytes()),
        input_archive_bytes=178302, input_archive_sha256='c8dc5c5c3951b2a3be3eb15b27ef69a2dfbf85e21c607c378973a4eef2e33884',
        input_candidate_bytes=162369, input_candidate_sha256=integration['candidate']['private_checkpoint_gzip_sha256'],
        input_transport='explicit existing private kernel output; same account checked by compute coordinator',
        complete_archive_and_candidate_bytes_bound=True, notebook_ref_alone_is_not_version_pin=True,
        new_dataset_upload=False, credentials_in_payload=False, model_arrays_in_payload=False,
        native_binary_contains_program_code_only=True,
        request_id='wsp28-native-margin-20261214-5177-v1', artifact='wsp28_native_margin_integration_evidence.zip',
        scientific_calls_during_preparation=0, lp_calls=0, no_parameter_edit=True,
        no_scientific_retry=True, output_requires_review_before_publication=True)
    with (HERE/'CLOUD_TRANSPORT_PROTOCOL.json').open('x') as stream:
        json.dump(protocol, stream, sort_keys=True, indent=2); stream.write('\n')
    print(json.dumps(dict(payload_bytes=len(payload.encode()), payload_sha256=sha(payload.encode()), bundle_files=len(bundle), scientific_calls=0)))


if __name__ == '__main__':
    main()
