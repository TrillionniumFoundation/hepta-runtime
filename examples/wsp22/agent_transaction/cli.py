"""Operator CLI. Approval and backend configuration hashes are out-of-band pins."""

import argparse
import json
from pathlib import Path

from native_backend import NativeArtifactBackend, StdioTransport, digest, read_regular, require
from transaction import Coordinator, MAX_ASSETS, document


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('run', 'recover'))
    parser.add_argument('--journal', required=True)
    parser.add_argument('--backend', required=True)
    parser.add_argument('--backend-sha256', required=True)
    parser.add_argument('--approval')
    parser.add_argument('--approval-sha256')
    parser.add_argument('--paths')
    parser.add_argument('--evaluation-id')
    parser.add_argument('--intent-sha256')
    args = parser.parse_args()
    raw = read_regular(Path(args.backend), 1 << 20)
    require(digest(raw) == args.backend_sha256, 'operator backend configuration identity differs')
    config = document(raw)
    require(config['schema'] == 'hepta.wsp22.native-backend-config.v1', 'backend configuration schema')
    transport = StdioTransport(config['command'], config['executable_sha256'],
                               environment=config['environment'], cwd=config['cwd'],
                               timeout=config.get('timeout_seconds', 330))
    backend = NativeArtifactBackend(transport, identity=transport.identity(), artifact_root=config['artifact_root'])
    coordinator = Coordinator(Path(args.journal), backend)
    if args.action == 'recover':
        result = coordinator.recover(args.evaluation_id, args.intent_sha256)
    else:
        require(args.approval is not None and args.paths is not None and args.approval_sha256 is not None,
                'run requires approval, its operator hash, and an input paths document')
        paths = document(read_regular(Path(args.paths), 1 << 20))
        values = {name: read_regular(Path(paths[name]), MAX_ASSETS)
                  for name in ('source', 'candidate', 'trust', 'plan', 'validator')}
        inputs = {name: read_regular(Path(path), MAX_ASSETS) for name, path in paths['inputs'].items()}
        dependencies = {name: read_regular(Path(path), 1 << 20) for name, path in paths['dependencies'].items()}
        result = coordinator.start(read_regular(Path(args.approval), 1 << 20), args.approval_sha256,
                                   **values, inputs=inputs, dependencies=dependencies,
                                   runtime_root=Path(paths['runtime_root']))
    print(json.dumps(result, sort_keys=True, indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
