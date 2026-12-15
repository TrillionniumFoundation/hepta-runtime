"""Execute one explicit offline plan and create a new audit manifest."""
import argparse
import json
from pathlib import Path

from .runner import bounded, document, run


def main():
    parser = argparse.ArgumentParser()
    for name in ('plan', 'trust', 'runtime', 'source', 'candidate', 'validator', 'inputs', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--trusted-sha256', required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError('audit output already exists; refusing to overwrite it')
    inputs = document(bounded(args.inputs, 1 << 20))
    if not all(isinstance(name, str) and isinstance(path, str) for name, path in inputs.items()):
        raise ValueError('operator input map must contain names and paths')
    audit = run(bounded(args.plan, 1 << 20), bounded(args.trust, 1 << 20), args.trusted_sha256,
                runtime=args.runtime, source_path=args.source, candidate_path=args.candidate,
                validator_path=args.validator, input_paths=inputs)
    with args.output.open('x') as output:
        json.dump(audit, output, indent=2, allow_nan=False)
        output.write('\n')
    print(json.dumps({'outcome': audit['outcome'], 'candidate_admissible': audit['candidate_admissible'],
                      'proposed': audit['proposed'], 'production_admitted': False}))
    return 0 if audit['candidate_admissible'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
