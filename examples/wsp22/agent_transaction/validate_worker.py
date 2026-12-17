"""Fresh-process execution of the pinned qualified runner and approved validator."""

import ctypes
import json
import os
from pathlib import Path
import signal
import sys
from types import ModuleType


def main():
    if sys.flags.optimize:
        raise RuntimeError('optimized validation workers are not qualified')
    root, output = Path(sys.argv[1]), Path(sys.argv[2])
    parent, lock_fd = int(sys.argv[3]), int(sys.argv[4])
    # A killed coordinator cannot leave a live quality reader while a successor
    # recovers. The inherited flock is retained until this worker exits.
    if ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), 'could not bind worker to parent lifetime')
    if os.getppid() != parent:
        os.kill(os.getpid(), signal.SIGKILL)
    os.fstat(lock_fd)
    sys.path.insert(0, str(root / 'assets'))
    from native_backend import digest, read_regular, require, worker_environment
    intent = json.loads(read_regular(root / 'intent.json', 4 << 20))
    for name, expected in intent['assets_sha256'].items():
        require(digest(read_regular(root / name, 64 << 20)) == expected, 'worker asset identity changed')
    approval = intent['approval']
    require(approval['worker_environment'] == worker_environment(), 'worker execution environment differs')
    sys.path.insert(0, str(root / 'assets/dependencies'))
    runner_path = root / 'assets/runtime/examples/wsp21/agent_preview/runner.py'
    runner_bytes = read_regular(runner_path, 1 << 20)
    require(digest(runner_bytes) == approval['runner_sha256'], 'runner code identity changed')
    runner = ModuleType('_wsp22_pinned_runner')
    runner.__file__ = str(runner_path)
    exec(compile(runner_bytes, runner.__file__, 'exec'), runner.__dict__)
    driver = ModuleType('_wsp22_budget_driver')
    stage = {'budget_stage_called': False, 'quality_stage_called': False, 'budget_stage': None}

    class BudgetRejected(ValueError):
        pass

    class QualityUnavailable(ValueError):
        pass

    def evaluate(snapshot, context):
        # Domain code is operator-approved trusted Python. It must not evaluate
        # quality as an import side effect or inside measure_budget; this is not
        # a hostile-code sandbox. All inputs are immutable, identity-bound bytes.
        model_path = root / 'assets/dependencies/model_validator.py'
        model_bytes = read_regular(model_path, 1 << 20)
        require(digest(model_bytes) == approval['validator_dependencies']['model_validator.py'], 'model validator changed')
        namespace = {'__name__': '_wsp22_model_validator', '__file__': str(model_path)}
        exec(compile(model_bytes, str(model_path), 'exec'), namespace)
        stage['budget_stage_called'] = True
        measure = namespace.get('measure_budget')
        require(callable(measure), 'model validator lacks measure_budget')
        receipt = runner.document(json.dumps(measure(snapshot, context), allow_nan=False).encode())
        runner.keys(receipt, ('schema', 'source_sha256', 'candidate_sha256', 'input_sha256',
                              'budget_kind', 'norm_scale_power', 'norms'), ('diagnostics',))
        require(receipt['schema'] == 'hepta.wsp22.budget-measurement.v1', 'budget measurement schema')
        require(receipt['source_sha256'] == digest(context['source_bytes'])
                and receipt['candidate_sha256'] == digest(snapshot)
                and receipt['input_sha256'] == dict(context['input_sha256']), 'budget snapshot/input binding')
        budget = context['budget']
        require(receipt['budget_kind'] == budget['kind']
                and type(receipt['norm_scale_power']) is int
                and receipt['norm_scale_power'] == budget['norm_scale_power'], 'budget semantics differ')
        require(isinstance(receipt['norms'], dict) and set(receipt['norms']) == set(budget['layers']),
                'budget must measure every approved layer')
        values = {}
        for name, row in receipt['norms'].items():
            runner.keys(row, ('parent_squared_scaled', 'delta_squared_scaled'))
            pair = []
            for key in ('parent_squared_scaled', 'delta_squared_scaled'):
                value = row[key]
                require(isinstance(value, str) and value.isascii() and value.isdecimal()
                        and 0 < len(value) <= 2048, 'exact nonnegative norm integer required')
                pair.append(int(value))
            require(pair[0] > 0, 'parent norm must be positive')
            values[name] = pair
        layers = {name: budget['layer_denominator'] ** 2 * value[1] <= value[0]
                  for name, value in values.items()}
        global_ok = budget['global_denominator'] ** 2 * sum(v[1] for v in values.values()) <= sum(v[0] for v in values.values())
        stage['budget_stage'] = {'measurement': receipt, 'layer_pass': layers,
                                 'global_pass': global_ok, 'passed': all(layers.values()) and global_ok}
        if not stage['budget_stage']['passed']:
            raise BudgetRejected('actual parent-relative budget conjunction failed')
        if context['goal'].get('mode') == 'unavailable':
            raise QualityUnavailable('no approved quality data; budget passing is not model-quality evidence')
        quality = namespace.get('measure_quality')
        require(callable(quality), 'model validator lacks measure_quality')
        stage['quality_stage_called'] = True
        result = dict(receipt)
        result['schema'] = 'hepta.wsp21.agent-validator-receipt.v1'
        result['quality'] = quality(snapshot, context)
        return result

    driver.evaluate = evaluate
    sys.modules[driver.__name__] = driver
    result = runner.run((root / 'assets/plan.json').read_bytes(),
                        (root / 'assets/trust.json').read_bytes(), approval['trust_sha256'],
                        runtime=root / 'assets/runtime', source_path=root / 'assets/source.safetensors',
                        candidate_path=root / 'assets/candidate.safetensors',
                        validator_path=root / 'assets/validator.py',
                        input_paths={name: root / path for name, path in intent['input_files'].items()})
    result.update(stage)
    body = json.dumps(result, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(body)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)


if __name__ == '__main__':
    main()
