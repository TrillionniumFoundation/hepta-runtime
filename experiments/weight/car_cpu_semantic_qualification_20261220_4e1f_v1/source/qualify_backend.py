"""Separately released deterministic CPU semantic qualification, never a benchmark.

No quality seed is acquired. The published input level and fixed diagnostic key
zero are used only to qualify the frozen implementation. No parameter init/fit.
"""
import sys
sys.dont_write_bytecode = True
import argparse
import hashlib
import importlib
import json
import os
import resource
import signal
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from backend_support import (ContractFailure, cpu_total, directory_size, lower_limit,
    put_json, read_json_pin, stable_pin, validate_release, verify_pin, verify_sources, parent_death_guard, python_runtime_flags)


def gpu_fds():
    result = []
    for p in Path('/proc/self/fd').iterdir():
        try:
            target = os.readlink(p)
        except FileNotFoundError:
            continue
        if target.startswith(('/dev/nvidia', '/dev/dri/', '/dev/kfd')):
            result.append({'fd': p.name, 'target': target})
    return result


def mapped_file_profile(max_total):
    text = Path('/proc/self/maps').read_text()
    if len(text.encode()) > 1048576:
        raise ContractFailure('MAPS_TEXT_BOUND')
    paths = set()
    for line in text.splitlines():
        parts = line.split(maxsplit=5)
        if len(parts) < 6 or not parts[5].startswith('/'):
            continue
        if parts[5].endswith(' (deleted)'):
            raise ContractFailure('DELETED_MAPPED_IMAGE')
        paths.add(Path(parts[5]).resolve())
    records = []
    total = 0
    for path in sorted(paths):
        pin = stable_pin(path)
        total += pin['bytes']
        if total > max_total:
            raise ContractFailure('MAPPED_IMAGE_HASH_BOUND')
        records.append(pin)
    return {'map_text_sha256': hashlib.sha256(text.encode()).hexdigest(),
            'mapped_files': records, 'mapped_file_bytes': total}


def main():
    parent_death_guard()
    actual_python_flags = python_runtime_flags()
    start, cpu_start = time.monotonic(), cpu_total()
    parser = argparse.ArgumentParser()
    parser.add_argument('--protocol', required=True)
    parser.add_argument('--protocol-sha256', required=True)
    args = parser.parse_args()
    pin = stable_pin(args.protocol, 1048576)
    if pin['sha256'] != args.protocol_sha256:
        raise ContractFailure('PROTOCOL_HASH')
    protocol = read_json_pin(pin)
    release = validate_release(protocol, pin)
    source_before = verify_sources(protocol)
    if protocol['kind'] != 'DETERMINISTIC_BACKEND_SEMANTIC_QUALIFICATION_ONLY':
        raise ContractFailure('QUALIFICATION_SCOPE')
    installation = read_json_pin(protocol['installed_result_pin'], 4194304)
    if not installation['accepted'] or installation['functional_qualification_passed']:
        raise ContractFailure('INSTALLATION_RESULT')
    root, stage = Path(protocol['output_root']), Path(protocol['stage_root'])
    environment_root = Path(protocol['environment_root'])
    if Path(sys.prefix) != environment_root / 'venv':
        raise ContractFailure('QUALIFIER_MUST_USE_ISOLATED_VENV')
    verify_pin(protocol['python_executable_pin'])
    if str(Path(sys.executable).resolve()) != protocol['python_executable_pin']['path'] or sys.version != protocol['python_version']:
        raise ContractFailure('PYTHON_IDENTITY')
    for key, expected in protocol['required_environment'].items():
        if os.environ.get(key) != expected:
            raise ContractFailure('QUALIFICATION_ENVIRONMENT:' + key)
    manifest = read_json_pin(installation['installed_files_pin'], 33554432)
    for entry in manifest['files']:
        verify_pin(entry)
    for entry in manifest['links']:
        if os.readlink(entry['path']) != entry['target']:
            raise ContractFailure('INSTALLED_SYMLINK_CHANGED')
    inputs = read_json_pin(protocol['inputs_manifest_pin'])
    for entry in inputs['files']:
        verify_pin(entry, 4194304)
    if root.exists() or root.is_symlink() or 0 not in os.sched_getaffinity(0):
        raise ContractFailure('OUTPUT_OR_CPU_PRECONDITION')
    limit = protocol['limits']
    f = os.statvfs(root.parent)
    if f.f_bavail * f.f_frsize < limit['minimum_free_bytes']:
        raise ContractFailure('FREE_SPACE_GATE')
    os.sched_setaffinity(0, {0})
    current = os.getpriority(os.PRIO_PROCESS, 0)
    if current < 15:
        os.nice(15 - current)
    lower_limit(resource.RLIMIT_CPU, limit['cpu_seconds'], limit['cpu_seconds'] + 1)
    lower_limit(resource.RLIMIT_AS, limit['address_space_bytes'], limit['address_space_bytes'])
    lower_limit(resource.RLIMIT_FSIZE, limit['file_bytes'], limit['file_bytes'])
    root.mkdir()
    put_json(root / 'CLAIM.json', {'event_key': protocol['event_key'], 'protocol': pin, 'pid': os.getpid()})
    calls = {'framework_import_attempts': 0, 'parameter_init': 0, 'optimizer': 0,
             'quality_seed_acquisitions': 0, 'parameter_tree_constructions': 0,
             'level_loads': 0, 'environment_resets': 0, 'environment_steps': 0,
             'physics_substeps': 0, 'original_model_applies': 0,
             'manual_actor_applies': 0, 'distribution_samples': 0,
             'categorical_component_samples': 0, 'combined_episode_attempts': 0,
             'combined_episode_completed': 0}
    result = {'schema': 'hepta.car.semantic_qualification.result.v1', 'accepted': False,
              'event_key': protocol['event_key'], 'release': release, 'source_before': source_before, 'python_runtime_flags': actual_python_flags,
              'quality_benchmark_reproduction': False, 'fixed_public_diagnostic_key': 0,
              'library_internal_primitive_counts': 'not instrumented; top-level attempted calls and completed rollout ticks are recorded'}
    def timed_out(signum, frame):
        raise ContractFailure('QUALIFICATION_WALL_TIMER')
    signal.signal(signal.SIGALRM, timed_out)
    remaining_wall = limit['wall_seconds'] - (time.monotonic() - start)
    if remaining_wall <= 0:
        raise ContractFailure('QUALIFICATION_PREFLIGHT_WALL')
    signal.setitimer(signal.ITIMER_REAL, remaining_wall)
    try:
        # No installation/network is permitted in this subsequent phase.
        def offline(event, args):
            if event in ('socket.connect', 'socket.connect_ex', 'socket.getaddrinfo'):
                raise ContractFailure('QUALIFICATION_NETWORK_DENIED')
        sys.addaudithook(offline)
        sys.path.insert(0, str(stage / 'upstream/references/kinetix'))
        sys.path.insert(0, str(stage / 'component_r2/source'))
        calls['framework_import_attempts'] += 1
        import jax
        import jax.numpy as jnp
        import numpy as np
        from flax.traverse_util import unflatten_dict
        import car_evaluation_core as core
        if jax.default_backend() != 'cpu' or any(d.platform != 'cpu' for d in jax.devices()) or gpu_fds():
            raise ContractFailure('CPU_DEVICE_BOUNDARY')
        if jax.config.x64_enabled or str(jax.config.jax_default_matmul_precision) != 'highest' or str(jax.config.jax_default_prng_impl) != 'threefry2x32':
            raise ContractFailure('JAX_NUMERIC_CONFIGURATION')
        from importlib import metadata
        lock = read_json_pin(protocol['dependency_lock_pin'])
        for package in lock['selected_packages']:
            if metadata.version(package['name']) != package['version']:
                raise ContractFailure('RUNTIME_PACKAGE_VERSION')
        fixed = protocol['scientific_inputs']
        rounded = json.loads(Path(fixed['rounded_f64_hashes']).read_bytes())
        rounded = rounded['baseline_tensor_sha256']
        calls['parameter_tree_constructions'] += 3
        trees, word_pins = core.load_three_parameters(np, jnp, unflatten_dict,
            fixed['ppo'], fixed['edited'], fixed['prompt'], rounded)
        words_pin = put_json(root / 'ACTUAL_F32_PARAMETER_WORDS.json', word_pins)
        key = jax.random.PRNGKey(0, impl='threefry2x32')
        checks = []

        def arrays_equal(label, left, right):
            a, ta = jax.tree.flatten(left)
            b, tb = jax.tree.flatten(right)
            if ta != tb or len(a) != len(b):
                raise ContractFailure('TREE_STRUCTURE:' + label)
            for x, y in zip(a, b):
                x, y = np.asarray(jax.device_get(x)), np.asarray(jax.device_get(y))
                if x.shape != y.shape or x.dtype != y.dtype or x.tobytes() != y.tobytes():
                    raise ContractFailure('WORD_PARITY:' + label)
            return {'label': label, 'leaves': len(a), 'word_equal': True}

        def finite(label, value):
            for x in jax.tree.leaves(value):
                a = np.asarray(jax.device_get(x))
                if not np.isfinite(a).all():
                    raise ContractFailure('NONFINITE_DIAGNOSTIC:' + label)

        def manual_actor(params, observation):
            # Independent dense/activation composition; reuse the original
            # categorical normalization class, which is not separately proved.
            from kinetix.models.action_spaces import MultiDiscreteActionDistribution
            p = params['params']
            h = jax.nn.relu(jnp.dot(observation, p['Dense_0']['kernel']) + p['Dense_0']['bias'])
            actor = p['GeneralActorCriticRNN_0']
            for k in range(5):
                layer = actor[f'DenseAndActivation_{k}']['Dense_0']
                h = jnp.tanh(jnp.dot(h, layer['kernel']) + layer['bias'])
            h = jnp.dot(h, actor['Dense_0']['kernel']) + actor['Dense_0']['bias']
            distribution = MultiDiscreteActionDistribution(h, core.ACTION_DIMS)
            return jnp.concatenate([d.logits for d in distribution.distributions])

        for skip in (2, 1):
            calls['level_loads'] += 1
            original, observed, model, initial, ep, static = core.build_original_api(jax, jnp, fixed['level'], skip)
            if original == observed or observed == original:
                raise ContractFailure('STATIC_ENV_CACHE_ALIAS')
            calls['environment_resets'] += 1
            obs0, state0 = original.reset(key, ep, override_reset_state=initial)
            calls['environment_resets'] += 1
            obs1, state1 = observed.reset(key, ep, override_reset_state=initial)
            checks.append(arrays_equal(f'reset_skip{skip}', (obs0, state0), (obs1, state1)))
            if obs0.shape != (679,) or obs0.dtype != jnp.float32:
                raise ContractFailure('OBSERVATION_LAYOUT')
            for index, observation in enumerate((jnp.zeros((679,), jnp.float32), jnp.linspace(-0.1, 0.1, 679, dtype=jnp.float32), obs0)):
                for label in core.ARMS:
                    calls['original_model_applies'] += 1
                    _, distribution, _value = model.apply(trees[label], None, (observation, jnp.asarray(False)))
                    actual = jnp.concatenate([d.logits for d in distribution.distributions])
                    calls['manual_actor_applies'] += 1
                    expected = manual_actor(trees[label], observation)
                    finite('actor_logits', actual)
                    checks.append(arrays_equal(f'actor_skip{skip}_{index}_{label}', actual, expected))
                    calls['distribution_samples'] += 1
                    calls['categorical_component_samples'] += 6
                    action = np.asarray(distribution.sample(seed=jax.random.fold_in(key, index)))
                    if action.shape != (6,) or any(not (0 <= int(a) < n) for a, n in zip(action, core.ACTION_DIMS)):
                        raise ContractFailure('CATEGORICAL_LAYOUT')
            # Fixed engine actions, independent of all three candidate scores.
            for tick in range(8):
                action = jnp.asarray([(tick + k) % n for k, n in enumerate(core.ACTION_DIMS)], jnp.int32)
                step_key = jax.random.fold_in(key, tick)
                old_last_distance = state0.last_distance
                calls['environment_steps'] += 1
                calls['physics_substeps'] += skip
                left = original.step(step_key, state0, action, ep)
                calls['environment_steps'] += 1
                calls['physics_substeps'] += skip
                right = observed.step(step_key, state1, action, ep)
                finite('engine', right)
                observed_info = dict(right[4])
                sparse = observed_info.pop('paired_sparse_reward')
                checks.append(arrays_equal(f'engine_skip{skip}_{tick}', left, (*right[:4], observed_info)))
                shaping = -(right[4]['distance'] - old_last_distance) * ep.dense_reward_scale
                shaping = jnp.nan_to_num(shaping, nan=0.0, posinf=0.0, neginf=0.0)
                reconstructed = sparse + jax.lax.select(old_last_distance == -1, jnp.asarray(0.0, jnp.float32), shaping)
                checks.append(arrays_equal(f'shaping01_skip{skip}_{tick}', right[2], reconstructed))
                state0, state1 = left[1], right[1]
            if skip == 2:
                # One raw-PPO diagnostic full-loop invocation qualifies the
                # actual 256-step compiled entry. It is not a quality estimate.
                episode = core.build_single_episode(jax, jnp, observed, model, initial, ep)
                calls['combined_episode_attempts'] += 1
                put_json(root / 'COMBINED_EPISODE_INTENT.json', {'arm': 'raw_ppo', 'frame_skip': 2, 'diagnostic_key': 0, 'horizon': 256})
                completed = episode(trees['raw_ppo'], key, jnp.asarray(0, jnp.uint32))
                completed = jax.device_get(completed)
                count = int(completed[2])
                if not 1 <= count <= 256:
                    raise ContractFailure('COMBINED_EPISODE_TICK_COUNT')
                calls['combined_episode_completed'] += 1
                calls['environment_resets'] += 1
                calls['original_model_applies'] += count
                calls['environment_steps'] += count
                calls['physics_substeps'] += 2 * count
                calls['distribution_samples'] += count
                calls['categorical_component_samples'] += 6 * count
                trace = {k: np.asarray(v)[:count] for k, v in completed[4].items()}
                # Retain returned diagnostic bytes before any finite rejection.
                # RETURNED is not a successful semantic qualification receipt.
                np.savez_compressed(root / 'FIXED_DIAGNOSTIC_TRACE.npz', **trace)
                put_json(root / 'COMBINED_EPISODE_RETURNED.json', {'completed_ticks': count, 'terminal_flags': trace['flags_goal_red_nan_inf_timeout'][-1].tolist(), 'quality_benchmark': False, 'finite_gate_evaluated': False})
                finite('combined_episode', completed)
                put_json(root / 'COMBINED_EPISODE_COMPLETE.json', {'completed_ticks': count, 'terminal_flags': trace['flags_goal_red_nan_inf_timeout'][-1].tolist(), 'quality_benchmark': False})
            put_json(root / f'CHECKS_FRAME_SKIP_{skip}.json', checks)
        if gpu_fds():
            raise ContractFailure('GPU_DESCRIPTOR_AFTER_QUALIFICATION')
        origins = {}
        for name in ('jax', 'jaxlib', 'flax', 'numpy', 'jax2d', 'jaxgl', 'kinetix'):
            module = importlib.import_module(name)
            if module.__file__:
                origins[name] = stable_pin(Path(module.__file__).resolve())
        profile = mapped_file_profile(limit['mapped_file_hash_bytes'])
        profile.update(schema='hepta.car.actual_cpu_numeric_profile.v1', python=sys.version, python_runtime_flags=actual_python_flags,
                       python_executable=protocol['python_executable_pin'], modules=origins,
                       dependency_lock_pin=protocol['dependency_lock_pin'], installed_files_pin=installation['installed_files_pin'],
                       backend=jax.default_backend(), device_kinds=[d.device_kind for d in jax.devices()],
                       x64=jax.config.x64_enabled, matmul_precision=str(jax.config.jax_default_matmul_precision),
                       prng_impl=str(jax.config.jax_default_prng_impl), gpu_fds=gpu_fds(),
                       affinity=sorted(os.sched_getaffinity(0)), environment=protocol['required_environment'])
        profile_pin = put_json(root / 'NUMERIC_PROFILE.private.json', profile)
        result.update(accepted=True, checks=checks, numeric_profile_pin=profile_pin, actual_F32_words_pin=words_pin)
    except BaseException as exc:
        result.update(accepted=False, error_type=type(exc).__name__, error=str(exc)[:3000])
    finally:
        result.update(calls=calls, incomplete_combined_loop_execution_unknown=calls['combined_episode_attempts'] != calls['combined_episode_completed'])
        try:
            result['source_after'] = verify_sources(protocol)
            for entry in inputs['files']:
                verify_pin(entry, 4194304)
            for entry in manifest['files']:
                verify_pin(entry)
            result['output_bytes'] = directory_size(root, limit['directory_bytes'])
        except BaseException as exc:
            result.update(accepted=False, terminal_closure_error=type(exc).__name__ + ':' + str(exc))
        signal.setitimer(signal.ITIMER_REAL, 0)
        result.update(wall_seconds=time.monotonic() - start, aggregate_cpu_seconds=cpu_total() - cpu_start,
                      parent_peak_rss_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
                      child_peak_rss_bytes=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * 1024,
                      internal_cost_scope='Includes preflight and terminal identity closure; excludes final RESULT serialization/write. Owner receipt covers full launch-to-exit.')
        if result['wall_seconds'] > limit['wall_seconds'] or result['aggregate_cpu_seconds'] > limit['cpu_seconds'] or result['parent_peak_rss_bytes'] > limit['rss_bytes']:
            result.update(accepted=False, final_resource_gate='FAILED')
        outcome = put_json(root / 'RESULT.json', result)
        print(json.dumps({'accepted': result['accepted'], 'result_pin': outcome, 'calls': calls, 'quality_benchmark': False}))
    return 0 if result['accepted'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
