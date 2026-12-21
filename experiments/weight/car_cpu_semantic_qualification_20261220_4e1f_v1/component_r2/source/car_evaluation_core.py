"""UNEXECUTED component for a later independently frozen paired car experiment.

No framework imports occur at module import. No runnable experiment owner is
provided here. Runtime lock, qualification, source/input freeze and release are
prerequisites. This is not a reproduction of the unavailable author harness.
"""
import hashlib
from pathlib import Path
import re

ARMS = ('raw_ppo', 'rounded3sig_noedit', 'edited')
ACTION_DIMS = (3, 3, 3, 3, 2, 2)
AUTHOR_PPO_SHA = 'b0cdbccd5b4751d5a6dc4cb0deb18a036e6d08d71ad34802cea44dd26c6f4d11'
AUTHOR_EDITED_SHA = '610d62dbacdb16389f698cdf7d3bf39b185e410b8c6e03a1ac4833768066060a'

def actor_key(name):
    unit, field = name.split('.')
    suffix = 'kernel' if field == 'W' else 'bias'
    if unit == 'embed':
        return 'params/Dense_0/' + suffix
    if unit == 'actor_head':
        return 'params/GeneralActorCriticRNN_0/Dense_0/' + suffix
    return 'params/GeneralActorCriticRNN_0/DenseAndActivation_%d/Dense_0/%s' % (int(unit[5:]), suffix)

def parse_rounded_actor(np, prompt, original):
    """Same rounded-zero convention as the retained 2026-11-04 replay.

    The prompt establishes every numeric rounded value. Only the raw checkpoint
    supplies signs of rounded zeros. The target edited model is never consulted.
    """
    header = re.compile(r'^((?:embed|actor\d+|actor_head)\.[Wb]) \(([\d x]+)\), scale ([\deE+.-]+):[^\n]*\n', re.M)
    matches = list(header.finditer(prompt))
    out = {}
    for i, match in enumerate(matches):
        name, shape_text, scale = match.groups()
        shape = tuple(int(s.strip()) for s in shape_text.split('x'))
        segment = prompt[match.end():matches[i+1].start() if i+1 < len(matches) else len(prompt)].strip()
        if len(shape) == 2:
            rows = segment.splitlines()
            if len(rows) != shape[0]:
                raise ValueError('PROMPT_ROW_COUNT')
            integers = []
            for row_index, line in enumerate(rows):
                prefix, values = line.split(':', 1)
                row = [float(v) for v in values.split()]
                if int(prefix) != row_index or len(row) != shape[1]:
                    raise ValueError('PROMPT_ROW_LAYOUT')
                integers.extend(row)
        else:
            integers = [float(v) for v in segment.split()]
        shown = np.asarray(integers, dtype=np.float64).reshape(shape) * float(scale)
        rounded = np.round(original[actor_key(name)].astype(np.float64) / float(scale)) * float(scale)
        if not np.array_equal(shown, rounded):
            raise ValueError('PROMPT_ROUNDING_MISMATCH')
        out[name] = rounded
    if set(out) != {u + '.' + f for u in ('embed', 'actor0', 'actor1', 'actor2', 'actor3', 'actor4', 'actor_head') for f in ('W', 'b')}:
        raise ValueError('EXPECTED_14_ACTOR_TENSORS')
    return out

def load_three_parameters(np, jnp, unflatten_dict, ppo_path, edited_path, prompt_path, expected_rounded_word_hashes):
    """Future deterministic construction; this function has NOT been called."""
    for path, expected in ((ppo_path, AUTHOR_PPO_SHA), (edited_path, AUTHOR_EDITED_SHA)):
        if hashlib.sha256(Path(path).read_bytes()).hexdigest() != expected:
            raise ValueError('AUTHOR_ARCHIVE_IDENTITY')
    with np.load(ppo_path, allow_pickle=False) as z:
        original = {name: z[name].copy() for name in z.files}
    if len(original) != 26 or any(a.dtype != np.dtype('<f4') or not np.isfinite(a).all() for a in original.values()):
        raise ValueError('ORIGINAL_PPO_STORAGE')
    rounded = parse_rounded_actor(np, Path(prompt_path).read_text(), original)
    with np.load(edited_path, allow_pickle=False) as z:
        edited = {name: z[name].copy() for name in z.files}
    if set(edited) != set(rounded) or any(a.dtype != np.dtype('<f8') for a in edited.values()):
        raise ValueError('EDITED_STORAGE')
    for name, a in rounded.items():
        if hashlib.sha256(a.tobytes(order='C')).hexdigest() != expected_rounded_word_hashes[name]:
            raise ValueError('PRIOR_ROUNDED_F64_WORD_IDENTITY')
        if edited[name].shape != a.shape or not np.isfinite(edited[name]).all():
            raise ValueError('ACTOR_ARRAY_SHAPE_OR_FINITE')
    if sum(a.size for a in rounded.values()) != 171664:
        raise ValueError('ACTOR_PARAMETER_COUNT')
    raw_actor = {name: original[actor_key(name)] for name in rounded}
    trees, identities = {}, {}
    for label, actor in zip(ARMS, (raw_actor, rounded, edited)):
        full = dict(original)
        identities[label] = {'storage_to_common_F32': {}, 'original_critic_preserved': True}
        for name, value in actor.items():
            cast = np.asarray(value, dtype=np.float32)
            full[actor_key(name)] = cast
            identities[label]['storage_to_common_F32'][name] = {
                'shape': list(cast.shape), 'bytes': cast.nbytes,
                'sha256': hashlib.sha256(cast.tobytes(order='C')).hexdigest(),
            }
        trees[label] = unflatten_dict({tuple(k.split('/')): jnp.asarray(v, dtype=jnp.float32) for k, v in full.items()})
    return trees, identities

def build_original_api(jax, jnp, level_path, frame_skip):
    """Only callable after an explicit separately frozen runtime qualification."""
    from kinetix.environment.env import KinetixEnv, make_kinetix_env
    from kinetix.environment.spaces import ActionType, ObservationType
    from kinetix.models.actor_critic import ActorCriticSymbolicRNN
    from kinetix.util.saving import load_from_json_file

    if frame_skip not in (1, 2):
        raise ValueError('FROZEN_FRAME_SKIP_CHOICES')
    initial, static, env_params = load_from_json_file(str(level_path))
    if static.frame_skip != 2 or env_params.max_timesteps != 256:
        raise ValueError('ORIGINAL_LEVEL_CONTRACT')
    if float(env_params.dense_reward_scale) not in (0.1, 0.10000000149011612):
        raise ValueError('ORIGINAL_DENSE_REWARD_CONTRACT')
    static = static.replace(frame_skip=frame_skip)
    original_env = make_kinetix_env(ActionType.MULTI_DISCRETE, ObservationType.SYMBOLIC_FLAT,
        reset_fn=None, env_params=env_params, static_env_params=static, auto_reset=False)

    class ObservedEvents(KinetixEnv):
        # Kinetix's original equality is class-blind. Inherited @jax.jit methods
        # treat self as static, so this wrapper must have a distinct cache key.
        # Keep the original physical/reward methods and numerical graph intact.
        def __hash__(self):
            return hash(('hepta.car.sparse-metadata.v2', type(self), super().__hash__()))

        def __eq__(self, other):
            return type(self) is type(other) and super().__eq__(other)

        # Metadata-only extension. It must pass original-env parity qualification
        # before any evaluation, and is not claimed to be the author harness.
        def compute_reward_info(self, state, manifolds):
            sparse_reward, info = super().compute_reward_info(state, manifolds)
            return sparse_reward, dict(info, paired_sparse_reward=sparse_reward)

    observed_env = ObservedEvents(original_env.action_type, original_env.observation_type,
        static, reset_function=None, physics_engine=original_env.physics_engine, auto_reset=False)
    model = ActorCriticSymbolicRNN(action_dim=16, actor_depth=5, critic_depth=5,
        actor_width=128, critic_width=128, action_mode=ActionType.MULTI_DISCRETE,
        hybrid_action_continuous_dim=0, multi_discrete_number_of_dims_per_distribution=ACTION_DIMS,
        activation='tanh', recurrent=False, add_generator_embedding=False)
    # No model.init, randomized parameter initialization or policy optimization.
    return original_env, observed_env, model, initial, env_params, static

def build_single_episode(jax, jnp, env, model, initial, env_params):
    """Fixed-episode JIT, using the original Flax graph and categorical sampler.

    Same policy random keys across arms do not force identical sampled actions
    or post-action observations. Every arm follows its own resulting trajectory.
    The caller must treat any observed infinity as a whole-event numeric-contract
    failure, preserving partial outputs, not silently turn it into a scored loss.
    """
    def one(params, master_key, episode_index):
        ep_key = jax.random.fold_in(master_key, episode_index)
        reset_key = jax.random.fold_in(ep_key, 0)
        action_root = jax.random.fold_in(ep_key, 1)
        physics_root = jax.random.fold_in(ep_key, 2)
        observation, state = env.reset(reset_key, env_params, override_reset_state=initial)
        # Fixed upper-size histories; the host keeps complete traces only for
        # prespecified episode index zero, summaries/hashes for all others.
        history = {
            'observation': jnp.zeros((256, 679), jnp.float32),
            'categorical_distribution_logits': jnp.zeros((256, 16), jnp.float32),
            'action': jnp.zeros((256, 6), jnp.int32),
            'reward_native_01': jnp.zeros((256,), jnp.float32),
            'reward_counterfactual_02': jnp.zeros((256,), jnp.float32),
            'flags_goal_red_nan_inf_timeout': jnp.zeros((256, 5), jnp.bool_),
        }
        carry = (state, observation, jnp.asarray(0, jnp.int32), jnp.asarray(False), history)
        def condition(c):
            return (c[2] < 256) & ~c[3]
        def body(c):
            current, obs, tick, _, records = c
            _, policy, _unused_value = model.apply(params, None, (obs, jnp.asarray(False)))
            # The original distribution contains six independent categorical
            # components and internally splits the supplied key into six keys.
            action = policy.sample(seed=jax.random.fold_in(action_root, tick))
            logits = jnp.concatenate([d.logits for d in policy.distributions], axis=-1)
            nxt_obs, nxt, reward, engine_done, info = env.step(
                jax.random.fold_in(physics_root, tick), current, action, env_params)
            has_nan = jax.tree.reduce(jnp.logical_or,
                jax.tree.map(lambda a: jnp.isnan(a).any(), nxt), False)
            has_inf = jax.tree.reduce(jnp.logical_or,
                jax.tree.map(lambda a: jnp.isinf(a).any(), nxt), False)
            sparse = info['paired_sparse_reward']
            extra = -(info['distance'] - current.last_distance) * jnp.asarray(0.2, jnp.float32)
            extra = jnp.nan_to_num(extra, nan=0.0, posinf=0.0, neginf=0.0)
            reward02 = sparse + jax.lax.select(current.last_distance == -1, jnp.asarray(0.0, jnp.float32), extra)
            flags = jnp.asarray([info['GoalR'], sparse < 0, has_nan, has_inf,
                                 nxt.timestep >= env_params.max_timesteps])
            values = {'observation': obs, 'categorical_distribution_logits': logits, 'action': action,
                      'reward_native_01': reward, 'reward_counterfactual_02': reward02,
                      'flags_goal_red_nan_inf_timeout': flags}
            records = {name: data.at[tick].set(values[name]) for name, data in records.items()}
            return nxt, nxt_obs, tick + 1, engine_done | has_inf, records
        return jax.lax.while_loop(condition, body, carry)
    return jax.jit(one)

if __name__ == '__main__':
    raise SystemExit('PREPARED_ONLY: no runtime lock, qualification, frozen seed or quality execution release exists.')
