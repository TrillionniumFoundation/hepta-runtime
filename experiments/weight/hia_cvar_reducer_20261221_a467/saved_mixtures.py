# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Convert complete saved PMFs with an explicit deterministic error budget."""
from collections import defaultdict
from fractions import Fraction as F
import gzip
import hashlib
import json
from pathlib import Path
import struct
from contract import MAX_MASS, MAX_LOSS, MAX_ROWS, SCALE, OUT_BYTES, pack, reference, signed


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def exact_cvar(losses, beta):
    remaining, value = beta, F(0)
    for loss, mass in sorted(losses.items(), reverse=True):
        take = min(remaining, mass)
        value += loss * take
        remaining -= take
    if remaining:
        raise ArithmeticError('Incomplete exact probability tail')
    return value / beta


def convert(losses, beta=F(1, 20)):
    if sum(losses.values(), F(0)) != 1 or any(p < 0 for p in losses.values()):
        raise ValueError('Invalid original PMF')
    atoms = sorted((x, p) for x, p in losses.items() if p)
    mass = MAX_MASS
    floors = [(p * mass).numerator // (p * mass).denominator for _, p in atoms]
    remainder = mass - sum(floors)
    order = sorted(range(len(atoms)), key=lambda i: (-(atoms[i][1] * mass - floors[i]), atoms[i][0]))
    if not 0 <= remainder < len(atoms):
        raise ArithmeticError('Largest remainder count')
    counts = floors[:]
    for i in order[:remainder]:
        counts[i] += 1
    qloss = [round(loss * SCALE) for loss, _ in atoms]
    if any(abs(x) > MAX_LOSS for x in qloss):
        raise ValueError('Loss outside fixed Q20 support')
    delta = max(abs(F(x, SCALE) - original) for x, (original, _) in zip(qloss, atoms))
    tv = sum((abs(p - F(m, mass)) for (_, p), m in zip(atoms, counts)), F(0)) / 2
    quantized_range = F(max(qloss) - min(qloss), SCALE)
    combined = defaultdict(int)
    for loss, count in zip(qloss, counts):
        if count:
            combined[loss] += count
    rows = sorted(combined.items(), reverse=True)
    if len(rows) > MAX_ROWS or sum(p for _, p in rows) != mass:
        raise ValueError('Unsupported converted distribution')
    wire = pack(rows, mass, beta.numerator, beta.denominator)
    status, expected = reference(wire, OUT_BYTES)
    if status:
        raise ArithmeticError('Converted data failed contract')
    words = struct.unpack('<16Q', expected)
    mean_error = delta + quantized_range * tv
    tail_error = delta + quantized_range * tv / beta
    mean_bounds = (F(signed(words[6]), SCALE) - mean_error, F(signed(words[7]), SCALE) + mean_error)
    tail_bounds = (F(signed(words[8]), SCALE) - tail_error, F(signed(words[9]), SCALE) + tail_error)
    true_mean = sum((x * p for x, p in atoms), F(0))
    true_tail = exact_cvar(dict(atoms), beta)
    if not mean_bounds[0] <= true_mean <= mean_bounds[1] or not tail_bounds[0] <= true_tail <= tail_bounds[1]:
        raise ArithmeticError('Outward approximation failed exact PMF')
    info = dict(original_atoms=len(atoms), native_rows=len(rows), integer_mass=mass,
                tail_mass=str(beta), total_variation_exact=str(tv), loss_rounding_exact=str(delta),
                quantized_range_exact=str(quantized_range), mean_error_bound_exact=str(mean_error),
                CVaR_error_bound_exact=str(tail_error), mean_loss_exact=str(true_mean), CVaR_loss_exact=str(true_tail),
                mean_loss_interval_exact=list(map(str, mean_bounds)), CVaR_interval_exact=list(map(str, tail_bounds)),
                mean_interval_width=float(mean_bounds[1] - mean_bounds[0]),
                CVaR_interval_width=float(tail_bounds[1] - tail_bounds[0]),
                exact_mean_contained=True, exact_CVaR_contained=True)
    return wire, info


def load_complete_fixed64(root):
    root = Path(root)
    manifest_raw = (root / 'OUTPUT_MANIFEST.json').read_bytes()
    entries = json.loads(manifest_raw)
    pins = {x['name']: x for x in entries}
    if len(pins) != len(entries):
        raise ValueError('Duplicate manifest paths')

    def read(name):
        raw = (root / name).read_bytes()
        if pin(raw) != {k: pins[name][k] for k in ('bytes', 'sha256')}:
            raise ValueError('Source bytes changed: ' + name)
        return raw

    result = json.loads(read('RESULT.json'))
    if result.get('completed') is not True:
        raise ValueError('Incomplete source study')
    worlds = sorted(k for k in pins if k.endswith('/EXACT_DETAILS.json.gz'))
    if len(worlds) != 64:
        raise ValueError('Expected exactly the saved fixed64')
    mixtures = defaultdict(lambda: defaultdict(lambda: F(0)))
    expected_keys = None
    for name in worlds:
        detail = json.loads(gzip.decompress(read(name)))
        keys = {(law, arm) for law, arms in detail.items() for arm in arms}
        if expected_keys is None:
            expected_keys = keys
        if keys != expected_keys:
            raise ValueError('Incomplete law/model family')
        for law, arms in detail.items():
            for arm, value in arms.items():
                payoff = defaultdict(lambda: F(0))
                for row in value['payoff']:
                    payoff[F(row['payoff'])] += F(row['mass'])
                if sum(payoff.values(), F(0)) != 1 or any(p < 0 for p in payoff.values()):
                    raise ValueError('Invalid saved world PMF')
                if sum((x * p for x, p in payoff.items()), F(0)) != F(value['values'][0]):
                    raise ValueError('Saved root value and PMF disagree')
                for reward, probability in payoff.items():
                    mixtures[(law, arm)][-reward] += probability / 64
    records = []
    for (law, arm), losses in sorted(mixtures.items()):
        wire, info = convert(losses)
        records.append(dict(name=law + '/' + arm, wire=wire, info=info))
    identity = dict(source_manifest=pin(manifest_raw), source_result=pin(read('RESULT.json')),
                    worlds=64, laws=sorted({k[0] for k in mixtures}), models=len({k[1] for k in mixtures}),
                    complete_world_distributions=64 * len(mixtures), mixture_distributions=len(mixtures),
                    equal_world_weight='1/64', source_paths=worlds,
                    role='retrospective arithmetic qualification on complete saved second64; no new quality experiment')
    return records, identity
