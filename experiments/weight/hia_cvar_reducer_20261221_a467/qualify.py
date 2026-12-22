# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import struct
import subprocess
import sys
import time
from contract import MAX_ROWS, MAX_MASS, MAX_LOSS, SCALE, OUT_BYTES, TARGET, pack, reference
from generate import source_text
from saved_mixtures import load_complete_fixed64


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def save(path, value):
    raw = value if isinstance(value, bytes) else (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    with path.open('xb') as f:
        f.write(raw)
    if path.read_bytes() != raw:
        raise RuntimeError('Readback differs')


def cases(actual):
    result = []

    def add(name, wire, kind, outlen=OUT_BYTES):
        status, expected = reference(wire, outlen)
        result.append(dict(name=name, wire=wire, expected=expected, status=status, kind=kind))

    for item in actual:
        add(item['name'], item['wire'], 'actual_saved_mixture')
    for x in (-MAX_LOSS, -3, -1, 0, 1, 3, MAX_LOSS):
        for p, q in ((1, 256), (1, 20), (256, 256)):
            add(f'constant_{x}_{p}_{q}', pack([(x, MAX_MASS)], MAX_MASS, p, q), 'boundary')
    for rows, mass, p, q, name in [
        ([(5, 1), (-5, 1)], 2, 1, 2, 'tail_mass_exact_boundary'),
        ([(5, 1), (-5, 2)], 3, 1, 2, 'fractional_boundary_atom'),
        ([(-1, 1), (-2, 2)], 3, 1, 1, 'negative_floor_ceil'),
        ([(MAX_LOSS, MAX_MASS - 1), (-MAX_LOSS, 1)], MAX_MASS, 256, 256, 'near_i63_positive_accumulator'),
        ([(MAX_LOSS, 1), (-MAX_LOSS, MAX_MASS - 1)], MAX_MASS, 256, 256, 'near_i63_negative_accumulator'),
        ([(0, 1)] * MAX_ROWS, MAX_ROWS, 1, 20, 'maximum_rows')]:
        add(name, pack(rows, mass, p, q), 'boundary')
    rng = random.Random(202612210467020)
    for i in range(192):
        n = rng.randrange(1, 65)
        rows = sorted([(rng.randrange(-MAX_LOSS, MAX_LOSS + 1), rng.randrange(1, 1 << 20)) for _ in range(n)], reverse=True)
        q = rng.randrange(1, 257)
        p = rng.randrange(1, q + 1)
        add('random_' + str(i), pack(rows, sum(w for _, w in rows), p, q), 'random_signed_distribution')
    good = pack([(2, 2), (-3, 3)], 5)
    mutations = [('magic', 0, 0), ('version', 8, 2), ('zero_rows', 16, 0), ('excess_rows', 16, MAX_ROWS + 1),
                 ('zero_mass', 24, 0), ('excess_mass', 24, MAX_MASS + 1), ('zero_tail', 32, 0),
                 ('tail_above_one', 32, 21), ('zero_denominator', 40, 0), ('large_denominator', 40, 257),
                 ('wrong_scale', 48, SCALE - 1), ('reserved', 56, 1), ('first_loss_positive_range', 64, MAX_LOSS + 1),
                 ('last_loss_i64_min', 80, 1 << 63), ('last_zero_mass', 88, 0), ('last_mass_too_large', 88, 6),
                 ('total_mass_too_large', 88, 4), ('total_mass_missing', 24, 6), ('unsorted_last_loss', 80, 3)]
    for name, offset, value in mutations:
        wire = bytearray(good)
        struct.pack_into('<Q', wire, offset, value)
        add(name, bytes(wire), 'refusal')
    for name, wire, outlen in [('short_header', good[:63], OUT_BYTES), ('short_body', good[:-1], OUT_BYTES),
                               ('long_body', good + b'\0', OUT_BYTES), ('short_output', good, OUT_BYTES - 1), ('empty_output', good, 0)]:
        add(name, wire, 'refusal', outlen)
    return result


def main(args):
    sys.set_int_max_str_digits(500000)
    started, cpu = time.monotonic_ns(), time.process_time_ns()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    own = Path(__file__).resolve().parent
    source = source_text().encode()
    if source != (own / 'loss_tail.hepta').read_bytes():
        raise ValueError('Generated source mismatch')
    actual, identity = load_complete_fixed64(args.study)
    frozen = cases(actual)
    compiler = args.compiler.resolve()
    head = subprocess.check_output(['git', '-C', str(compiler), 'rev-parse', 'HEAD'], text=True).strip()
    if head != '10ffde1cc407f6779fb42a575ddc14edc8a14b95':
        raise ValueError('Unexpected compiler revision')
    if subprocess.check_output(['git', '-C', str(compiler), 'status', '--porcelain', '--untracked-files=no']):
        raise ValueError('Modified compiler source')
    helpers = [own.parent / 'hia_support_edit_reachability_20261221_0b80/source/hia_builder.py',
               own.parent / 'hia_policy_step_gate_20261221_a467/native_buffers.py']
    helper_pins = {str(p.relative_to(own.parent)): pin(p.read_bytes()) for p in helpers}
    source_files = [own / name for name in ('contract.py', 'generate.py', 'saved_mixtures.py', 'qualify.py', 'loss_tail.hepta')]
    source_pins = {p.name: pin(p.read_bytes()) for p in source_files}
    protocol = dict(schema='hepta.hia-integer-loss-tail.v1', compiler_commit=head, sources=source_pins,
                    helpers=helper_pins, source_study=identity, cases=len(frozen),
                    quantization=dict(mass=MAX_MASS, scale=SCALE, rounding='nearest ties to even',
                                      mass_allocation='largest remainder; original exact loss ascending tie break',
                                      tail_mass='1/20', bound='delta + quantized_range * TV / beta'),
                    reference='Python Fraction PMF truncated at exact tail mass; signed rational floor and ceil',
                    new_model_forwards=0, BP_steps=0, new_samples=0,
                    scope='Native bounded distribution arithmetic plus exact host input-error enclosure; no production objective or source authentication')
    save(output / 'PROTOCOL.json', protocol)
    save(output / 'ACTUAL_MIXTURE_BOUNDS.json', {x['name']: x['info'] for x in actual})
    manifest = []
    for i, c in enumerate(frozen):
        save(output / f'{i:03d}.input.bin', c['wire'])
        save(output / f'{i:03d}.expected.bin', c['expected'])
        manifest.append({k: c[k] for k in ('name', 'kind', 'status')} | dict(wire=pin(c['wire']), expected=pin(c['expected'])))
    save(output / 'FROZEN_CASES.json', manifest)
    save(output / 'SOURCE.hepta', source)
    sys.path.insert(0, str(compiler))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine
    program = assemble_program(source)
    machine = emit_program_machine(program, foreign_buffer_exports=((TARGET, 1 << 20),))
    save(output / 'CORE.json', program.canonical_bytes)
    save(output / 'MACHINE.o', machine.object_bytes)
    commands = []
    build = compile_program_machine(machine, program=program, output=output / 'loss_tail.so', linker='/usr/bin/ld',
                                    timeout_seconds=30, command_log=commands)
    save(output / 'BUILD.json', build)
    save(output / 'LINK_COMMANDS.json', commands)
    if set(build['binary_inventory']['unresolved_imports']) - {'abort'}:
        raise RuntimeError('Unexpected native import')
    spec = importlib.util.spec_from_file_location('cvar_native_buffers', helpers[1])
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    native = module.Native(output / 'loss_tail.so', TARGET)
    observed = []
    for c in frozen:
        r = native.call(c['wire'], c['expected'])
        passed = r['return_u64'] == c['status'] and r['abi_high_word'] == 0 and r['input_unchanged'] and r['complete_output_and_canaries_match']
        observed.append(dict(name=c['name'], kind=c['kind'], passed=passed, **r))
        if not passed:
            save(output / 'FAILED_CALLS.json', observed)
            raise ArithmeticError('Native mismatch: ' + c['name'])
    save(output / 'CALLS.json', observed)
    if source_pins != {p.name: pin(p.read_bytes()) for p in source_files} or helper_pins != {str(p.relative_to(own.parent)): pin(p.read_bytes()) for p in helpers}:
        raise ValueError('Source changed during qualification')
    if subprocess.check_output(['git', '-C', str(compiler), 'status', '--porcelain', '--untracked-files=no']):
        raise ValueError('Compiler source changed')
    loaded = {}
    for name, module in tuple(sys.modules.items()):
        path = getattr(module, '__file__', None)
        if path:
            path = Path(path).resolve()
            if path.is_relative_to(compiler) and path.is_file():
                loaded[str(path.relative_to(compiler))] = pin(path.read_bytes())
    save(output / 'LOADED_COMPILER_FILES.json', loaded)
    result = dict(completed=True, cases=len(observed), passed=sum(r['passed'] for r in observed),
                  refusals=sum(c['status'] != 0 for c in frozen), actual_mixtures=len(actual),
                  actual_world_distributions=identity['complete_world_distributions'],
                  largest_mean_interval_width=max(x['info']['mean_interval_width'] for x in actual),
                  largest_CVaR_interval_width=max(x['info']['CVaR_interval_width'] for x in actual),
                  all_exact_saved_metrics_enclosed=True, native_library=pin((output / 'loss_tail.so').read_bytes()),
                  native_call_wall_ns=sum(r['call_wall_ns'] for r in observed), CPU_ns=time.process_time_ns()-cpu,
                  wall_ns=time.monotonic_ns()-started, compiler_commit=head, new_model_forwards=0, BP_steps=0,
                  production_adoption=False, live_MCP_deployment=False)
    save(output / 'RESULT.json', result)
    print(json.dumps(result), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    for key in ('study', 'compiler', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    main(parser.parse_args())
