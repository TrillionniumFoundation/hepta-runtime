#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise the ordinary source-bound helper selection and original builder."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import traceback
import types


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def write(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write('\n')


def qualify(args):
    root = args.runtime.resolve(strict=True)
    output = args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists(), 'fresh ordinary output required')
    output.mkdir(mode=0o700)
    expected = {'commit': args.runtime_commit, 'tree': args.runtime_tree}
    def git(*words):
        return subprocess.check_output(['git', '--no-replace-objects', '-C', str(root), *words], timeout=30)
    require({'commit': git('rev-parse', 'HEAD').decode().strip(),
             'tree': git('rev-parse', 'HEAD^{tree}').decode().strip()} == expected
            and not git('status', '--porcelain=v1', '--untracked-files=all'), 'exact clean Runtime source required')
    prefix = git('rev-parse', '--show-prefix').decode().strip()
    sys.path.insert(0, str(root / 'scripts'))
    from public_current_member_compiler import CurrentPublicCompiler, read
    name = 'scripts/public_hia_service_build.py'
    raw = read(root / name)
    require(raw == git('show', 'HEAD:' + prefix + name), 'ordinary selector differs from Git')
    ordinary = types.ModuleType('_captured_ordinary_service_build')
    ordinary.__file__ = str(root / name)
    exec(compile(raw, str(root / name), 'exec', dont_inherit=True), ordinary.__dict__)
    require(read(root / name) == raw, 'ordinary selector changed during execution')
    report = {'schema': 'hepta.runtime.ordinary-current-helper-qualification.v2', 'passed': False,
              'runtime_source': expected, 'actual_ordinary_selector': {'path': name, **pin(raw)},
              'scope': {'component': 'linux-service-status-helper', 'ordinary_component_construction': True,
                        'public_route_qualified': False, 'installed_service_activated': False,
                        'whole_runtime_replaced': False, 'historical_qualification_transferred': False}}
    try:
        compiler = CurrentPublicCompiler(root, args.hepta, args.cold, output / 'compiler',
            expected_runtime_commit=args.runtime_commit, expected_runtime_tree=args.runtime_tree,
            expected_hepta_commit=args.hepta_commit, expected_hepta_tree=args.hepta_tree,
            compiler_profile=args.compiler_profile,
            g3_baseline=args.g3_baseline, g3_generations=args.g3_generations)
        require(type(compiler) is CurrentPublicCompiler and compiler._v2 is True
                and compiler.runtime_tuple == expected and len(compiler.binding['sources']) == 3528,
                'complete named current Runtime compiler required')
        profile, selected = ordinary.load_selected_helper_profile(root, compiler, args.helper_profile)
        require(selected == {'path': args.helper_profile, 'bytes': 17685,
                            'sha256': 'db333b3da403530f274c4b94ab846591933715b6291c31cd01d660c793dfeab2'},
                'original actual qualified profile identity differs')
        require(profile['qualification_runtime_source'] == {
            'commit': '66dfd91b9447e1a858a914790bc7e2389d76ecd0',
            'tree': '996e2ff8097421c20ffd885817b0035605c4b7b5'}, 'profile qualification provenance was rewritten')
        helper = ordinary.selected_service_helper(root, compiler)
        require(helper.SELF == 'scripts/public_current_service_helper_g3.py', 'wrong ordinary helper branch')
        refusals = []
        for rejected in (None, 'native/current_service_helper_unbound.json',
                         'native/current_service_helper_03b2e88c_g3.json'):
            try:
                helper.build_current_service_helper(root, compiler, output, helper_image_profile=rejected)
            except ValueError as error:
                require(not (output / 'public-service-helper-current').exists()
                        and compiler.manifests == {}, 'refused selection launched a helper stage')
                refusals.append({'selection': rejected, 'type': type(error).__name__, 'message': str(error),
                                 'helper_stage_started': False})
            else:
                raise ValueError('ordinary helper accepted an unqualified selection')
        binary, built = helper.build_current_service_helper(root, compiler, output,
                                                          helper_image_profile=args.helper_profile)
        require(built['status'] == 'ACTUAL_COMPLETE_SOURCE_NATIVE_PASS'
                and built['runtime_source'] == expected and built['source_binding'] == pin(compiler.binding_raw)
                and built['fresh_module_compiles'] == built['runtime_hia_image_instances'] == 8
                and built['reused_native_images'] == 0
                and built['qualified_current_helper_image_profile'] == selected
                and built['all_original_native_qualification_bodies_executed'] is True,
                'ordinary construction did not execute its complete actual stages')
        results = {key: item['result'] for key, item in built['stages']['helper']['qualifications'].items()}
        images = helper.image_owner(compiler)
        require(images.qualifications(results) == profile['qualification'], 'ordinary native qualification domain differs')
        require(results['policy']['observations_sha256'] == profile['qualification_results']['policy']['observations_sha256']
                and results['observation']['files'] == profile['qualification_results']['observation']['files'],
                'ordinary original observations differ from the actual qualified baseline')
        require(pin(read(binary)) == profile['current']['helper'] == built['executable'], 'whole ordinary executable differs')
        require(len(built['processes']) == 2 and all(item['returncode'] == 0 for item in built['processes']),
                'both original ordinary stages must finish successfully')
        compiler._recheck()
        require(read(root / name) == raw and ordinary.load_selected_helper_profile(root, compiler, args.helper_profile)
                == (profile, selected), 'ordinary selection changed before terminal readback')
        report.update(passed=True, source_binding=pin(compiler.binding_raw), selected_profile=selected,
            retained_qualification_runtime=profile['qualification_runtime_source'], qualification=profile['qualification'],
            refusal_controls=refusals, executable=pin(read(binary)), original_stage_deadlines_seconds=[600, 600],
            build=built, ordinary_route_selection_executed=True)
    except BaseException:
        report['error'] = traceback.format_exc()
        raise
    finally:
        write(output / 'ORDINARY_QUALIFICATION.json', report)
    print(json.dumps({'passed': report['passed'], 'runtime_source': expected,
                      'qualification': report['qualification'], 'scope': report['scope']}), flush=True)


def main():
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'cold', 'output', 'g3-baseline', 'g3-generations'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('runtime-commit', 'runtime-tree', 'hepta-commit', 'hepta-tree', 'compiler-profile', 'helper-profile'):
        parser.add_argument('--' + name, required=True)
    qualify(parser.parse_args())


if __name__ == '__main__':
    main()
