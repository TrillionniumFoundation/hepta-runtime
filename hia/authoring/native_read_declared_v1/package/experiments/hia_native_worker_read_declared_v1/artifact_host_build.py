"""Run the unchanged artifact author with explicit tools and a bounded owner.

This hosted build step preserves the original template and HIA output. It
uses the existing 20/3 descendant owner and grants no whole Worker authority.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import argparse
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import traceback
ROOT = _package_context.current().core_root
if __package__ in (None, ''):
    sys.path.insert(0, str(ROOT))
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
from experiments.hia_native_worker_read_declared_v1 import current_profile as current
require, canonical = (current.require, current.canonical)
SCHEMA = 'hepta.hia.declared-artifact-host-build.v1'
TOOLS = ('as', 'objcopy', 'nm', 'objdump')
HIA = tuple(('examples/hia_bootstrap/artifact_publication_' + role + '.hepta' for role in ('policy', 'packer')))
EXTENSIONS = tuple(('experiments/hia_native_worker_read_declared_v1/' + name for name in ('__init__.py', 'artifact_host_build.py', 'current_profile.py', 'CURRENT_CORE_PINS.json'))) + ('experiments/hia_native_worker_release_recovery_v1/__init__.py', 'experiments/hia_native_worker_release_recovery_v1/source_admission.py')
PRODUCTS = ('policy.hepta', 'packer.hepta', 'template.bin', 'holes.json')

def read(path, maximum=2 << 20):
    return admission.read_regular(Path(path), max_bytes=maximum)

def save(path, raw, mode=384):
    with Path(path).open('xb') as stream:
        stream.write(raw)
    Path(path).chmod(mode)

def extensions():
    return {name: admission.pin(read(_package_context.mapped_input(ROOT, name))) for name in EXTENSIONS}

def capture_tools(folder):
    tools = {}
    (folder / 'tools').mkdir(mode=448)
    for name in TOOLS:
        selected = Path('/usr/bin') / name
        resolved = selected.resolve(strict=True)
        raw = read(resolved, 16 << 20)
        require(raw.startswith(b'\x7fELF') and os.access(resolved, os.X_OK), 'fixed host tool is not an executable ELF: ' + name)
        captured = folder / 'tools' / name
        save(captured, raw, 320)
        tools[name] = {'selected': str(selected), 'resolved': str(resolved), 'captured': str(captured), **admission.pin(raw)}
    recheck_tools(folder, tools)
    return tools

def recheck_tools(folder, tools):
    require(type(tools) is dict and set(tools) == set(TOOLS), 'complete fixed host tools required')
    for name in TOOLS:
        row = tools[name]
        require(type(row) is dict and set(row) == {'selected', 'resolved', 'captured', 'bytes', 'sha256'} and (row['selected'] == '/usr/bin/' + name) and (row['captured'] == str(folder / 'tools' / name)) and (str(Path(row['selected']).resolve(strict=True)) == row['resolved']), 'fixed host tool selection changed')
        expected = {key: row[key] for key in ('bytes', 'sha256')}
        require(admission.pin(read(row['resolved'], 16 << 20)) == expected and admission.pin(read(row['captured'], 16 << 20)) == expected and (Path(row['captured']).stat().st_mode & 511 == 320), 'fixed host tool bytes or permissions changed')

class PinnedCommands:
    """The unchanged author can call only these four captured absolute files."""

    def __init__(self, folder, tools):
        self.folder, self.tools, self.calls = (folder, tools, [])

    def invoke(self, command, *, text=False):
        require(type(command) is list and command and (command[0] in TOOLS) and all((type(value) is str and value and ('\x00' not in value) for value in command)), 'unbound artifact author command')
        recheck_tools(self.folder, self.tools)
        name = command[0]
        row = {'tool': name, 'original_command': list(command), 'command': [self.tools[name]['captured'], *command[1:]], 'tool_identity': {key: self.tools[name][key] for key in ('bytes', 'sha256')}}
        self.calls.append(row)
        result = subprocess.run(row['command'], stdin=subprocess.DEVNULL, capture_output=True, check=False, env={'PATH': '', 'LC_ALL': 'C'})
        row.update(returncode=result.returncode, stdout=admission.pin(result.stdout), stderr=admission.pin(result.stderr))
        primary = None
        try:
            require(len(result.stdout) <= 1 << 20 and len(result.stderr) <= 1 << 20, 'host author command output exceeds its bound')
            result.check_returncode()
        except BaseException as exc:
            primary = exc
            raise
        finally:
            failures = []
            for stream, raw in (('stdout', result.stdout), ('stderr', result.stderr)):
                name = 'host-call-' + str(len(self.calls) - 1).zfill(2) + '.' + stream
                row[stream + '_file'] = name
                try:
                    save(self.folder / name, raw)
                except BaseException as exc:
                    failures.append((stream + '-retention', exc))
            try:
                recheck_tools(self.folder, self.tools)
            except BaseException as exc:
                failures.append(('tool-recheck', exc))
            if failures:
                detail = '; '.join((stage + ': ' + repr(exc) for stage, exc in failures))
                if primary is not None:
                    primary.add_note('Artifact host command observations: ' + detail)
                else:
                    raise admission.SourceRefused(detail) from failures[0][1]
        return result.stdout.decode('utf-8') if text else result

    def run(self, command, **options):
        require(options == {'check': True, 'capture_output': True}, 'original assembler options changed')
        return self.invoke(command)

    def check_output(self, command, **options):
        require(options == {'text': True}, 'original inspection options changed')
        return self.invoke(command, text=True)

def imported_sources(baseline, frozen):
    observed = {}
    for name, module in tuple(sys.modules.items()):
        if not (name == 'hepta' or name.startswith(('hepta.', 'tools.', 'experiments.'))):
            continue
        filename = getattr(module, '__file__', None)
        require(filename is not None, 'repository author module has no source')
        path = Path(filename)
        require(path.is_absolute() and _package_context.contains_mapped_source(path, ROOT), 'foreign artifact author import')
        relative = _package_context.mapped_name(path, ROOT)
        if relative in baseline['core_files']:
            raw = admission.capture(ROOT, relative, baseline['core_files'][relative])
        else:
            require(relative in frozen, 'unbound artifact author source: ' + relative)
            raw = read(path)
            require(admission.pin(raw) == frozen[relative], 'artifact author extension changed')
        observed[relative] = admission.pin(raw)
    return observed

def retain(path, report, primary, failures):
    errors = list(failures)
    try:
        save(path, canonical(report))
    except BaseException as exc:
        errors.append(('report-retention', exc))
    if errors:
        detail = '; '.join((stage + ': ' + repr(exc) for stage, exc in errors))
        if primary is not None:
            primary.add_note('Artifact host build cleanup/source observations: ' + detail)
        else:
            raise admission.SourceRefused(detail) from errors[0][1]

def child(folder, expected):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_STACK, (8 << 20, 8 << 20))
    require(folder.is_absolute() and folder == Path.cwd() and (folder.resolve(strict=True) == folder), 'private artifact author directory required')
    request_raw = read(folder / 'request.json')
    require(admission.pin(request_raw)['sha256'] == expected, 'artifact author request changed')
    request = json.loads(request_raw, object_pairs_hook=admission.unique_object)
    baseline, baseline_raw = current.load_manifest()
    frozen, before = (extensions(), current.capture_core(ROOT, baseline))
    require(set(request) == {'schema', 'root', 'core', 'catalog', 'manifest', 'extensions', 'tools', 'python'} and request['schema'] == SCHEMA + '.request' and (request['root'] == str(ROOT)) and (request['core'] == current.CORE) and (request['catalog'] == current.CATALOG) and (request['manifest'] == admission.pin(baseline_raw)) and (request['extensions'] == frozen) and (canonical(request) == request_raw), 'closed artifact author request differs')
    python = Path(sys.executable).resolve(strict=True)
    require(request['python'] == {'path': str(python), **admission.pin(read(python, 32 << 20))}, 'artifact author interpreter differs')
    commands = PinnedCommands(folder, request['tools'])
    report = {'schema': SCHEMA, 'request_sha256': expected, 'passed': False, 'hosted_build': True, 'native_hia_executed': False, **{key: False for key in current.FALSE_BOUNDARIES}}
    primary = None
    try:
        recheck_tools(folder, request['tools'])
        from tools import generate_hia_artifact_publication as author
        from hepta.hia_agent_assembly import render_assembly
        imported_sources(baseline, frozen)
        original_subprocess = author.subprocess
        try:
            author.subprocess = commands
            policy = render_assembly(author.document()).encode()
            packer = render_assembly(author.document(author.packer_source(), 'artifact_publication_packer')).encode()
            prefix, holes = author.template()
        finally:
            author.subprocess = original_subprocess
        require([row['tool'] for row in commands.calls] == list(TOOLS) * 2, 'complete original artifact author command inventory differs')
        for path, raw in zip(HIA, (policy, packer)):
            require(raw == admission.capture(ROOT, path, baseline['core_files'][path]), 'original artifact author no longer reproduces current HIA')
        products = dict(zip(PRODUCTS, (policy, packer, prefix, canonical(holes))))
        for name, raw in products.items():
            save(folder / name, raw)
        report.update(passed=True, products={name: admission.pin(raw) for name, raw in products.items()}, original_author_unchanged=True, original_template_unchanged=True)
    except BaseException as exc:
        primary = exc
        report['error'] = traceback.format_exc()
        raise
    finally:
        errors = []
        try:
            recheck_tools(folder, request['tools'])
            require(current.capture_core(ROOT, baseline) == before and current.load_manifest()[1] == baseline_raw and (extensions() == frozen), 'artifact author source changed')
            report.update(source_after=True, loaded_sources=imported_sources(baseline, frozen))
        except BaseException as exc:
            report.update(source_after=False, passed=False)
            errors.append(('source-recheck', exc))
        report.update(host_tool_calls=commands.calls, cleanup_errors=[{'stage': stage, 'error': repr(exc)} for stage, exc in errors])
        retain(folder / 'author-result.json', report, primary, errors)

def author_template(folder):
    from tools.hia_selfhost_process_owner import run_owned
    from hepta.hia_module_compiler_v9_producer import completed_owner
    folder = Path(folder).absolute()
    folder.mkdir(mode=448)
    require(folder.resolve(strict=True) == folder, 'artifact author path traverses a symlink')
    baseline, baseline_raw = current.load_manifest()
    before, frozen = (current.capture_core(ROOT, baseline), extensions())
    tools = capture_tools(folder)
    python = Path(sys.executable).resolve(strict=True)
    interpreter = {'path': str(python), **admission.pin(read(python, 32 << 20))}
    request = {'schema': SCHEMA + '.request', 'root': str(ROOT), 'core': current.CORE, 'catalog': current.CATALOG, 'manifest': admission.pin(baseline_raw), 'extensions': frozen, 'tools': tools, 'python': interpreter}
    raw = canonical(request)
    save(folder / 'request.json', raw)
    report = {'schema': SCHEMA + '.owner', 'passed': False, 'request': admission.pin(raw), 'tools': tools, 'python': interpreter, 'qualification_seconds': 20, 'cleanup_seconds': 3, 'hosted_build': True, 'native_hia_executed': False}
    primary = None
    try:
        owner = run_owned(_package_context.current().forward_python([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--child', str(folder), '--request-sha256', admission.pin(raw)['sha256']]), cwd=folder, env={'PATH': '', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'}, stdout_path=folder / 'child.stdout', stderr_path=folder / 'child.stderr', receipt_path=folder / 'owner.json', qualification_seconds=20, cleanup_seconds=3)
        report['owner'] = owner
        require(completed_owner(owner), 'artifact host build owner did not complete successfully')
        saved_owner = read(folder / 'owner.json', 4 << 20)
        require(admission.pin(saved_owner)['sha256'] == owner.get('receipt_sha256') and all((owner.get(key) == value for key, value in json.loads(saved_owner).items())), 'original artifact build owner receipt differs')
        result_raw = read(folder / 'author-result.json')
        result = json.loads(result_raw, object_pairs_hook=admission.unique_object)
        require(result.get('schema') == SCHEMA and result.get('passed') is True and (result.get('request_sha256') == admission.pin(raw)['sha256']) and (result.get('source_after') is True) and (result.get('cleanup_errors') == []) and (result.get('native_hia_executed') is False) and all((result.get(key) is False for key in current.FALSE_BOUNDARIES)) and (set(result.get('products', {})) == set(PRODUCTS)) and ([row['tool'] for row in result.get('host_tool_calls', [])] == list(TOOLS) * 2), 'complete artifact host build observation required')
        products = {name: read(folder / name) for name in PRODUCTS}
        for call in result['host_tool_calls']:
            require(call['returncode'] == 0 and call['tool_identity'] == {key: tools[call['tool']][key] for key in ('bytes', 'sha256')}, 'original host command identity or exit differs')
            for stream in ('stdout', 'stderr'):
                filename = call[stream + '_file']
                require(Path(filename).name == filename and admission.pin(read(folder / filename)) == call[stream], 'original host command stream differs')
        require({name: admission.pin(value) for name, value in products.items()} == result['products'] and read(folder / 'child.stdout') == b'' and (read(folder / 'child.stderr') == b''), 'artifact author products or original streams differ')
        report.update(passed=True, author_result=admission.pin(result_raw), products=result['products'], host_tool_calls=result['host_tool_calls'], original_outputs_reconciled_after_ECHILD=True)
    except BaseException as exc:
        primary = exc
        report['error'] = traceback.format_exc()
        raise
    finally:
        errors = []
        try:
            recheck_tools(folder, tools)
            require(current.capture_core(ROOT, baseline) == before and current.load_manifest()[1] == baseline_raw and (extensions() == frozen) and (read(folder / 'request.json') == raw) and ({'path': str(python), **admission.pin(read(python, 32 << 20))} == interpreter), 'artifact host build inputs changed')
            report['source_after'] = True
        except BaseException as exc:
            report.update(source_after=False, passed=False)
            errors.append(('source-recheck', exc))
        report['cleanup_errors'] = [{'stage': stage, 'error': repr(exc)} for stage, exc in errors]
        retain(folder / 'component-result.json', report, primary, errors)
    return (products['template.bin'], json.loads(products['holes.json']), products, report)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--child', required=True, type=Path)
    parser.add_argument('--request-sha256', required=True)
    args = parser.parse_args()
    child(args.child, args.request_sha256)
if __name__ == '__main__':
    main()
