"""Observe the original word launcher using exact public source and actual baseline inputs.

This observer does not change the producer, native limits, installed bytes or authority.
"""
from __future__ import annotations
import argparse,ast,hashlib,json,os,re,stat,struct,sys,time,traceback,types
from pathlib import Path

OBSERVER_PIN={'bytes': 29786, 'sha256': '248248ff333339db1e53c96367631181523ba89c15d2a06df58b67248d8f8c92'}
B3={"bytes":628108,"sha256":"b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"}
B3_SOURCE="examples/hia_bootstrap/selfhost.hepta"
B3_SOURCE_PIN={"bytes":468872,"sha256":"30381e13a4a993d78d118169f4d5b91e6a6ac1dee4dc3adacc1d59b43a69da35"}

def initial(path,expected):
    path=Path(path)
    if not path.is_absolute() or path.parent.resolve(strict=True)!=path.parent:
        raise ValueError("canonical independent observer source required")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size!=expected["bytes"]:
            raise ValueError("fixed observer type or size differs")
        raw=b""
        while len(raw)<st.st_size:
            part=os.read(fd,min(65536,st.st_size-len(raw)))
            if not part:raise ValueError("fixed observer truncated")
            raw+=part
        stamp=lambda v:(v.st_dev,v.st_ino,v.st_mode,v.st_uid,v.st_gid,v.st_nlink,
                        v.st_size,v.st_mtime_ns,v.st_ctime_ns)
        if os.read(fd,1) or stamp(st)!=stamp(os.fstat(fd)) or stamp(st)!=stamp(path.lstat()) \
                or hashlib.sha256(raw).hexdigest()!=expected["sha256"]:
            raise ValueError("fixed observer origin changed")
        return raw
    finally:os.close(fd)

NATIVE_PIN = {'bytes': 31285, 'sha256': 'a54d1a091bc0147d4403efb905559b4dcbce0174fc41e87bef12cd73212bf968'}
CAPSULE_PIN = {'bytes': 45987, 'sha256': 'f7ec7e4812d92f3cf1df8b9eccc90475c266cb7c5b7338f70df1d757324500b2'}
WORD_SOURCE_PIN = {'bytes': 26576, 'sha256': '357d34e29eba597022c4e801b32e3e703b2883d90f91ffd9c38609557643e508'}
DERIVE_PIN = {'bytes': 15479, 'sha256': '18c2134e14138c7f9b1fe9b65e90b6d2b190aa53a0d3c10ec254cb02f23cf53f'}
ELF_SOURCE_PIN = {'bytes': 3726, 'sha256': '15643286a06cc8ba53fe0be8a0070528fe801cadc214cbe316d08ce0897ecf2a'}
SCHEMA = 'hepta.hia.declared-word-io-launcher-development.v1'
PROFILE = 'declared-retained-read-word-io-development-v1'
SLOTS = ('GENERATED_PROGRAMS.json', 'CURRENT_INVENTORY_INPUTS.json', 'READ_SET_INPUTS.json', 'CAPSULE_SOURCE_PINS.json')
PHASES = {'word_launcher': ('build_word_launcher', 25, 4, SCHEMA, PROFILE)}
HISTORICAL = 'experiments/hia_native_worker_read_recovery_v1/historical/'
AUTHORITY = 'examples/hia_bootstrap/worker_read_capsule.hepta'
PACKER = 'examples/hia_bootstrap/agent_read_launcher_packer.hepta'
MAGIC = b'HIARLK01'


def fixed_module(path, expected, name):
    raw = initial(path, expected)
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    return module, raw


def selected_functions(h, raw, path, names, bindings):
    tree = ast.parse(raw)
    selected = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    h.require([node.name for node in selected] == list(names)
              and all(not node.decorator_list and node.returns is None
                      and not getattr(node, 'type_params', ())
                      and all(arg.annotation is None for arg in
                              (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs,
                               *((node.args.vararg,) if node.args.vararg else ()),
                               *((node.args.kwarg,) if node.args.kwarg else ()))) for node in selected),
              'closed captured pure function selection differs')
    for node in selected:
        for default in (*node.args.defaults, *node.args.kw_defaults):
            if default is not None: ast.literal_eval(default)
    namespace = dict(bindings)
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(path), 'exec', dont_inherit=True), namespace)
    return types.SimpleNamespace(**{name: namespace[name] for name in names})


def selected_literals(h, raw, names):
    selected = {}
    for node in ast.parse(raw).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in names:
                h.require(name not in selected, 'duplicate captured literal')
                selected[name] = ast.literal_eval(node.value)
    h.require(set(selected) == set(names), 'complete captured literal selection required')
    return selected


def source_projection(h, inputs, context, core_rows, runtime_rows, manifest, capsule_observer):
    runtime = Path(context['runtime_root']); core = Path(context['core_root'])
    base = h.PACKAGE + h.LOGICAL
    sources = {}
    for name, expected in (('build_word_launcher.py', WORD_SOURCE_PIN), ('derive_launcher_word_io.py', DERIVE_PIN)):
        h.require({k: runtime_rows[base + name][k] for k in ('bytes', 'sha256')} == expected,
                  'independent complete Runtime source differs')
        sources[name] = inputs.read(runtime / (base + name), expected)
    original = inputs.read(runtime / (base + 'build_current_launcher.py'),
                           {k: runtime_rows[base + 'build_current_launcher.py'][k] for k in ('bytes', 'sha256')})
    selected = selected_literals(h, sources['derive_launcher_word_io.py'],
        ('SOURCE_PIN', 'SOURCE_HEADER', 'RESULT_HEADER', 'PROFILE', 'LOAD', 'STORE',
         'INLINE_INPUT_PIN', 'INLINE_F4_PIN', 'INLINE_F6_PIN', 'INLINE_SITES',
         'INLINE_CALL', 'INLINE_ORIGINAL_F6'))
    selected.update(re=re, admission=types.SimpleNamespace(pin=h.pin, SourceRefused=ValueError))
    author = selected_functions(h, sources['derive_launcher_word_io.py'], runtime / (base + 'derive_launcher_word_io.py'),
        ('require', 'functions', 'derive', 'verify_relation', 'digest_control_source',
         '_inline_fragment', '_inline_layout', 'inline_rotate_calls', 'verify_inline_relation',
         'derive_candidate', 'verify_candidate_relation'), selected)
    authority_raw = inputs.read(core / (HISTORICAL + AUTHORITY),
        {k: core_rows[HISTORICAL + AUTHORITY][k] for k in ('bytes', 'sha256')})
    packer_raw = inputs.read(core / (HISTORICAL + PACKER),
        {k: core_rows[HISTORICAL + PACKER][k] for k in ('bytes', 'sha256')})
    h.require(h.pin(sources['derive_launcher_word_io.py'][:5173]) ==
              {'bytes': 5173, 'sha256': '7d0990aba2a2fb078981144b1076ed30b3194fd0c956fed185ec5dc12cfe67e1'},
              'complete original word-I/O author prefix differs')
    word_predecessor = author.derive(authority_raw)
    predecessor_relation = author.verify_relation(authority_raw, word_predecessor)
    derived = author.derive_candidate(authority_raw)
    relation = author.verify_candidate_relation(authority_raw, derived)
    inline = relation['rotation_inline_relation']
    h.require(relation['schema'] == 'hepta.hia.retained-launcher-word-inline-relation.v1'
              and relation['word_io_relation'] == predecessor_relation
              and relation['original'] == h.pin(authority_raw)
              and relation['derived'] == h.pin(derived)
              and inline['word_predecessor'] == h.pin(word_predecessor)
              and inline['candidate'] == h.pin(derived)
              and inline['call_site_count'] == 10 and inline['fresh_ssa_values'] == 60
              and inline['operations_per_expansion'] == 7 and inline['added_control_flow_blocks'] == 0
              and inline['whole_byte_inverse'] is True and inline['original_function_retained'] is True
              and inline['checked_operation_order_unchanged'] is True
              and inline['original_effect_declaration'] == ['read', 'write', 'trap']
              and inline['resource_operations_in_expanded_body'] == []
              and all(inline[k] is False for k in
                      ('algorithm_or_constants_changed', 'authentication_policy_changed',
                       'existing_optimization_profile_used', 'fuel_equivalence_claimed',
                       'call_depth_equivalence_claimed', 'trace_equivalence_claimed',
                       'trap_source_location_equivalence_claimed', 'backend_refinement_proved',
                       'whole_worker_release_qualified'))
              and all(relation[k] is False for k in
                      ('sha256_algorithm_changed', 'authentication_policy_changed',
                       'backend_refinement_proved', 'whole_worker_release_qualified')),
              'closed captured local scalar relation or qualification boundary differs')
    digest = author.digest_control_source(derived)
    source_functions = selected_functions(h, sources['build_word_launcher.py'], runtime / (base + 'build_word_launcher.py'),
        ('digest_vectors',), {})
    original_functions = selected_functions(h, original, runtime / (base + 'build_current_launcher.py'),
        ('startup_cases',), {})
    elf_path = core / 'tools/hia_native_adapter_binding.py'
    h.require({k: core_rows['tools/hia_native_adapter_binding.py'][k] for k in ('bytes', 'sha256')} == ELF_SOURCE_PIN,
              'original ELF header source differs')
    elf_source = inputs.read(elf_path, ELF_SOURCE_PIN)
    elf = selected_functions(h, elf_source, elf_path, ('elf_header',), {'struct': struct})
    projection, prior_extensions = capsule_observer.pure_projection(h, inputs, runtime, runtime_rows, manifest)
    extensions = tuple(sorted(set(prior_extensions) | {h.LOGICAL + 'build_word_launcher.py', h.LOGICAL + 'derive_launcher_word_io.py'}))
    h.require(len(extensions) == 25, 'complete original word source closure differs')
    return {'derived': derived, 'digest_source': digest, 'packer_source': packer_raw, 'relation': relation,
            'digest_vectors': source_functions.digest_vectors, 'startup_cases': original_functions.startup_cases,
            'elf_header': elf.elf_header, 'capsule_projection': projection, 'capsule_extensions': prior_extensions,
            'extensions': extensions}


def admit_baseline(h, native, cap, inputs, directories, selected_report, selected_digest,
                   context, phase, core_rows, runtime_rows, source_rows, expected_runtime,
                   release_set, installed, capsule_path, output, installation_report, installation_digest):
    core = Path(context['core_root']); runtime = Path(context['runtime_root'])
    manifest, manifest_raw, inventory, inventory_raw, installation, installation_raw = cap.admit_manifests(
        h, inputs, phase, core, core_rows, expected_runtime)
    projected = source_projection(h, inputs, context, core_rows, runtime_rows, manifest, cap)
    for path in (release_set, installed, capsule_path):
        h.require(path.is_absolute() and path.resolve(strict=True) == path
                  and all(not path.is_relative_to(root) and not root.is_relative_to(path) for root in (core, runtime, output)),
                  'original installed inputs overlap source/output')
    raw_set, images, authority = cap.capture_installation(h, inputs, directories, release_set, installed,
                                                         manifest, projected['capsule_projection'])
    original_raw, original = native.checked_report(h, inputs, selected_report, selected_digest)
    prior_install, prior_install_build = cap.original_installation(h, inputs, directories,
        installation_report, installation_digest, context, phase, expected_runtime, source_rows,
        manifest, installation_raw, release_set, installed, output)
    h.require(prior_install_build['collection'] == h.pin(raw_set)
              and original.get('installation_report') == prior_install,
              'baseline capsule selected a different actual installation')
    h.require(original.get('schema') == 'hepta.audit.declared-native-read-original-component.v1'
              and original.get('status') == 'PASS' and original.get('phase') == 'capsule'
              and original.get('core') == h.CORE and original.get('runtime') == expected_runtime
              and original.get('source_rows') == source_rows
              and original.get('source_files') == {'core': len(core_rows), 'runtime': len(runtime_rows)}
              and original.get('package_map') == h.pin(inputs.read(context['package_map']))
              and original.get('native_execution_observed') is True and original.get('observed_native_call_count') == 31
              and original.get('original_outer_seconds') == 150 and original.get('cleanup_seconds') == 3
              and original.get('complete_source_unchanged') is True and original.get('evidence_errors') == []
              and all(original.get(k + '_after') is True for k in ('independent-inputs', 'component-directories', 'core-source', 'runtime-source'))
              and all(original.get(k) is False for k in ('native_qualification_inherited', 'live_executed', 'whole_worker_release_qualified', 'release_qualified')),
              'complete same-source baseline capsule observation required')
    folder = selected_report.parent
    h.require(selected_report.name == 'REPORT.json', 'original capsule report path required')
    inputs.read(folder / 'DRIVER.py', CAPSULE_PIN)
    prior_raw = inputs.read(folder / 'INPUTS.original.json', original['binding'])
    prior_context, _c, _r, cr, rr, prior_phase = h.admit(h.decode(prior_raw), inputs, output)
    h.require(cr == core_rows and rr == runtime_rows and prior_phase['phase'] == 'capsule'
              and prior_phase['files'] == phase['files']
              and all(prior_context[n] == context[n] for n in h.INPUT_NAMES if n not in ('phase_inputs', 'phase_inputs_sha256')),
              'baseline capsule source or G/I/R/C differs')
    products = folder / 'products'
    h.require(original['build']['path'] == str(products / 'BUILD.json')
              and capsule_path == products / 'capsule.bin', 'baseline capsule product path differs')
    build_raw = inputs.read(products / 'BUILD.json', {k: original['build'][k] for k in ('bytes', 'sha256')})
    h.require(inputs.read(folder / 'BUILD.json.original') == build_raw, 'baseline BUILD retention differs')
    build = h.decode(build_raw)
    tail = ['--core-source-root', str(core), '--release-set', str(release_set), '--installed-root', str(installed), '--output', str(products)]
    h.require(type(original.get('commands')) is list and len(original['commands']) == 1, 'one original capsule command required')
    native.prior_command(h, inputs, folder, original['commands'][0], h.module_argv(prior_context, 'build_current_capsule', tail), 150)
    observation = cap.validate_capsule(h, inputs, directories, build, prior_phase,
        {**prior_context, 'capsule_release_set': str(release_set), 'capsule_installed_root': str(installed)},
        core_rows, runtime_rows, products, manifest, manifest_raw, raw_set, images, authority,
        projected['capsule_projection'], projected['capsule_extensions'])
    h.require(original.get('native_observation') == observation, 'baseline actual capsule observation differs')
    raw_capsule = inputs.read(capsule_path, build['products']['capsule.bin'])
    bindings = {'release_set': {'path': str(release_set), **h.pin(raw_set)}, 'installed_root': str(installed),
                'capsule': {'path': str(capsule_path), **h.pin(raw_capsule)}, 'manifest': h.pin(manifest_raw),
                'original_authority': h.pin(authority), 'physical_files': {name: h.pin(raw) for name, raw in images.items()}}
    return {**projected, 'manifest': manifest, 'manifest_raw': manifest_raw, 'installation_raw': installation_raw,
            'raw_set': raw_set, 'images': images, 'authority': authority, 'raw_capsule': raw_capsule,
            'bindings': bindings, 'report': {'path': str(selected_report), **h.pin(original_raw)},
            'installation_report': prior_install, 'native_observation': observation}


def validate_packer_refusals(h, native, inputs, rows, products, packer, frame, runner):
    expected = [('empty', b'', native.CAPACITY, 0xffffffff), ('short-magic', MAGIC[:-1], native.CAPACITY, 0xffffffff),
                ('missing-authority', MAGIC, native.CAPACITY, 0xffffffff), ('wrong-magic', b'X' + frame[1:], native.CAPACITY, 0xffffffff),
                ('small-output', frame, 1, 0xfffffffe)]
    h.require(type(rows) is list and len(rows) == len(expected), 'all five original packer refusals required')
    folder = products / 'packer-refusals'; program_raw = inputs.read(packer)
    suffixes = ('.input.bin', '.output.bin', '.request.json', '.stdout.log', '.stderr.log', '.receipt.json')
    for row, (name, source, capacity, outcome) in zip(rows, expected):
        h.require(type(row) is dict and set(row) == {'case', 'expected_core_u32', 'output_bytes', 'original_wall_limit_seconds', 'receipt', 'members'}
                  and row['case'] == name and type(row['expected_core_u32']) is int and row['expected_core_u32'] == outcome
                  and type(row['output_bytes']) is int and row['output_bytes'] == capacity
                  and type(row['original_wall_limit_seconds']) is int and row['original_wall_limit_seconds'] == 20
                  and set(row['members']) == {name + s for s in suffixes}, 'closed packer refusal differs')
        saved = {s: inputs.read(folder / (name + s), row['members'][name + s]) for s in suffixes}
        receipt = h.decode(saved['.receipt.json']); child = h.decode(saved['.stdout.log'])
        request = h.decode(saved['.request.json']); limits = {**native.LIMITS, 'output_capacity': capacity}
        additions = {'case', 'input_sha256', 'input_bytes', 'artifact_sha256', 'format', 'runner_sha256', 'wall_elapsed_ns'}
        h.require(receipt == row['receipt'] and type(child) is dict and set(receipt) == set(child) | additions
                  and all(receipt.get(k) == v for k, v in child.items()) and saved['.input.bin'] == source
                  and saved['.output.bin'] == b'\xa5' * capacity and saved['.stderr.log'] == b'', 'original refusal bytes differ')
        h.require(request == {'format': 'flat-x86-64', 'image': str(packer), 'image_sha256': h.pin(program_raw)['sha256'],
                  'source': str(folder / (name + '.input.bin')), 'source_sha256': h.pin(source)['sha256'], 'capacity': capacity,
                  'workspace_size': native.CAPACITY, 'workspace_fill': 0, 'output': str(folder / (name + '.output.bin'))},
                  'original refusal request differs')
        h.require(receipt.get('case') == name and receipt.get('status') == 'returned' and receipt.get('format') == 'flat-x86-64'
                  and type(receipt.get('abi_status')) is int and receipt['abi_status'] == 0
                  and type(receipt.get('core_u32')) is int and receipt['core_u32'] == outcome
                  and type(receipt.get('result_u64')) is int and receipt['result_u64'] == outcome
                  and receipt.get('return_encoding') == 'zero-extended-u32' and receipt.get('source_unchanged') is True
                  and receipt.get('artifact_sha256') == receipt.get('image_sha256') == h.pin(program_raw)['sha256']
                  and receipt.get('input_sha256') == receipt.get('source_sha256') == h.pin(source)['sha256']
                  and type(receipt.get('input_bytes')) is int and receipt['input_bytes'] == len(source)
                  and receipt.get('runner_sha256') == runner and receipt.get('limits') == limits
                  and all(type(receipt['limits'][k]) is type(v) for k, v in limits.items())
                  and type(receipt.get('wall_elapsed_ns')) is int and receipt['wall_elapsed_ns'] > 0
                  and receipt.get('forbidden_compiler_modules_loaded') == []
                  and receipt.get('output_sha256') == h.pin(saved['.output.bin'])['sha256'], 'original bounded refusal outcome differs')
    return 5


def validate_startup(h, inputs, rows, products, executable, cases):
    expected = list(cases()); h.require(type(rows) is list and len(rows) == len(expected) == 7, 'all seven startup refusals required')
    folder = products / 'startup-refusals'
    for row, (name, args, diagnostic) in zip(rows, expected):
        request = {'args': [str(executable), *args], 'input': h.pin(b'{}'), 'timeout_seconds': 3, 'environment': {'PATH': ''}}
        request_raw = inputs.read(folder / (name + '.request.json'))
        record_raw = inputs.read(folder / (name + '.json'))
        stdout = inputs.read(folder / (name + '.stdout.bin')); stderr = inputs.read(folder / (name + '.stderr.bin'))
        h.require(h.decode(request_raw) == request and h.pretty(h.decode(request_raw)) == request_raw
                  and h.decode(record_raw) == row and h.pretty(row) == record_raw
                  and inputs.read(folder / (name + '.input.bin')) == b'{}'
                  and row.get('case') == name and all(row.get(k) == v for k, v in request.items())
                  and row.get('completed') is True and row.get('timed_out') is False
                  and type(row.get('returncode')) is int and row['returncode'] == 4
                  and row.get('retention_errors') == [] and 'error' not in row
                  and stdout == b'' and stderr == diagnostic
                  and row.get('stdout') == h.pin(stdout) and row.get('stderr') == h.pin(stderr), 'full original startup refusal differs')
    return 7


def validate_functional(h, cap, inputs, build, phase, context, runtime_rows, products, baseline, authority, digest, extensions):
    folder = products / 'functional-controls'
    value = build.get('functional_controls'); h.require(type(value) is dict and set(value) == {'owner', 'result', 'result_pin', 'original_outputs_reconciled_after_ECHILD'}, 'original functional owner envelope differs')
    baseline_path = Path(context['runtime_root']) / (h.PACKAGE + h.LOGICAL + 'CURRENT_CORE_PINS.json')
    baseline_raw = inputs.read(baseline_path, {k: runtime_rows[h.PACKAGE + h.LOGICAL + 'CURRENT_CORE_PINS.json'][k] for k in ('bytes', 'sha256')})
    python = Path(h.PYTHON).resolve(strict=True); interpreter = {'path': str(python), **h.pin(inputs.read(python))}
    request = {'schema': SCHEMA + '.request', 'root': context['core_root'], 'core': h.CORE, 'catalog': h.CATALOG_PIN,
               'manifest': h.pin(baseline_raw), 'extensions': extensions, 'relation': baseline['relation'], 'python': interpreter,
               'inputs': baseline['bindings'], 'images': {'authority': h.pin(authority), 'digest': h.pin(digest)}}
    request_raw = inputs.read(folder / 'request.json'); h.require(h.pretty(request) == request_raw, 'complete original functional request differs')
    for name, raw in (('authority', authority), ('digest', digest)):
        h.require(inputs.read(folder / (name + '.image.bin')) == raw, 'functional image bytes differ')
    owner = value['owner']; owner_raw = inputs.read(folder / 'owner.json'); owner_request_raw = inputs.read(folder / 'owner.json.request.json')
    owner_request = h.decode(owner_request_raw)
    h.require(h.completed(owner, 20) and owner.get('implementation_sha256') == h.OWNER_PIN['sha256']
              and h.pin(owner_raw)['sha256'] == owner.get('receipt_sha256')
              and h.pin(owner_request_raw)['sha256'] == owner.get('request_sha256')
              and h.decode(owner_raw) == {k: v for k, v in owner.items() if k not in ('receipt_sha256', 'supervisor_returncode')}, 'original functional owner bytes differ')
    argv = h.module_argv(context, 'build_word_launcher', ['--child', str(folder), '--request-sha256', h.pin(request_raw)['sha256']])
    h.require(owner_request.get('command') == argv and owner_request.get('cwd') == str(folder)
              and owner_request.get('env') == {'PATH': '', 'LC_ALL': 'C', 'PYTHONDONTWRITEBYTECODE': '1'}
              and owner_request.get('qualification_seconds') == 20 and owner_request.get('cleanup_seconds') == 3
              and type(owner_request.get('started_ns')) is int and type(owner_request.get('deadline_ns')) is int
              and owner_request['deadline_ns'] == owner_request['started_ns'] + 20_000_000_000, 'original functional argv/deadline differs')
    result_raw = inputs.read(folder / 'native-result.json', value['result_pin']); result = h.decode(result_raw)
    roles = {name: baseline['images'][name] for name in baseline['manifest']['role_names']}
    calls = cap.expected_native_calls(h, baseline['raw_capsule'], roles)
    h.require(value['original_outputs_reconciled_after_ECHILD'] is True and result == value['result'] and h.pretty(result) == result_raw
              and result.get('schema') == SCHEMA + '.native' and result.get('request_sha256') == h.pin(request_raw)['sha256']
              and result.get('passed') is True and result.get('source_after') is True and result.get('mappings_closed') is True
              and result.get('cleanup_errors') == [] and result.get('relation') == baseline['relation']
              and result.get('images') == request['images'] and result.get('original_inputs') == baseline['bindings']
              and result.get('original_authority_calls') == calls and result.get('candidate_authority_calls') == calls
              and all(result.get(k) is False for k in (*h.FALSE_FIELDS, 'capsule_issued', 'complete_role_set_loaded')), 'full original/candidate 31-control relation differs')
    for rows in (result['original_authority_calls'], result['candidate_authority_calls']):
        for row, expected in zip(rows, calls):
            h.require(set(row) == set(expected) and all(type(row[k]) is type(v) for k, v in expected.items())
                      and type(row['input']['bytes']) is int, 'authority result type differs')
    vectors = list(baseline['digest_vectors']()); rows = result.get('digest_calls')
    h.require(type(rows) is list and len(rows) == len(vectors) == 25, 'all original digest vectors required')
    for row, (name, body) in zip(rows, vectors):
        h.require(type(row) is dict and set(row) == {'name', 'input', 'result', 'digest', 'guards_unchanged', 'input_unchanged', 'image_unchanged', 'elapsed_ns'}
                  and row['name'] == name and row['input'] == h.pin(body) and type(row['input']['bytes']) is int
                  and type(row['result']) is int and row['result'] == 32 and row['digest'] == h.pin(body)['sha256']
                  and all(row[k] is True for k in ('guards_unchanged', 'input_unchanged', 'image_unchanged'))
                  and type(row['elapsed_ns']) is int and row['elapsed_ns'] >= 0, 'complete digest functional vector differs')
    h.require(inputs.read(folder / 'child.stdout') == inputs.read(folder / 'child.stderr') == b'', 'functional child streams differ')
    return {'original_authority_calls': 31, 'candidate_authority_calls': 31, 'digest_calls': 25,
            'request': h.pin(request_raw), 'owner': h.pin(owner_raw), 'owner_request': h.pin(owner_request_raw), 'native_result': h.pin(result_raw)}


def validate_word_build(h, native, cap, inputs, directories, build, phase, context, core_rows, runtime_rows,
                        products, compiler, generated_pin, baseline):
    h.require(cap.source_pin(h, h.LOGICAL + 'GENERATED_PROGRAMS.json', phase, core_rows, runtime_rows) == generated_pin,
              'independent actual generated source differs')
    snapshot = h.pin(h.pretty({n: {k: r[k] for k in ('bytes', 'sha256')} for n, r in core_rows.items()}))
    h.require(build.get('schema') == SCHEMA and build.get('profile') == PROFILE and build.get('core') == h.CORE
              and build.get('catalog') == h.CATALOG_PIN and build.get('passed') is True and build.get('phase') == 'completed'
              and build.get('source_after') is True and build.get('mappings_closed') is True and build.get('cleanup_errors') == []
              and build.get('retained_B3') == native.B3 and type(build.get('complete_core_source_files')) is int
              and build['complete_core_source_files'] == len(core_rows) and build.get('complete_core_snapshot') == snapshot
              and type(build.get('native_compile_or_pack_calls')) is int and build['native_compile_or_pack_calls'] == 4
              and build.get('source_relation') == baseline['relation'] and build.get('original_inputs') == baseline['bindings']
              and build.get('role_names') == baseline['manifest']['role_names']
              and build.get('platform') == baseline['manifest']['launcher_platform']
              and build.get('outer_argv') == list(cap.OUTER_ARGV)
              and build.get('full_elf_and_compiled_authority_checked') is True
              and all(build.get(k) is False for k in (*h.FALSE_FIELDS, 'capsule_issued', 'complete_role_set_loaded')), 'complete original word build relation differs')
    observed = native.validate_native_calls(h, inputs, build, products, compiler, core_rows['tools/hia_selfhost_child.py']['sha256'], 4)
    extensions = {name: cap.source_pin(h, name, phase, core_rows, runtime_rows) for name in baseline['extensions']}
    h.require(build.get('driver_sources') == extensions, 'complete word driver source closure differs')
    calls = build['native_calls']; names = ['word-io-authority', 'original-launcher-packer', 'word-io-launcher-pack', 'word-io-digest-control']
    h.require([row['case'] for row in calls] == names, 'four original compile/pack cases differ')
    paths = [Path(row['receipt']['produced_image']) for row in calls]
    images = [inputs.read(path, row['image']) for path, row in zip(paths, calls)]
    authority, packer, packed, digest = images
    frame = MAGIC + authority
    sources = [baseline['derived'], baseline['packer_source'], frame, baseline['digest_source']]
    expected_predecessors = [native.B3, native.B3, h.pin(packer), native.B3]
    for row, raw, predecessor in zip(calls, sources, expected_predecessors):
        h.require(row['source'] == h.pin(raw) and row['predecessor'] == predecessor, 'source-bound word compiler stage differs')
    for name, raw in (('worker_read_capsule_word_io.hepta', baseline['derived']), ('digest_control.hepta', baseline['digest_source'])):
        saved, _ = directories.member(products, name, h.pin(raw), 0o400)
        h.require(saved == raw, 'exact original derived source differs')
    executable = products / 'hia-agent-read-launcher'
    saved, _ = directories.member(products, executable.name, h.pin(packed), 0o500)
    header = bytearray(baseline['elf_header']()); h.require(len(header) == 176, 'canonical ELF header differs')
    struct.pack_into('<2Q', header, 96, len(packed), len(packed))
    platform = baseline['manifest']['launcher_platform']; start = 176 + platform['bytes']
    h.require(saved == packed and len(packed) == start + len(authority) and packed[:176] == bytes(header)
              and h.pin(packed[176:start]) == platform and packed[start:] == authority
              and build.get('executable') == {'path': str(executable), **h.pin(packed)}
              and build.get('authority') == h.pin(authority) and build.get('digest_control') == h.pin(digest), 'complete word ELF/platform/authority differs')
    packer_count = validate_packer_refusals(h, native, inputs, build.get('packer_refusals'), products, paths[1], frame, core_rows['tools/hia_selfhost_child.py']['sha256'])
    startup_count = validate_startup(h, inputs, build.get('startup_refusals'), products, executable, baseline['startup_cases'])
    controls = validate_functional(h, cap, inputs, build, phase, context, runtime_rows, products, baseline, authority, digest, extensions)
    return {'native_stage_observation': observed, 'native_compile_or_pack_calls': 4, 'packer_refusals': packer_count,
            'startup_refusals': startup_count, 'functional_controls': controls, 'executable': h.pin(packed),
            'authority': h.pin(authority), 'digest_control': h.pin(digest), 'source_relation': baseline['relation'],
            'baseline_capsule': baseline['report'], 'all_original_buffers_and_receipts_checked': True}


def main():
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--observer",type=Path,required=True)
    p.add_argument("--native-observer",type=Path,required=True)
    p.add_argument("--capsule-observer",type=Path,required=True)
    p.add_argument("--inputs",type=Path,required=True)
    p.add_argument("--inputs-sha256",required=True)
    p.add_argument("--runtime-commit",required=True)
    p.add_argument("--runtime-tree",required=True)
    p.add_argument("--authors-report",type=Path,required=True)
    p.add_argument("--authors-report-sha256",required=True)
    p.add_argument("--source-report",type=Path,required=True)
    p.add_argument("--source-report-sha256",required=True)
    p.add_argument("--phase",choices=tuple(PHASES),required=True)
    p.add_argument("--compiler",type=Path,required=True)
    p.add_argument("--installation-report",type=Path,required=True)
    p.add_argument("--installation-report-sha256",required=True)
    p.add_argument("--capsule-report",type=Path,required=True)
    p.add_argument("--capsule-report-sha256",required=True)
    p.add_argument("--release-set",type=Path,required=True)
    p.add_argument("--installed-root",type=Path,required=True)
    p.add_argument("--capsule",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    native,native_raw=fixed_module(a.native_observer,NATIVE_PIN,"word_original_native_observer")
    cap,capsule_raw=fixed_module(a.capsule_observer,CAPSULE_PIN,"word_baseline_capsule_observer")
    h,observer_raw=native.source_helper(a.observer)
    h.require(sys.flags.isolated and sys.dont_write_bytecode and sys.executable==h.PYTHON,
              "original isolated interpreter required")
    h.require(not os.environ.get("PYTHONPYCACHEPREFIX"),"ambient bytecode refused")
    output=a.output.absolute()
    h.require(output.parent.resolve(strict=True)==output.parent and not output.exists(),"new private evidence directory required")
    inputs=h.Inputs();directories=cap.Directories(h,inputs)
    config_raw=native.asserted_pin(h,inputs,a.inputs,a.inputs_sha256)
    config=h.decode(config_raw)
    for name in ("core_root","runtime_root"):
        root=Path(config["context"][name])
        h.require(root.is_absolute() and root.resolve(strict=True)==root
            and not output.is_relative_to(root) and not root.is_relative_to(output),"output overlaps frozen source")
    output.mkdir(mode=0o700);products=output/"products"
    started=time.monotonic_ns();primary=None;before=None;build_raw=None
    report={"schema":"hepta.audit.declared-native-read-original-component.v1","status":"STARTED",
      "phase":a.phase,"commands":[],"evidence_errors":[],"native_command_started":False,
      "native_execution_observed":False,"original_outer_seconds":150,"cleanup_seconds":3,
      "native_qualification_inherited":False,"live_executed":False,
      "whole_worker_release_qualified":False,"release_qualified":False}

    try:
        inputs.read(a.observer,OBSERVER_PIN)
        inputs.read(a.native_observer,NATIVE_PIN);inputs.read(a.capsule_observer,CAPSULE_PIN)
        report["observer_sources"]={"source":OBSERVER_PIN,"native":NATIVE_PIN,"capsule":CAPSULE_PIN}
        context,core,runtime,core_rows,runtime_rows,phase=h.admit(config,inputs,output)
        expected_runtime={"commit":a.runtime_commit,"tree":a.runtime_tree}
        h.require(all(h.digest(v,40) for v in expected_runtime.values())
            and context["expected_runtime_commit"]==a.runtime_commit
            and context["expected_runtime_tree"]==a.runtime_tree
            and type(phase) is dict and phase["phase"]==a.phase
            and set(phase["files"])==set(SLOTS),"explicit same-source phase selection differs")
        h.require({k:core_rows[B3_SOURCE][k] for k in ("bytes","sha256")}==B3_SOURCE_PIN,
                  "original retained compiler source differs")
        compiler=a.compiler
        h.require(compiler.is_absolute() and compiler.resolve(strict=True)==compiler
            and not compiler.is_relative_to(output),"canonical original retained compiler required")
        inputs.read(compiler,B3);inputs.read(core/B3_SOURCE,B3_SOURCE_PIN)
        report.update(core=h.CORE,runtime=expected_runtime,binding=h.pin(config_raw),
            source_rows={"core":h.pin(inputs.read(context["core_source_rows"])),
                         "runtime":h.pin(inputs.read(context["runtime_source_rows"]))},
            source_files={"core":len(core_rows),"runtime":len(runtime_rows)},
            retained_compiler={"path":str(compiler),**B3},package_map=h.pin(inputs.read(context["package_map"])))
        before={"core":h.snapshot(core,core_rows),"runtime":h.snapshot(runtime,runtime_rows)}
        h.save(output/"SOURCE_BEFORE.json",h.pretty(before))
        h.save(output/"DRIVER.py",inputs.read(Path(__file__).absolute()))
        h.save(output/"INPUTS.original.json",config_raw)
        h.save(output/"CORE_SOURCE_ROWS.original.json",inputs.read(context["core_source_rows"]))
        h.save(output/"RUNTIME_SOURCE_ROWS.original.json",inputs.read(context["runtime_source_rows"]))
        author_raw,author=native.checked_report(h,inputs,a.authors_report,a.authors_report_sha256)
        h.require(author.get("schema")=="hepta.audit.declared-native-read-source-gate.v1"
            and author.get("status")=="PASS" and author.get("action")=="authors" and author.get("group") is None
            and author.get("core")==h.CORE and author.get("runtime")==expected_runtime
            and author.get("core_source_rows")==report["source_rows"]["core"]
            and author.get("runtime_source_rows")==report["source_rows"]["runtime"]
            and author.get("programs")==12 and author.get("schema_partitions")==2
            and author.get("complete_source_unchanged") is True and len(author.get("commands",[]))==2,
            "same source requires complete actual 180/3 write/check")

        grow=phase["files"]["GENERATED_PROGRAMS.json"]
        generated=inputs.read(grow["path"],author["generated_programs"])
        h.require(author["generated_path"]==grow["path"]
            and h.pin(generated)=={k:grow[k] for k in ("bytes","sha256")},
            "actual generated bytes do not match this phase")
        base_context=dict(context);base_context.update(phase_inputs=None,phase_inputs_sha256=None)
        for mode,row in zip(("write","check"),author["commands"]):
            tail=["--"+mode,"--evidence",str(a.authors_report.parent/mode)]
            if mode=="check":tail+=["--expected-generated",grow["path"],"--expected-generated-sha256",grow["sha256"]]
            native.prior_command(h,inputs,a.authors_report.parent,row,h.module_argv(base_context,"refresh_sources",tail),180)
        control_raw,control=native.checked_report(h,inputs,a.source_report,a.source_report_sha256)
        expected_suites=[{"module":h.MODULE+n,"tests":c,"failures":0,"errors":0,"skipped":0}
                         for n,c in h.GROUPS[a.phase]]
        h.require(control.get("schema")==author["schema"] and control.get("status")=="PASS"
            and control.get("action")=="helper-controls" and control.get("group")==a.phase
            and control.get("binding")==h.pin(config_raw) and control.get("core")==h.CORE
            and control.get("runtime")==expected_runtime
            and control.get("core_source_rows")==report["source_rows"]["core"]
            and control.get("runtime_source_rows")==report["source_rows"]["runtime"]
            and control.get("suites")==expected_suites and control.get("tests")==PHASES[a.phase][1]
            and control.get("skipped")==0 and control.get("complete_source_unchanged") is True
            and len(control.get("commands",[]))==len(expected_suites),"complete original same-phase source controls required")
        for (name,count),row in zip(h.GROUPS[a.phase],control["commands"]):
            native.prior_command(h,inputs,a.source_report.parent,row,h.module_argv(context,name,["-v"]),90)
            h.validate_suite(inputs.read(a.source_report.parent/(row["label"]+".stderr"),row["stderr"]),count)
        report.update(authors_report={"path":str(a.authors_report),**h.pin(author_raw)},
            source_controls_report={"path":str(a.source_report),**h.pin(control_raw)},
            generated_programs={"path":grow["path"],**h.pin(generated)})
        owner_raw=inputs.read(core/h.OWNER,h.OWNER_PIN)
        owner=types.ModuleType("native_original_owned_process")
        owner.__file__=str(core/h.OWNER);sys.modules[owner.__name__]=owner
        exec(compile(owner_raw,owner.__file__,"exec",dont_inherit=True),owner.__dict__)
        baseline=admit_baseline(h,native,cap,inputs,directories,a.capsule_report,a.capsule_report_sha256,
            context,phase,core_rows,runtime_rows,report["source_rows"],expected_runtime,a.release_set,
            a.installed_root,a.capsule,output,a.installation_report,a.installation_report_sha256)
        report.update(baseline_capsule=baseline["report"],installation_report=baseline["installation_report"],
            original_inputs=baseline["bindings"],baseline_native_observation=baseline["native_observation"])
        tail=["--core-source-root",str(core),"--compiler",str(compiler),"--release-set",str(a.release_set),
              "--installed-root",str(a.installed_root),"--capsule",str(a.capsule),"--output",str(products)]
        report.update(native_command_started=True,native_execution_observed=None)
        h.run_command(owner,inputs,output,context,PHASES[a.phase][0],tail,150,"native",report)
        build_raw=inputs.read(products/"BUILD.json")
        build=h.decode(build_raw)
        h.require(h.pretty(build)==build_raw,"canonical original word BUILD required")
        report["build"]={"path":str(products/"BUILD.json"),**h.pin(build_raw)}
        report["native_observation"]=validate_word_build(h,native,cap,inputs,directories,build,phase,context,core_rows,runtime_rows,
            products,compiler,h.pin(generated),baseline)
        report.update(status="PASS",native_execution_observed=True,
            observed_native_call_count=PHASES[a.phase][2])

    except BaseException as error:
        primary=error
        report.update(status="FAIL",error={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()})
    finally:
        if report["native_command_started"]:
            try:
                path=products/"BUILD.json"
                if path.exists():
                    build_raw=inputs.read(path)
                    report["build"]={"path":str(path),**h.pin(build_raw)}
                    h.save(output/"BUILD.original.json",build_raw)
                    native.record_attempts(h,report,build_raw)
                else:report["build_report_missing"]=True
            except BaseException as error:
                report["status"]="FAIL";report["evidence_errors"].append("build preservation: "+repr(error))
                if primary is None:primary=error
                else:primary.add_note("build preservation: "+repr(error))
        after={}
        actions=[("independent-inputs",inputs.recheck),("component-directories",directories.recheck)]
        if before is not None:
            actions += [
                ("core-source",lambda:after.update(core=h.snapshot(core,core_rows))),
                ("runtime-source",lambda:after.update(runtime=h.snapshot(runtime,runtime_rows))),
            ]
        for label,action in actions:
            try:
                action()
                if label=="core-source":h.require(after["core"]==before["core"],"full Core custody changed")
                if label=="runtime-source":h.require(after["runtime"]==before["runtime"],"full Runtime custody changed")
                report[label+"_after"]=True
            except BaseException as error:
                report["status"]="FAIL";report[label+"_after"]=False
                report["evidence_errors"].append(label+": "+repr(error))
                if primary is None:primary=error
                else:primary.add_note(label+": "+repr(error))

        report["complete_source_unchanged"]=(before is not None and after==before)
        if not report["complete_source_unchanged"]:
            report["status"]="FAIL"
            if primary is None:primary=ValueError("complete source capture did not close")
        report["elapsed_ns"]=time.monotonic_ns()-started
        for name,produce in (
            ("SOURCE_AFTER.json",lambda:h.pretty(after)),
            ("CAPTURED_INPUTS.json",lambda:h.pretty({n:h.pin(raw) for n,(raw,_st) in inputs.captured.items()})),
        ):
            try:h.save(output/name,produce())
            except BaseException as error:
                report["status"]="FAIL";report["evidence_errors"].append(name+": "+repr(error))
                if primary is None:primary=error
                else:primary.add_note(name+": "+repr(error))
        try:
            raw=h.pretty(report);h.save(output/"REPORT.json",raw)
            print(json.dumps({"status":report["status"],"phase":a.phase,"report":str(output/"REPORT.json"),
                **h.pin(raw)},sort_keys=True),flush=True)
        except BaseException as error:
            if primary is None:primary=error
            else:primary.add_note("final report: "+repr(error))
    if primary is not None:raise primary
    h.require(report["status"]=="PASS","native component qualification failed")

if __name__=="__main__":
    main()
