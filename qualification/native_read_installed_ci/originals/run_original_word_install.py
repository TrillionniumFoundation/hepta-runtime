"""Observe the original four-operation word install through its fixed package entry.

The full predecessor word-launcher/capsule/installation chain is read and
verified without re-execution. All installed modes and native budgets remain
the original producer contract; failed attempts do not imply native entry.
"""
from __future__ import annotations
import argparse,base64,copy,hashlib,json,os,stat,sys,time,traceback,types,zlib
from pathlib import Path,PurePosixPath
OBSERVER_PIN={'bytes': 29786, 'sha256': 'f7dfbb32f24b75aeeea6c14e6ce8b09ba965fb01e7b9fa71ed0c7f82aa0dd543'}
B3={"bytes":628108,"sha256":"b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"}
B3_SOURCE="examples/hia_bootstrap/selfhost.hepta"
B3_SOURCE_PIN={"bytes":468872,"sha256":"30381e13a4a993d78d118169f4d5b91e6a6ac1dee4dc3adacc1d59b43a69da35"}
CAPACITY=32<<20
ENV={"PATH":"","LANG":"C","LC_ALL":"C","TZ":"UTC"}
INVENTORY_DRIVERS=("__init__.py","current_inventory.py","CURRENT_INVENTORY_INPUTS.json",
 "current_profile.py","CURRENT_CORE_PINS.json","schema_modules.py","schema_contract.py","GENERATED_PROGRAMS.json")
RETAINED_DRIVERS=("experiments/hia_native_worker_release_recovery_v1/__init__.py",
 "experiments/hia_native_worker_release_recovery_v1/source_admission.py")
INSTALL_FILES={"program":"0500","input.bin":"0400","request.json":"0400","owner.json":"0600",
 "owner.json.request.json":"0600","stdout.bin":"0600","stderr.bin":"0600","entry-ready.json":"0400"}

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

def source_helper(path):
    raw=initial(path,OBSERVER_PIN)
    h=types.ModuleType("native_original_component_observer")
    h.__file__=str(path);sys.modules[h.__name__]=h
    exec(compile(raw,str(path),"exec",dont_inherit=True),h.__dict__)
    return h,raw

def asserted_pin(h,inputs,path,digest):
    h.require(h.digest(digest,64),"independent full input SHA required")
    raw=inputs.read(path)
    h.require(h.pin(raw)["sha256"]==digest,"independent input identity differs: "+str(path))
    return raw

def checked_report(h,inputs,path,digest):
    raw=asserted_pin(h,inputs,path,digest);value=h.decode(raw)
    h.require(type(value) is dict,"complete report object required")
    return raw,value

def prior_command(h,inputs,folder,row,argv,budget):
    h.require(row.get("argv")==argv and h.completed(row.get("owner",{}),budget)
        and row.get("qualification_seconds")==budget and row.get("cleanup_seconds")==3
        and row.get("evidence_errors")==[],"original same-source command/owner differs")
    label=row["label"]
    h.require(type(label) is str and label and "/" not in label and label not in (".",".."),"unsafe prior label")
    for stream in ("stdout","stderr"):
        inputs.read(folder/(label+"."+stream),row[stream])
    raw=inputs.read(folder/(label+"-owner.json"))
    request_raw=inputs.read(folder/(label+"-owner.json.request.json"))
    h.require(h.pin(raw)["sha256"]==row["owner"]["receipt_sha256"]
        and h.pin(request_raw)["sha256"]==row["owner"]["request_sha256"],"original owner evidence pin differs")
    request=h.decode(request_raw)
    h.require(request["command"]==argv and request["cwd"]==row["cwd"] and request["env"]==row["env"]
        and request["qualification_seconds"]==budget and request["cleanup_seconds"]==3
        and request["deadline_ns"]==request["started_ns"]+int(budget*1e9),
        "original owner command/deadline relation differs")

class Directories:
    def __init__(self,h,inputs):
        self.h=h;self.inputs=inputs;self.captured={}
    def directory(self,path):
        path=Path(path);h=self.h
        h.require(path.is_absolute() and path.resolve(strict=True)==path,"canonical original directory required")
        value=path.lstat()
        h.require(stat.S_ISDIR(value.st_mode),"ordinary original directory required")
        identity=h.stamp(value);key=str(path)
        if key in self.captured:h.require(self.captured[key]==identity,"original directory custody changed")
        else:self.captured[key]=identity
        return list(identity)
    def member(self,root,name,expected,mode):
        self.h.require(type(mode) is int,"component member mode differs")
        raw,identity,_=self._member(root,name,expected,(mode,))
        return raw,identity
    def cost_flat_member(self,root,name,expected):
        return self._member(root,name,expected,(0o600,0o644))
    def _member(self,root,name,expected,modes):
        root=Path(root);h=self.h
        h.require(type(name) is str and name and PurePosixPath(name).as_posix()==name
            and not name.startswith("/") and "\\" not in name
            and all(p not in ("",".","..",".git") for p in name.split("/"))
            and all(32<=ord(c)<127 for c in name),"canonical component member required")
        parts=name.split("/");root_identity=self.directory(root);parents=[];path=root
        for part in parts[:-1]:
            path=path/part;parents.append({"name":part,"identity":self.directory(path)})
        path=path/parts[-1]
        raw=self.inputs.read(path,expected);value=path.lstat()
        h.require(type(modes) is tuple and all(type(mode) is int for mode in modes) and stat.S_IMODE(value.st_mode) in modes,"component member mode differs")
        identity={"root":root_identity,"parents":parents,"file":list(h.stamp(value))}
        self.recheck()
        return raw,identity,stat.S_IMODE(value.st_mode)
    def recheck(self):
        for name,before in self.captured.items():
            path=Path(name)
            self.h.require(path.resolve(strict=True)==path and self.h.stamp(path.lstat())==before,
                           "captured directory identity changed")

def data_pin(row):
    return {key:row[key] for key in ("bytes","sha256")}

def phase_data(h,inputs,phase,name):
    row=phase["files"][name];raw=inputs.read(row["path"],data_pin(row));value=h.decode(raw)
    h.require(h.pretty(value)==raw,"original data encoding differs: "+name)
    return value,raw

def source_pin(h,name,phase,core_rows,runtime_rows):
    if name.startswith(h.LOGICAL):
        relative=name[len(h.LOGICAL):]
        if relative in phase["files"]:return data_pin(phase["files"][relative])
        h.require(h.PACKAGE+name in runtime_rows,"unselected package source")
        return data_pin(runtime_rows[h.PACKAGE+name])
    h.require(name in core_rows,"unselected official Core source")
    return data_pin(core_rows[name])

def admit_roots(h,inputs,directories,raw,phase,context,output,manifest):
    value=h.decode(raw)
    h.require(h.canonical(value)==raw and type(value) is dict
        and set(value)=={"schema","phase","core","runtime","package_map","roots"}
        and value["schema"]=="hepta.hia.native-read-original-component-roots.v1"
        and value["phase"]==phase["phase"] and value["core"]==h.CORE
        and value["runtime"]==phase["runtime"] and value["package_map"]==phase["package_map"]
        and type(value["roots"]) is dict and set(value["roots"])==set(COMPONENTS[phase["phase"]]),
        "closed same-source original roots required")
    roots={};reports={}
    for name in COMPONENTS[phase["phase"]]:
        row=value["roots"][name]
        h.require(type(row) is dict and set(row)=={"path","report"}
            and row["report"]==manifest["components"][name]["report"],"selected root report differs")
        path=Path(row["path"]);directories.directory(path)
        h.require(all(not path.is_relative_to(Path(root)) and not Path(root).is_relative_to(path)
            for root in (context["core_root"],context["runtime_root"],str(output))),
            "original component root overlaps source or output")
        h.require(all(not path.is_relative_to(other) and not other.is_relative_to(path) for other in roots.values()),
                  "component roots overlap")
        report_raw,_=directories.member(path,"BUILD.json",row["report"],0o600)
        record=h.decode(report_raw);selected=manifest["components"][name]
        h.require(h.pretty(record)==report_raw and record.get("schema")==selected["schema"]
            and record.get("profile")==selected["profile"] and record.get("core")==h.CORE
            and record.get("catalog")==h.CATALOG_PIN and record.get("passed") is True
            and record.get("phase")=="completed" and record.get("source_after") is True
            and record.get("cleanup_errors")==[] and all(record.get(k) is False for k in h.FALSE_FIELDS),
            "original selected component BUILD differs")
        producer=(selected.get("producer") if phase["phase"]=="inventory"
                  else {key:selected.get(key) for key in ("commit","tree")})
        h.require(type(producer) is dict and set(producer)=={"commit","tree"}
                  and producer==phase["runtime"],
                  "component producer is not the independently selected Runtime")
        roots[name]=path;reports[name]=record
    return roots,reports,value

def component_observations(h,directories,build,roots,manifest,phase):
    expected={}
    def capture(component,name,pin,mode):
        raw,identity=directories.member(roots[component],name,pin,mode)
        expected[(component,name)]={"component":component,"relative_path":name,
                                  "pin":pin,"mode":format(mode,"04o"),"identity":identity}
        return raw
    for component in COMPONENTS[phase]:
        capture(component,"BUILD.json",manifest["components"][component]["report"],0o600)
    physical={}
    if phase=="inventory":
        flat=manifest["cost_flat"]
        _flat,identity,mode=directories.cost_flat_member(roots["store"],flat["relative_path"],flat["image"])
        expected[("store",flat["relative_path"])]= {"component":"store","relative_path":flat["relative_path"],
            "pin":flat["image"],"mode":format(mode,"04o"),"identity":identity}
        for name,row in manifest["physical_files"].items():
            physical[name]=capture(row["component"],row["relative_path"],data_pin(row),int(row["mode"],8))
        observed=build.get("component_input_observations")
        h.require(observed==[expected[key] for key in sorted(expected)],"original complete component observations differ")
    else:
        capture("inventory","INVENTORY.json",manifest["inventory"],0o400)
        for name,row in manifest["physical_files"].items():
            component,path=("launcher",name) if name=="hia-agent-read-launcher" else ("inventory","members/"+name)
            physical[name]=capture(component,path,data_pin(row),int(row["mode"],8))
        for name,pin in manifest["collection_products"].items():
            capture("collection","transport/"+name,pin,0o500)
        observed=build.get("original_input_observations")
        h.require(type(observed) is list and len(observed)==len(expected)
            and {(row["component"],row["relative_path"]) for row in observed}==set(expected)
            and all(row==expected[(row["component"],row["relative_path"])] for row in observed),
            "original installation input observations differ")
    return physical

def complete_members(h,directories,root,expected,images):
    directories.directory(root)
    h.require(set(p.name for p in root.iterdir())==set(expected) and stat.S_IMODE(root.lstat().st_mode)==0o500,
              "complete physical directory or publication mode differs")
    result={}
    for name,row in expected.items():
        h.require(type(name) is str and len(PurePosixPath(name).parts)==1,"flat member required")
        raw,identity=directories.member(root,name,data_pin(row),int(row["mode"],8))
        h.require(raw==images[name],"physical member bytes differ from original input")
        result[name]={"image":h.pin(raw),"identity":identity}
    return result

def install_receipt(h,raw,digest,published):
    record=h.decode(raw)
    h.require(type(record) is dict and record.get("schema")=="hepta.hia.release-set-install.v1"
        and record.get("sha256")==digest and type(record.get("files")) is int and record["files"]==27
        and type(record.get("volumes")) is int and record["volumes"]==1
        and record.get("published") is published,"original install/verify receipt differs")
    return record

def record_attempts(h,report,build_raw):
    observed=h.decode(build_raw).get("native_calls")
    if type(observed) is list:
        report["recorded_native_call_attempts"]=len(observed)

WORD_PIN = {'bytes': 43231, 'sha256': '17668545d9a89b8e20281644c024796863768bfff98deb06f913b5c8b70a2ba2'}
NATIVE_PIN = {'bytes': 31285, 'sha256': '486dd42c3d4753f7f621d71d881546a787ce7dcc9221d4531b38a36ae274269c'}
CAPSULE_PIN = {'bytes': 45987, 'sha256': '8b2fc917b4cf148aad3f40a828700d66851b6c21694aa7350e132ffefb99ce82'}
INSTALL_SOURCE_PIN = {'bytes': 42500, 'sha256': '1636b63f4dbb9add3c3998b9a0dbb90d01b2eaf38ccf2d6f8c59cdfc9f4a9838'}
INSTALL_SCHEMA = 'hepta.hia.declared-word-read-set-install-development.v1'
INSTALL_PROFILE = 'declared-native-word-read-set-install-development-v1'
PHASES = {'word_install': ('install_word_read_set', 20, 4, INSTALL_SCHEMA, INSTALL_PROFILE)}
COMPONENTS = {'word_install': ('inventory', 'launcher', 'collection')}
SLOTS = {'word_install': ('GENERATED_PROGRAMS.json', 'CURRENT_INVENTORY_INPUTS.json',
    'READ_SET_INPUTS.json', 'CAPSULE_SOURCE_PINS.json', 'WORD_LAUNCHER_INSTALL_FIXTURES.json',
    'WORD_READ_SET_INPUTS.json')}

def fixed_module(path, expected, name):
    raw = initial(path, expected)
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    return module, raw

def word_extensions(h, inputs, context, core_rows, runtime_rows, phase, baseline, word):
    h.require(type(baseline.get('extensions')) is tuple and len(baseline['extensions']) == 25
              and len(set(baseline['extensions'])) == 25, 'complete captured word source closure required')
    path = Path(context['runtime_root']) / (h.PACKAGE + h.LOGICAL + 'install_word_read_set.py')
    h.require(data_pin(runtime_rows[h.PACKAGE + h.LOGICAL + 'install_word_read_set.py']) == INSTALL_SOURCE_PIN,
              'original word installation source differs')
    raw = inputs.read(path, INSTALL_SOURCE_PIN)
    values = word.selected_literals(h, raw, ('EXTRA_FILES',))
    h.require(values['EXTRA_FILES'] == ('install_word_read_set.py', 'WORD_READ_SET_INPUTS.json',
              'WORD_LAUNCHER_INSTALL_FIXTURES.json', 'test_word_read_set_source.py'),
              'original word installation extra-source closure differs')
    names = tuple(sorted(set(baseline['extensions'])
        | {h.LOGICAL + n for n in INVENTORY_DRIVERS} | set(RETAINED_DRIVERS)
        | {h.LOGICAL + n for n in values['EXTRA_FILES']}))
    return {name: source_pin(h, name, phase, core_rows, runtime_rows) for name in names}

def source_relations(h, build, phase, core_rows, runtime_rows, expected):
    h.require(type(expected) is dict and expected and build.get('author_sources') == expected,
              'complete original word-install author-source closure differs')
    loaded = build.get('loaded_repository_sources')
    h.require(type(loaded) is dict and loaded and RETAINED_DRIVERS[1] in loaded
              and h.LOGICAL + 'current_profile.py' in loaded,
              'original loaded-source inventory missing')
    for name, row in loaded.items():
        h.require(type(name) is str and name.endswith('.py') and (name in core_rows or name in expected)
                  and row == source_pin(h, name, phase, core_rows, runtime_rows),
                  'loaded source is not in the captured word-install source closure')
    return expected

def decoded_fixture(h, row, expected):
    h.require(type(row) is dict and set(row) == {'bytes', 'sha256', 'encoding', 'data'}
              and type(row['bytes']) is int and 0 < row['bytes'] <= 1 << 20
              and data_pin(row) == h.pin(expected) and row['encoding'] == 'base64-zlib'
              and type(row['data']) is str and 0 < len(row['data']) <= 2 << 20,
              'bounded original word fixture row differs')
    packed = base64.b64decode(row['data'], validate=True)
    h.require(base64.b64encode(packed).decode('ascii') == row['data'], 'noncanonical fixture encoding')
    decoder = zlib.decompressobj()
    raw = decoder.decompress(packed, row['bytes'] + 1)
    h.require(raw == expected and len(raw) == row['bytes'] and decoder.eof
              and not decoder.unused_data and not decoder.unconsumed_tail,
              'complete original word fixture bytes differ')
    return raw

def validate_word_inputs(h, inputs, phase, runtime, manifest, manifest_raw,
                         build, build_raw, binary, baseline, word):
    original, original_raw = phase_data(h, inputs, phase, 'READ_SET_INPUTS.json')
    fixture, fixture_raw = phase_data(h, inputs, phase, 'WORD_LAUNCHER_INSTALL_FIXTURES.json')
    contract = manifest.get('launcher_source_contract')
    h.require(type(contract) is dict and set(contract) == {
        'schema', 'producer_schema', 'producer_profile', 'source_relation', 'canonical_core_sha256',
        'authority_source', 'packer_source', 'digest_control_source', 'stage_order',
        'native_compile_or_pack_calls', 'original_authority_controls', 'candidate_authority_controls',
        'digest_controls', 'platform', 'outer_argv', 'role_names'}, 'closed word source contract required')
    expected_contract = {'schema': 'hepta.hia.declared-word-launcher-install-contract.v1',
        'producer_schema': word.SCHEMA, 'producer_profile': word.PROFILE,
        'source_relation': baseline['relation'], 'canonical_core_sha256': contract['canonical_core_sha256'],
        'authority_source': h.pin(baseline['derived']), 'packer_source': h.pin(baseline['packer_source']),
        'digest_control_source': h.pin(baseline['digest_source']),
        'stage_order': ['word-io-authority', 'original-launcher-packer', 'word-io-launcher-pack', 'word-io-digest-control'],
        'native_compile_or_pack_calls': 4, 'original_authority_controls': 31,
        'candidate_authority_controls': 31, 'digest_controls': 25,
        'platform': baseline['manifest']['launcher_platform'], 'outer_argv': list(baseline['outer_argv']),
        'role_names': baseline['manifest']['role_names']}
    h.require(h.digest(contract['canonical_core_sha256'], 64) and contract == expected_contract
              and all(type(contract[k]) is int for k in ('native_compile_or_pack_calls',
                  'original_authority_controls', 'candidate_authority_controls', 'digest_controls')),
              'source-derived word contract differs')
    h.require(original.get('core') == h.CORE and original.get('catalog') == h.CATALOG_PIN
              and original.get('core_snapshot') == manifest.get('core_snapshot')
              and original.get('retained_B3') == B3 and original.get('role_names') == manifest.get('role_names')
              and original.get('schema') == 'hepta.hia.current-native-read-set-install-development.v1.inputs'
              and original.get('profile') == 'declared-native-read-set-install-development-v1'
              and all(original.get(k) is False for k in h.FALSE_FIELDS),
              'original same-source baseline manifest required')
    h.require(set(original.get('components', {})) == {'inventory', 'launcher', 'collection'}
              and all({k: r.get(k) for k in ('commit', 'tree')} == runtime
                      for r in original['components'].values()), 'mixed baseline producers refused')
    expected = copy.deepcopy(original)
    expected.update(schema=INSTALL_SCHEMA + '.inputs', profile=INSTALL_PROFILE,
        launcher_authority=build['authority'], launcher_digest_control=build['digest_control'],
        launcher_source_contract=contract)
    expected['components']['launcher'] = {**runtime, 'schema': word.SCHEMA,
        'profile': word.PROFILE, 'report': h.pin(build_raw)}
    expected['physical_files']['hia-agent-read-launcher'] = {**h.pin(binary), 'mode': '0500', 'kind': 'ELF'}
    h.require(h.pretty(expected) == manifest_raw and manifest == expected,
              'word set must preserve complete baseline inventory and replace only the selected launcher')
    h.require(type(fixture) is dict and set(fixture) == {'schema', 'producer', 'tree', 'original_files'}
              and fixture['schema'] == 'hepta.hia.declared-word-launcher-install-originals.v1'
              and {'commit': fixture['producer'], 'tree': fixture['tree']} == runtime
              and type(fixture['original_files']) is dict
              and set(fixture['original_files']) == {'BUILD.json', 'hia-agent-read-launcher'},
              'complete same-source word-launcher fixture required')
    for name, raw in (('BUILD.json', build_raw), ('hia-agent-read-launcher', binary)):
        decoded_fixture(h, fixture['original_files'][name], raw)
    return {'baseline_inputs': h.pin(original_raw), 'word_inputs': h.pin(manifest_raw),
            'word_fixture': h.pin(fixture_raw), 'source_contract': h.pin(h.pretty(contract)),
            'canonical_core_recomputation': 'unchanged original installer load_inputs under the native owner'}

def word_outer_record(h, word, inputs, selected_report, selected_digest, context, phase,
                      core_rows, runtime_rows, source_rows, runtime, roots, manifest, output):
    original_raw, original = checked_report(h, inputs, selected_report, selected_digest)
    h.require(original.get('schema') == 'hepta.audit.declared-native-read-original-component.v1'
              and original.get('status') == 'PASS' and original.get('phase') == 'word_launcher'
              and original.get('core') == h.CORE and original.get('runtime') == runtime
              and original.get('source_rows') == source_rows
              and original.get('source_files') == {'core': len(core_rows), 'runtime': len(runtime_rows)}
              and original.get('package_map') == h.pin(inputs.read(context['package_map']))
              and original.get('native_execution_observed') is True
              and type(original.get('observed_native_call_count')) is int and original['observed_native_call_count'] == 4
              and original.get('original_outer_seconds') == 150 and original.get('cleanup_seconds') == 3
              and original.get('complete_source_unchanged') is True and original.get('evidence_errors') == []
              and all(original.get(k + '_after') is True for k in ('independent-inputs', 'component-directories', 'core-source', 'runtime-source'))
              and all(original.get(k) is False for k in ('native_qualification_inherited', 'live_executed', 'whole_worker_release_qualified', 'release_qualified')),
              'complete same-source original word-launcher observation required')
    folder = selected_report.parent
    h.require(selected_report.name == 'REPORT.json', 'original word-launcher report path required')
    inputs.read(folder / 'DRIVER.py', WORD_PIN)
    prior_raw = inputs.read(folder / 'INPUTS.original.json', original['binding'])
    prior_context, _c, _r, cr, rr, prior_phase = h.admit(h.decode(prior_raw), inputs, output)
    h.require(cr == core_rows and rr == runtime_rows and prior_phase['phase'] == 'word_launcher'
              and set(prior_phase['files']) == set(word.SLOTS)
              and prior_phase['files'] == {name: phase['files'][name] for name in word.SLOTS}
              and all(prior_context[n] == context[n] for n in h.INPUT_NAMES if n not in ('phase_inputs', 'phase_inputs_sha256')),
              'word-launcher predecessor complete source or G/I/R/C differs')
    products = folder / 'products'
    h.require(roots['launcher'] == products and original.get('build', {}).get('path') == str(products / 'BUILD.json'),
              'selected launcher root is not the actual predecessor output')
    build_raw = inputs.read(products / 'BUILD.json', data_pin(original['build']))
    h.require(inputs.read(folder / 'BUILD.original.json') == build_raw
              and manifest['components']['launcher']['report'] == h.pin(build_raw),
              'word-launcher original BUILD differs')
    return original_raw, original, prior_context, prior_phase, products, build_raw

def admit_word_predecessor(h, native, cap, word, inputs, directories, selected_report, selected_digest,
                          context, phase, core_rows, runtime_rows, source_rows, runtime,
                          roots, manifest, manifest_raw, compiler, output):
    original_raw, original, prior_context, prior_phase, products, build_raw = word_outer_record(
        h, word, inputs, selected_report, selected_digest, context, phase, core_rows, runtime_rows,
        source_rows, runtime, roots, manifest, output)
    build = h.decode(build_raw)
    prior_inputs = original['original_inputs']
    capsule_record = original['baseline_capsule']; install_record = original['installation_report']
    baseline = word.admit_baseline(h, native, cap, inputs, directories,
        Path(capsule_record['path']), capsule_record['sha256'], prior_context, prior_phase, core_rows, runtime_rows,
        source_rows, runtime, Path(prior_inputs['release_set']['path']), Path(prior_inputs['installed_root']),
        Path(prior_inputs['capsule']['path']), output, Path(install_record['path']), install_record['sha256'])
    h.require(original.get('baseline_capsule') == baseline['report']
              and original.get('installation_report') == baseline['installation_report']
              and original.get('baseline_native_observation') == baseline['native_observation']
              and original.get('original_inputs') == baseline['bindings'],
              'word-launcher selected a different full baseline capsule or installation')
    tail = ['--core-source-root', context['core_root'], '--compiler', str(compiler),
        '--release-set', prior_inputs['release_set']['path'], '--installed-root', prior_inputs['installed_root'],
        '--capsule', prior_inputs['capsule']['path'], '--output', str(products)]
    h.require(type(original.get('commands')) is list and len(original['commands']) == 1,
              'one original word-launcher command required')
    prior_command(h, inputs, selected_report.parent, original['commands'][0], h.module_argv(prior_context, 'build_word_launcher', tail), 150)
    observed = word.validate_word_build(h, native, cap, inputs, directories, build, prior_phase,
        prior_context, core_rows, runtime_rows, products, compiler, data_pin(prior_phase['files']['GENERATED_PROGRAMS.json']), baseline)
    h.require(original.get('native_observation') == observed, 'original word-launcher native observation differs')
    binary = inputs.read(products / 'hia-agent-read-launcher', observed['executable'])
    baseline['outer_argv'] = cap.OUTER_ARGV
    relation = validate_word_inputs(h, inputs, phase, runtime, manifest, manifest_raw, build, build_raw, binary, baseline, word)
    extensions = word_extensions(h, inputs, context, core_rows, runtime_rows, phase, baseline, word)
    return {'report': {'path': str(selected_report), **h.pin(original_raw)}, 'native_observation': observed,
            'manifest_relation': relation, 'extensions': extensions}

def validate_build(h, inputs, directories, build, phase, context, core_rows, runtime_rows,
                   products, roots, manifest, manifest_raw, expected_extensions):
    snapshot = h.pin(h.pretty({n: data_pin(r) for n, r in core_rows.items()}))
    h.require(phase['phase'] == 'word_install' and build.get('schema') == INSTALL_SCHEMA
              and build.get('profile') == INSTALL_PROFILE and build.get('core') == h.CORE
              and build.get('catalog') == h.CATALOG_PIN and build.get('passed') is True
              and build.get('phase') == 'completed' and build.get('source_after') is True
              and build.get('cleanup_errors') == [] and type(build.get('complete_core_source_files')) is int
              and build['complete_core_source_files'] == len(core_rows)
              and build.get('complete_core_snapshot') == snapshot and manifest.get('core_snapshot') == snapshot
              and build.get('source_manifest') == h.pin(manifest_raw)
              and build.get('components') == manifest['components']
              and all(build.get(k) is False for k in h.FALSE_FIELDS), 'complete same-source word installation BUILD differs')
    extensions = source_relations(h, build, phase, core_rows, runtime_rows, expected_extensions)
    return validate_install(h, inputs, directories, build, manifest, context, roots, products, extensions)

def validate_install_calls(h,inputs,directories,build,manifest,context,products,collection,extensions):
    phases=("source-pack","install","verify","installed-pack")
    calls=build.get("native_calls")
    h.require(type(calls) is list and len(calls)==4
        and [row.get("phase") for row in calls]==list(phases),"four original native operations required")
    retained=[]
    for phase,row in zip(phases,calls):
        folder=products/"calls"/phase
        mode="pack" if phase in ("source-pack","installed-pack") else phase
        tool="hia-directory-release-set" if mode=="pack" else "hia-release-set"
        directory=products/"members" if phase=="source-pack" else (
            products/"depot"/h.pin(collection)["sha256"] if phase=="installed-pack" else products/"depot")
        data=b"" if mode=="pack" else collection
        selected_sha=None if phase=="source-pack" else h.pin(collection)["sha256"]
        request={"schema":INSTALL_SCHEMA+".exec-request","phase":phase,"mode":mode,"tool":tool,
          "directory":str(directory),"program":manifest["collection_products"][tool],"input":h.pin(data),
          "collection_sha256":selected_sha,"core":h.CORE,"catalog":h.CATALOG_PIN,
          "root":context["core_root"],"extensions":extensions,"budgets":manifest["budgets"],
          "manifest":build["source_manifest"]}
        request_raw=h.pretty(request);request_pin=h.pin(request_raw)
        h.require(row.get("directory")==str(folder) and row.get("passed") is True
            and row.get("request")==request_pin and row.get("program")==request["program"]
            and row.get("input")==request["input"] and type(row.get("files")) is dict
            and set(row["files"])==set(INSTALL_FILES),"original native call relation differs")
        files={}
        for name,mode_text in INSTALL_FILES.items():
            record=row["files"][name]
            h.require(type(record) is dict and set(record)=={"pin","mode"}
                and record["mode"]==mode_text,"original native artifact closed row differs")
            files[name]=directories.member(folder,name,record["pin"],int(mode_text,8))[0]
        h.require(files["request.json"]==request_raw and h.pin(files["program"])==request["program"]
            and files["input.bin"]==data and h.pin(files["stdout.bin"])==row.get("stdout")
            and h.pin(files["stderr.bin"])==row.get("stderr"),"complete native input/output bytes differ")
        owner=row.get("owner",{})
        h.require(h.completed(owner,20) and owner.get("implementation_sha256")==h.OWNER_PIN["sha256"]
            and h.pin(files["owner.json"])["sha256"]==owner.get("receipt_sha256")
            and h.pin(files["owner.json.request.json"])["sha256"]==owner.get("request_sha256")
            and h.decode(files["owner.json"])=={k:v for k,v in owner.items()
                if k not in ("receipt_sha256","supervisor_returncode")},"native original owner custody differs")
        tail=["--exec",str(folder),"--request-sha256",request_pin["sha256"],"--request-bytes",str(request_pin["bytes"])]
        argv=h.module_argv(context,"install_word_read_set",tail)
        owner_request=h.decode(files["owner.json.request.json"])
        h.require(owner_request.get("command")==argv and owner_request.get("cwd")==str(folder)
            and owner_request.get("env")==ENV and owner_request.get("qualification_seconds")==20
            and owner_request.get("cleanup_seconds")==3
            and type(owner_request.get("started_ns")) is int and type(owner_request.get("deadline_ns")) is int
            and owner_request["deadline_ns"]==owner_request["started_ns"]+20_000_000_000,
            "original twenty-second exec request differs")
        command=[str(folder/"program"),str(directory)] if mode=="pack" else [
            str(folder/"program"),mode,str(directory),request["input"]["sha256"]]
        entry={"schema":INSTALL_SCHEMA+".exec-entry","phase":phase,"request":request_pin,
          "program":request["program"],"input":request["input"],"command":command,"environment":ENV,
          "program_identity":list(h.stamp((folder/"program").lstat())),
          "input_identity":list(h.stamp((folder/"input.bin").lstat())),
          "source_after":True,"native_target_entries":0}
        h.require(files["entry-ready.json"]==h.pretty(entry),"same-FD native entry observation differs")
        stdout,stderr=files["stdout.bin"],files["stderr.bin"]
        if mode=="pack":
            h.require(8<len(stdout)<=CAPACITY and stdout[:8]==b"HIASET01" and stdout==collection
                and stderr==(h.pin(stdout)["sha256"]+"\n").encode(),"original collection reproduction differs")
        else:
            h.require(stderr==b"","original installer emitted diagnostics")
            receipt=install_receipt(h,stdout,h.pin(collection)["sha256"],mode=="install")
            h.require(receipt==build[mode+"_receipt"],"original parsed receipt differs")
        retained.append({"phase":phase,"request":request_pin,"program":request["program"],
             "input":request["input"],"owner":h.pin(files["owner.json"]),
             "owner_request":h.pin(files["owner.json.request.json"]),
             "stdout":h.pin(stdout),"stderr":h.pin(stderr),"entry":h.pin(files["entry-ready.json"])})
    return retained

def validate_install(h,inputs,directories,build,manifest,context,roots,products,extensions):
    h.require(type(build.get("physical_files")) is int and build["physical_files"]==27
        and type(build.get("native_target_entries")) is int and build["native_target_entries"]==4
        and type(build.get("completed_native_operations")) is int and build["completed_native_operations"]==4
        and all(build.get(k) is True for k in ("original_inputs_after","copied_outputs_after","installed_outputs_after",
                                              "installed_collection_byte_exact"))
        and all(build.get(k) is False for k in ("capsule_issued","native_subject_issued",
                                               "generic_install_receipt_relabelled","ordinary_worker_invoked"))
        and build.get("role_names")==manifest["role_names"] and build.get("budgets")==manifest["budgets"],
        "original complete installation outcome differs")
    images=component_observations(h,directories,build,roots,manifest,"word_install")
    h.require(len(images)==27 and len(manifest["role_names"])==19
        and build.get("payload_bytes")==sum(len(raw) for raw in images.values()),"installation totals differ")
    source_members=complete_members(h,directories,products/"members",manifest["physical_files"],images)
    h.require(source_members==build.get("source_members"),"original staged physical identities differ")
    collection,_=directories.member(products,"collection.hiaset",build["collection"],0o400)
    h.require(build.get("collection_path")==str(products/"collection.hiaset"),"original collection path differs")
    installed=products/"depot"/h.pin(collection)["sha256"]
    h.require(build.get("installed_root")==str(installed),"original installed root differs")
    directories.directory(products/"depot")
    h.require(set(p.name for p in (products/"depot").iterdir())=={installed.name},"unselected installed publication")
    installed_members=complete_members(h,directories,installed,manifest["physical_files"],images)
    h.require(installed_members==build.get("installed_members"),"complete installed physical identities differ")
    calls=validate_install_calls(h,inputs,directories,build,manifest,context,products,collection,extensions)
    expected={"schema":INSTALL_SCHEMA+".physical-manifest","profile":PHASES["word_install"][4],
      "core":h.CORE,"catalog":h.CATALOG_PIN,"source_manifest":build["source_manifest"],
      "collection":h.pin(collection),"role_names":manifest["role_names"],"files":manifest["physical_files"],
      "physical_files":27,"payload_bytes":build["payload_bytes"],"launcher_included":True,"capsule_included":False,
      **{k:False for k in h.FALSE_FIELDS}}
    raw,_=directories.member(products,"PHYSICAL.json",build["physical_manifest"],0o400)
    h.require(raw==h.pretty(expected),"complete installed physical manifest differs")
    return {"native_target_entries":4,"physical_files":27,"role_names":manifest["role_names"],
            "collection":h.pin(collection),"physical_manifest":h.pin(raw),"calls":calls}

def main():
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--observer",type=Path,required=True)
    p.add_argument("--native-observer",type=Path,required=True)
    p.add_argument("--capsule-observer",type=Path,required=True)
    p.add_argument("--word-observer",type=Path,required=True)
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
    p.add_argument("--roots",type=Path,required=True)
    p.add_argument("--roots-sha256",required=True)
    p.add_argument("--word-launcher-report",type=Path,required=True)
    p.add_argument("--word-launcher-report-sha256",required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    native,native_raw=fixed_module(a.native_observer,NATIVE_PIN,"word_install_native_reader")
    cap,cap_raw=fixed_module(a.capsule_observer,CAPSULE_PIN,"word_install_capsule_reader")
    word,word_raw=fixed_module(a.word_observer,WORD_PIN,"word_install_launcher_reader")
    h,observer_raw=source_helper(a.observer)
    h.require(sys.flags.isolated and sys.dont_write_bytecode and sys.executable==h.PYTHON,
              "original isolated interpreter required")
    h.require(not os.environ.get("PYTHONPYCACHEPREFIX"),"ambient bytecode refused")
    output=a.output.absolute()
    h.require(output.parent.resolve(strict=True)==output.parent and not output.exists(),"new private evidence directory required")
    inputs=h.Inputs();directories=Directories(h,inputs)
    config_raw=asserted_pin(h,inputs,a.inputs,a.inputs_sha256)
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
        inputs.read(a.word_observer,WORD_PIN)
        report["observer_sources"]={"source":OBSERVER_PIN,"native":NATIVE_PIN,"capsule":CAPSULE_PIN,"word":WORD_PIN}
        context,core,runtime,core_rows,runtime_rows,phase=h.admit(config,inputs,output)
        expected_runtime={"commit":a.runtime_commit,"tree":a.runtime_tree}
        h.require(all(h.digest(v,40) for v in expected_runtime.values())
            and context["expected_runtime_commit"]==a.runtime_commit
            and context["expected_runtime_tree"]==a.runtime_tree
            and type(phase) is dict and phase["phase"]==a.phase
            and set(phase["files"])==set(SLOTS[a.phase]),"explicit same-source phase selection differs")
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
        author_raw,author=checked_report(h,inputs,a.authors_report,a.authors_report_sha256)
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
            prior_command(h,inputs,a.authors_report.parent,row,h.module_argv(base_context,"refresh_sources",tail),180)
        control_raw,control=checked_report(h,inputs,a.source_report,a.source_report_sha256)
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
            prior_command(h,inputs,a.source_report.parent,row,h.module_argv(context,name,["-v"]),90)
            h.validate_suite(inputs.read(a.source_report.parent/(row["label"]+".stderr"),row["stderr"]),count)
        report.update(authors_report={"path":str(a.authors_report),**h.pin(author_raw)},
            source_controls_report={"path":str(a.source_report),**h.pin(control_raw)},
            generated_programs={"path":grow["path"],**h.pin(generated)})
        owner_raw=inputs.read(core/h.OWNER,h.OWNER_PIN)
        owner=types.ModuleType("native_original_owned_process")
        owner.__file__=str(core/h.OWNER);sys.modules[owner.__name__]=owner
        exec(compile(owner_raw,owner.__file__,"exec",dont_inherit=True),owner.__dict__)
        selected_slot="WORD_READ_SET_INPUTS.json"
        manifest,manifest_raw=phase_data(h,inputs,phase,selected_slot)
        roots_raw=asserted_pin(h,inputs,a.roots,a.roots_sha256)
        roots,original_reports,roots_value=admit_roots(h,inputs,directories,roots_raw,phase,context,output,manifest)
        report["component_roots"]={"path":str(a.roots),**h.pin(roots_raw)}
        report["phase_inputs"]={"path":context["phase_inputs"],**h.pin(inputs.read(context["phase_inputs"]))}
        report["original_component_reports"]={name:{"path":str(path/"BUILD.json"),
            **h.pin(inputs.read(path/"BUILD.json"))} for name,path in roots.items()}
        h.save(output/"COMPONENT_ROOTS.original.json",roots_raw)
        h.save(output/"PHASE_INPUTS.original.json",inputs.read(context["phase_inputs"]))
        predecessor=admit_word_predecessor(h,native,cap,word,inputs,directories,
            a.word_launcher_report,a.word_launcher_report_sha256,context,phase,core_rows,runtime_rows,
            report["source_rows"],expected_runtime,roots,manifest,manifest_raw,compiler,output)
        report.update(word_launcher_report=predecessor["report"],
            word_source_relation=predecessor["manifest_relation"],word_native_observation=predecessor["native_observation"])
        tail=[]
        for name in COMPONENTS[a.phase]:tail += ["--"+name+"-build",str(roots[name])]
        tail += ["--output",str(products)]
        report.update(native_command_started=True,native_execution_observed=None)
        h.run_command(owner,inputs,output,context,PHASES[a.phase][0],tail,150,"native",report)
        build_raw=inputs.read(products/"BUILD.json")
        build=h.decode(build_raw)
        report["build"]={"path":str(products/"BUILD.json"),**h.pin(build_raw)}
        h.require(h.pretty(build)==build_raw,"original BUILD encoding differs")
        report["native_observation"]=validate_build(h,inputs,directories,build,phase,context,
            core_rows,runtime_rows,products,roots,manifest,manifest_raw,predecessor["extensions"])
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
                    record_attempts(h,report,build_raw)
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

if __name__=="__main__":main()
