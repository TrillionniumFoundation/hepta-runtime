# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Product-only raw witnesses with the original physical reads and 19 controls."""
from __future__ import annotations
import argparse,ast,dataclasses,hashlib,importlib.util,json,os,sys,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

parser=argparse.ArgumentParser(add_help=False)
parser.add_argument('--hepta-source',required=True)
arguments,remaining=parser.parse_known_args()
sys.argv=[sys.argv[0],*remaining]
ROOT=Path(__file__).resolve().parents[2]
CORE=Path(arguments.hepta_source).resolve(strict=True)
ADMISSION='scripts/service_current_g3/current_consumer_admission.py'
G3='scripts/public_hia_service_g3.py'
PRODUCT_ROWS = {'scripts/public_hia_service_g3.py': {'after': {'bytes': 65086,
                                                'sha256': 'fb8f6ec45fed15e2e46b66bfd140a65b881cd2b1d532f108153c28a91c536e4f'},
                                      'before': {'bytes': 60375,
                                                 'sha256': '8f7d5462b4fca9e6ce067bcfed8f7590142547775cabf82f091683e6d9fc8fbe'},
                                      'edits': [["    'generate_compiler_module_v5_transport': "
                                                 "'experiments/hia_compiler_modules_v5/generate_compiler_module_v5_transport.py',\n"
                                                 '}\n'
                                                 'DRIVER_PINS = {\n'
                                                 "    'current_consumer_admission.py': "
                                                 "'c128d21f1578999c4632bda917234cb09630d2281c044a093af8e5f58df73bf6',\n"
                                                 "    'run_current_consumer.py': "
                                                 "'a95d2ab00c24c91778c3329732405c6b42ebb6cec46c0f02f4baf0e73d0ec81c',\n"
                                                 "    'run_current_source_slot_bridge.py': "
                                                 "'d6e9f66e3bba5c142b2e3067b5d8292d8bed23a79cd5bbac3a53c71da14d9e6f',\n"
                                                 "    'test_current_consumer_bindings.py': "
                                                 "'ee17060ebf3b1dea0ace0ccf3b2f426f627b0899123ec78db4117bdd4160a9d9',\n",
                                                 "    'generate_compiler_module_v5_transport': "
                                                 "'experiments/hia_compiler_modules_v5/generate_compiler_module_v5_transport.py',\n"
                                                 '}\n'
                                                 'DRIVER_PINS = {\n'
                                                 "    'current_consumer_admission.py': "
                                                 "'2b80967736cf8f33433e36754840382d1b317d1a8fd09bdb9801475e8c948591',\n"
                                                 "    'run_current_consumer.py': "
                                                 "'a95d2ab00c24c91778c3329732405c6b42ebb6cec46c0f02f4baf0e73d0ec81c',\n"
                                                 "    'run_current_source_slot_bridge.py': "
                                                 "'d6e9f66e3bba5c142b2e3067b5d8292d8bed23a79cd5bbac3a53c71da14d9e6f',\n"
                                                 "    'test_current_consumer_bindings.py': "
                                                 "'ee17060ebf3b1dea0ace0ccf3b2f426f627b0899123ec78db4117bdd4160a9d9',\n"],
                                                ['            driver = self.driver_root / '
                                                 "'current_consumer_admission.py'\n"
                                                 '            self.admission = '
                                                 "execute_captured('_hia_current_g3_consumer_admission', "
                                                 'driver,\n'
                                                 '                '
                                                 "self.adapters['service_current_g3/current_consumer_admission.py'].raw)\n"
                                                 '            self.baseline, self.generations = '
                                                 '(Path(value).absolute() for value in (g3_baseline, '
                                                 'g3_generations))\n'
                                                 '            if FRESH_PROFILE_FIELD in self.profile:\n'
                                                 '                from '
                                                 'experiments.hia_compiler_modules_v5_workspace import '
                                                 'owner_selection as profile_selection\n',
                                                 '            driver = self.driver_root / '
                                                 "'current_consumer_admission.py'\n"
                                                 '            self.admission = '
                                                 "execute_captured('_hia_current_g3_consumer_admission', "
                                                 'driver,\n'
                                                 '                '
                                                 "self.adapters['service_current_g3/current_consumer_admission.py'].raw)\n"
                                                 '            self._product_byte_witnesses = '
                                                 'self._product_byte_witnesses_bound = \\\n'
                                                 '                '
                                                 'self.admission.CompleteSourceByteWitnesses()\n'
                                                 '            self.baseline, self.generations = '
                                                 '(Path(value).absolute() for value in (g3_baseline, '
                                                 'g3_generations))\n'
                                                 '            if FRESH_PROFILE_FIELD in self.profile:\n'
                                                 '                from '
                                                 'experiments.hia_compiler_modules_v5_workspace import '
                                                 'owner_selection as profile_selection\n'],
                                                ['            self.run_consumer(packer_source, '
                                                 "'service_packer', 2, self.packer)\n"
                                                 '            self.packer_sha = self.record(self.packer / '
                                                 "'report.json')['sha256']\n"
                                                 '            packer, abi, retained = '
                                                 'self.admission.admit_consumer(self.context, self.packer, '
                                                 'self.packer_sha)\n'
                                                 '            packer_tree = '
                                                 'self.admission.EvidenceTree(self.packer, '
                                                 'self.context.selection)\n'
                                                 '            for item in retained:\n'
                                                 '                item.recheck()\n'
                                                 '            self.products.append(packer_tree)\n',
                                                 '            self.run_consumer(packer_source, '
                                                 "'service_packer', 2, self.packer)\n"
                                                 '            self.packer_sha = self.record(self.packer / '
                                                 "'report.json')['sha256']\n"
                                                 '            packer, abi, retained = '
                                                 'self.admission.admit_consumer(self.context, self.packer, '
                                                 'self.packer_sha)\n'
                                                 '            packer_tree = self.product_tree(self.packer)\n'
                                                 '            for item in retained:\n'
                                                 '                item.recheck()\n'
                                                 '            self.products.append(packer_tree)\n'],
                                                ['                '
                                                 "compiler_custody_sha256=self.custody.pin['sha256'], "
                                                 'mode=MODE)\n'
                                                 '            self._recheck()\n'
                                                 '            self.start_read_workers(read_workers)\n'
                                                 '\n'
                                                 '        def start_read_workers(self, workers):\n'
                                                 '            """Select complete reads before replay; a '
                                                 'failed pool never falls back.\n',
                                                 '                '
                                                 "compiler_custody_sha256=self.custody.pin['sha256'], "
                                                 'mode=MODE)\n'
                                                 '            self._recheck()\n'
                                                 '            self.start_read_workers(read_workers)\n'
                                                 '\n'
                                                 '        def product_tree(self, folder):\n'
                                                 '            require(self._product_byte_witnesses is '
                                                 'self._product_byte_witnesses_bound,\n'
                                                 "                    'product byte witness construction "
                                                 "binding changed')\n"
                                                 '            return '
                                                 'self.admission.ProductEvidenceTree(folder, '
                                                 'self.context.selection,\n'
                                                 '                self._product_byte_witnesses, '
                                                 'base.source_byte_witness, base.source_byte_match)\n'
                                                 '\n'
                                                 '        def start_read_workers(self, workers):\n'
                                                 '            """Select complete reads before replay; a '
                                                 'failed pool never falls back.\n'],
                                                ["            base.write_json(folder / 'build.json', "
                                                 "{'compiler_dependency': self.identity,\n"
                                                 "                'route': plan, 'producer_receipts': "
                                                 "receipts, 'target_executed': False, "
                                                 "'whole_runtime_replaced': False})\n"
                                                 "            base.write_json(folder / 'manifest.json', "
                                                 'manifest)\n'
                                                 '            '
                                                 'self.products.append(self.admission.EvidenceTree(folder, '
                                                 'self.context.selection))\n'
                                                 '            # Capture the final digest/identity tree '
                                                 'before releasing original\n'
                                                 '            # admission captures, so a new tree cannot '
                                                 'legitimize a drift.\n'
                                                 '            for item in captures:\n',
                                                 "            base.write_json(folder / 'build.json', "
                                                 "{'compiler_dependency': self.identity,\n"
                                                 "                'route': plan, 'producer_receipts': "
                                                 "receipts, 'target_executed': False, "
                                                 "'whole_runtime_replaced': False})\n"
                                                 "            base.write_json(folder / 'manifest.json', "
                                                 'manifest)\n'
                                                 '            '
                                                 'self.products.append(self.product_tree(folder))\n'
                                                 '            # Capture the final digest/identity tree '
                                                 'before releasing original\n'
                                                 '            # admission captures, so a new tree cannot '
                                                 'legitimize a drift.\n'
                                                 '            for item in captures:\n'],
                                                ["        require(self.stamp() == before, 'file changed "
                                                 "during capture')\n",
                                                 "        require(self.stamp() == before, 'file changed "
                                                 "during capture')\n"
                                                 '        _retain_physical_byte_pin(self, raw)\n'],
                                                ['        require(self.stamp() == self.identity and '
                                                 'pin(self.read(self.path)) == self.pin\n',
                                                 '        require(self.stamp() == self.identity\n'
                                                 '                and _complete_physical_byte_pin(pin, self, '
                                                 'self.read(self.path)) == self.pin\n'],
                                                ['class AuthoredProfile:\n',
                                                 'def _physical_byte_pin_issuer(*, maximum_bytes=256 << 20, '
                                                 'maximum_records=8192):\n'
                                                 '    """Retain bounded full bytes, never a file-validity or '
                                                 'read result cache.\n'
                                                 '\n'
                                                 '    Every recheck still obtains fresh complete bytes at '
                                                 'its original position.\n'
                                                 '    Only an exact complete match may reuse a privately '
                                                 'computed original pin.\n'
                                                 '    Unknown owners, changed hashing dependencies and '
                                                 'capacity misses execute\n'
                                                 '    the original pin call. No exception is caught and '
                                                 'retried as a fallback.\n'
                                                 '    """\n'
                                                 '    import weakref\n'
                                                 '    from threading import RLock\n'
                                                 '\n'
                                                 '    kind, length, identity, total = type, len, id, sum\n'
                                                 '    body_type, integer_type = bytes, int\n'
                                                 '    getpid, weak = os.getpid, weakref.ref\n'
                                                 '    original_pin, code = pin, pin.__code__\n'
                                                 '    namespace, builtin_namespace = pin.__globals__, '
                                                 'pin.__builtins__\n'
                                                 '    hash_module, hash_fields = hashlib, hashlib.__dict__\n'
                                                 '    sha256, module_type = hashlib.sha256, '
                                                 'types.ModuleType\n'
                                                 '    builtin_function_type = types.BuiltinFunctionType\n'
                                                 '    original_types = (PhysicalFile, FreshProfileFile)\n'
                                                 '    require(kind(maximum_bytes) is integer_type and 0 <= '
                                                 'maximum_bytes <= 256 << 20\n'
                                                 '            and kind(maximum_records) is integer_type and '
                                                 '0 <= maximum_records <= 8192,\n'
                                                 "            'bounded physical byte witness limits "
                                                 "required')\n"
                                                 '    issued, owner_pid, lock = {}, getpid(), RLock()\n'
                                                 '\n'
                                                 '    def owner_process():\n'
                                                 '        if getpid() == owner_pid:\n'
                                                 '            return True\n'
                                                 '        # An inherited lock may belong to a vanished '
                                                 'thread. Never acquire it.\n'
                                                 '        # The child has its own dictionary copy and may '
                                                 'discard these witnesses.\n'
                                                 '        issued.clear()\n'
                                                 '        return False\n'
                                                 '\n'
                                                 '    def original_call(call):\n'
                                                 '        return (call is original_pin and call.__code__ is '
                                                 'code\n'
                                                 "                and namespace.get('len', "
                                                 "builtin_namespace.get('len')) is length\n"
                                                 "                and namespace.get('hashlib') is "
                                                 'hash_module\n'
                                                 '                and kind(hash_module) is module_type\n'
                                                 "                and hash_fields.get('sha256') is sha256)\n"
                                                 '\n'
                                                 '    def retain(owner, raw):\n'
                                                 '        if (not owner_process()\n'
                                                 '                or not (kind(owner) is original_types[0] '
                                                 'or kind(owner) is original_types[1])\n'
                                                 '                or kind(raw) is not body_type or '
                                                 'kind(sha256) is not builtin_function_type):\n'
                                                 '            return\n'
                                                 '        key, size = identity(owner), length(raw)\n'
                                                 '        def release(reference):\n'
                                                 '            if not owner_process():\n'
                                                 '                return\n'
                                                 '            with lock:\n'
                                                 '                row = issued.get(key)\n'
                                                 '                if row is not None and row[0] is '
                                                 'reference:\n'
                                                 '                    del issued[key]\n'
                                                 '        reference = weak(owner, release)\n'
                                                 '        reservation = (reference, raw, size, None)\n'
                                                 '        committed = False\n'
                                                 '        try:\n'
                                                 '            with lock:\n'
                                                 '                if (key in issued or length(issued) >= '
                                                 'maximum_records\n'
                                                 '                        or size > maximum_bytes - '
                                                 'total(row[2] for row in issued.values())):\n'
                                                 '                    return\n'
                                                 '                # A pending record already occupies both '
                                                 'quotas before SHA can\n'
                                                 '                # release the GIL. There is no separately '
                                                 'drifting byte counter.\n'
                                                 '                issued[key] = reservation\n'
                                                 '            digest = sha256(raw).hexdigest()\n'
                                                 '            if not owner_process():\n'
                                                 '                return\n'
                                                 '            with lock:\n'
                                                 '                if issued.get(key) is reservation:\n'
                                                 '                    issued[key] = (reference, raw, size, '
                                                 'digest)\n'
                                                 '                    committed = True\n'
                                                 '        finally:\n'
                                                 '            if not committed and owner_process():\n'
                                                 '                with lock:\n'
                                                 '                    if issued.get(key) is reservation:\n'
                                                 '                        del issued[key]\n'
                                                 '\n'
                                                 '    def complete(call, owner, raw):\n'
                                                 '        if (owner_process()\n'
                                                 '                and (kind(owner) is original_types[0] or '
                                                 'kind(owner) is original_types[1])\n'
                                                 '                and kind(raw) is body_type and '
                                                 'original_call(call)):\n'
                                                 '            with lock:\n'
                                                 '                row = issued.get(identity(owner))\n'
                                                 '            if (row is not None and row[0]() is owner and '
                                                 'row[3] is not None\n'
                                                 '                    and raw == row[1]):\n'
                                                 "                return {'bytes': length(raw), 'sha256': "
                                                 "row[3].encode('ascii').decode('ascii')}\n"
                                                 '        return call(raw)\n'
                                                 '\n'
                                                 '    return retain, complete\n'
                                                 '\n'
                                                 '\n'
                                                 '_retain_physical_byte_pin, _complete_physical_byte_pin = '
                                                 '_physical_byte_pin_issuer()\n'
                                                 '\n'
                                                 '\n'
                                                 'class AuthoredProfile:\n']]},
 'scripts/service_current_g3/current_consumer_admission.py': {'after': {'bytes': 81608,
                                                                        'sha256': '2b80967736cf8f33433e36754840382d1b317d1a8fd09bdb9801475e8c948591'},
                                                              'before': {'bytes': 78834,
                                                                         'sha256': 'c128d21f1578999c4632bda917234cb09630d2281c044a093af8e5f58df73bf6'},
                                                              'edits': [['            self.items[key] = '
                                                                         'factory(raw)\n'
                                                                         '            self.used += len(raw)\n'
                                                                         '            self._used_bound = '
                                                                         'self.used\n'
                                                                         '\n'
                                                                         '\n'
                                                                         '_READ_SOURCE_WITNESSES = None\n',
                                                                         '            self.items[key] = '
                                                                         'factory(raw)\n'
                                                                         '            self.used += len(raw)\n'
                                                                         '            self._used_bound = '
                                                                         'self.used\n'
                                                                         '\n'
                                                                         '\n'
                                                                         'class '
                                                                         'ProductEvidenceTree(EvidenceTree):\n'
                                                                         '    """Keep original product '
                                                                         'inventory/reads; reuse only issued '
                                                                         'full-byte digests."""\n'
                                                                         '\n'
                                                                         '    def __init__(self, root, '
                                                                         'selection, witnesses, factory, '
                                                                         'matcher):\n'
                                                                         '        require(type(witnesses) is '
                                                                         'CompleteSourceByteWitnesses\n'
                                                                         '                and type(factory) '
                                                                         'is type(digest) and type(matcher) '
                                                                         'is type(digest),\n'
                                                                         '                "actual bounded '
                                                                         'product byte witnesses required")\n'
                                                                         '        self._product_witnesses, '
                                                                         'self._product_factory, '
                                                                         'self._product_matcher = witnesses, '
                                                                         'factory, matcher\n'
                                                                         '        self._product_bound = '
                                                                         '(witnesses, factory, '
                                                                         'factory.__code__, matcher, '
                                                                         'matcher.__code__)\n'
                                                                         '        super().__init__(root, '
                                                                         'selection)\n'
                                                                         '\n'
                                                                         '    def recheck(self):\n'
                                                                         '        paths = self._paths()\n'
                                                                         '        '
                                                                         'require({path.relative_to(self.root).as_posix() '
                                                                         'for path in paths} == '
                                                                         'set(self.files),\n'
                                                                         '                "admitted '
                                                                         'generation evidence file inventory '
                                                                         'changed")\n'
                                                                         '        pending, pending_bytes = '
                                                                         '[], 0\n'
                                                                         '        for path in paths:\n'
                                                                         '            name = '
                                                                         'path.relative_to(self.root).as_posix()\n'
                                                                         '            identity, size, '
                                                                         'expected = self.files[name]\n'
                                                                         '            item = '
                                                                         'self.selection.capture_file(path, '
                                                                         'size)\n'
                                                                         '            reason = "original '
                                                                         'generation file bytes or custody '
                                                                         'changed: " + str(path)\n'
                                                                         '            # Preserve the '
                                                                         'original row order: capture and '
                                                                         'physical refusal\n'
                                                                         '            # happen before '
                                                                         "inspecting that row's optional "
                                                                         'issued byte witness.\n'
                                                                         '            require(item.identity '
                                                                         '== identity and len(item.raw) == '
                                                                         'size, reason)\n'
                                                                         '            cache, factory, '
                                                                         'factory_code, matcher, '
                                                                         'matcher_code = '
                                                                         'self._product_bound\n'
                                                                         '            '
                                                                         'require(self._product_witnesses is '
                                                                         'cache and self._product_factory is '
                                                                         'factory\n'
                                                                         '                    and '
                                                                         'self._product_matcher is matcher '
                                                                         'and factory.__code__ is '
                                                                         'factory_code\n'
                                                                         '                    and '
                                                                         'matcher.__code__ is matcher_code\n'
                                                                         '                    and '
                                                                         'factory.__globals__.get("source_byte_witness") '
                                                                         'is factory\n'
                                                                         '                    and '
                                                                         'matcher.__globals__.get("source_byte_match") '
                                                                         'is matcher,\n'
                                                                         '                    "product byte '
                                                                         'witness reader binding changed")\n'
                                                                         '            key = (str(self.root), '
                                                                         'name, identity, size, expected)\n'
                                                                         '            witness = '
                                                                         'cache.get(key)\n'
                                                                         '            digests = '
                                                                         'matcher(witness, item.raw) if '
                                                                         'witness is not None else None\n'
                                                                         '            require((digests[1] if '
                                                                         'digests is not None else '
                                                                         'digest(item.raw)) == expected, '
                                                                         'reason)\n'
                                                                         '            # Stage at most the '
                                                                         'remaining shared allowance. No '
                                                                         'failed read,\n'
                                                                         '            # physical check, or '
                                                                         'digest comparison publishes a '
                                                                         'partial snapshot.\n'
                                                                         '            if (witness is None '
                                                                         'and len(cache.items) + '
                                                                         'len(pending) < 32768\n'
                                                                         '                    and '
                                                                         'len(item.raw) <= (256 << 20) - '
                                                                         'cache.used - pending_bytes):\n'
                                                                         '                '
                                                                         'pending.append((key, item.raw))\n'
                                                                         '                pending_bytes += '
                                                                         'len(item.raw)\n'
                                                                         '        for key, raw in pending:\n'
                                                                         '            cache.retain(key, raw, '
                                                                         'factory)\n'
                                                                         '\n'
                                                                         '\n'
                                                                         '_READ_SOURCE_WITNESSES = None\n']]}}

def restore_product(name,raw):
    if type(name) is not str or type(raw) is not bytes or name not in PRODUCT_ROWS:
        raise ValueError('exact product source required')
    row=PRODUCT_ROWS[name]
    identity=lambda value:{'bytes':len(value),'sha256':hashlib.sha256(value).hexdigest()}
    if identity(raw)!=row['after']:
        raise ValueError('whole product successor source differs')
    text=raw.decode()
    for before,after in reversed(row['edits']):
        if text.count(after)!=1:
            raise ValueError('unique product source edit required')
        text=text.replace(after,before,1)
    original=text.encode()
    if identity(original)!=row['before']:
        raise ValueError('whole product predecessor source differs')
    return original

def load(name,path,raw=None):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);sys.modules[name]=value
    exec(compile(path.read_bytes() if raw is None else raw,str(path),'exec',dont_inherit=True),value.__dict__)
    return value
PRODUCT_ORIGINALS={name:restore_product(name,(ROOT/name).read_bytes()) for name in PRODUCT_ROWS}
admission=load('_product_candidate_admission',ROOT/ADMISSION)
baseline=load('_product_original_admission',ROOT/ADMISSION,PRODUCT_ORIGINALS[ADMISSION])
base=load('_product_original_source_issuer',ROOT/'scripts/public_hia_service_compiler.py')
g3=load('_product_candidate_g3',ROOT/G3)
selection_path=CORE/'experiments/hia_compiler_modules_v5_workspace/owner_selection.py'
assert hashlib.sha256(selection_path.read_bytes()).hexdigest()=='c81ea5f477eae84d7afe95a58cb06dc0243a905638d987202e5860b7b1c9a929'
selection=load('_product_original_selection',selection_path)

class ProductByteWitnessControls(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='hia-product-witness-')
        self.root=Path(self.temp.name).resolve()
        (self.root/'a').write_bytes(b'alpha');(self.root/'z').write_bytes(b'omega')
        for p in self.root.iterdir():p.chmod(0o644)
        self.calls=[];self.overrides={}
        def capture(path,maximum):
            self.calls.append((str(path),maximum))
            value=selection.capture_file(path,maximum)
            override=self.overrides.get(path.name)
            if isinstance(override,BaseException):raise override
            if override is not None:value=dataclasses.replace(value,raw=override)
            return value
        self.read_selection=SimpleNamespace(capture_file=capture)
        self.cache=admission.CompleteSourceByteWitnesses()
    def tearDown(self):
        self.temp.cleanup()
    def product(self,root=None):
        return admission.ProductEvidenceTree(root or self.root,self.read_selection,
            self.cache,base.source_byte_witness,base.source_byte_match)
    def test_01_original_complete_capture_sequence_is_preserved(self):
        old=baseline.EvidenceTree(self.root,self.read_selection)
        old_calls=list(self.calls);self.calls.clear()
        new=self.product()
        self.assertEqual(self.calls,old_calls)
        self.assertEqual(new.files,old.files)
        self.calls.clear();old.recheck();old_calls=list(self.calls)
        self.calls.clear();new.recheck();self.assertEqual(self.calls,old_calls)
        self.assertEqual([Path(p).name for p,_ in self.calls],['a','z'])
    def test_02_only_full_raw_matches_skip_repeat_digest(self):
        new=self.product()
        real=admission.digest;hashed=[]
        def observed(raw):
            hashed.append(raw);return real(raw)
        with mock.patch.object(admission,'digest',observed):
            self.calls.clear();new.recheck()
        self.assertEqual(len(self.calls),2)
        self.assertEqual(hashed,[])
        for key,witness in self.cache.items.items():
            name=key[1];raw=(self.root/name).read_bytes()
            pair=base.source_byte_match(witness,raw)
            self.assertEqual(pair[1],hashlib.sha256(raw).hexdigest())
    def test_03_real_byte_and_native9_change_refuses(self):
        old=baseline.EvidenceTree(self.root,self.read_selection);new=self.product()
        (self.root/'a').write_bytes(b'other')
        for tree in (old,new):
            with self.assertRaisesRegex(ValueError,'original generation file bytes or custody changed: .*a$'):
                tree.recheck()
    def test_04_same_identity_changed_raw_uses_original_digest_refusal(self):
        new=self.product();saved=dict(self.cache.items);used=self.cache.used
        self.overrides['a']=b'other'
        hashed=[];real=admission.digest
        def observed(raw):
            hashed.append(raw);return real(raw)
        with mock.patch.object(admission,'digest',observed):
            with self.assertRaisesRegex(ValueError,'original generation file bytes or custody changed: .*a$'):
                new.recheck()
        self.assertEqual(hashed,[b'other'])
        self.assertEqual(self.cache.items,saved);self.assertEqual(self.cache.used,used)
    def test_05_added_and_missing_members_keep_inventory_refusal(self):
        old=baseline.EvidenceTree(self.root,self.read_selection);new=self.product()
        (self.root/'extra').write_bytes(b'x')
        for tree in (old,new):
            with self.assertRaisesRegex(ValueError,'file inventory changed'):tree.recheck()
        (self.root/'extra').unlink();(self.root/'z').unlink()
        for tree in (old,new):
            with self.assertRaisesRegex(ValueError,'file inventory changed'):tree.recheck()
    def test_06_symlink_keeps_original_nonordinary_refusal(self):
        old=baseline.EvidenceTree(self.root,self.read_selection);new=self.product()
        (self.root/'z').unlink();(self.root/'z').symlink_to(self.root/'a')
        for tree in (old,new):
            with self.assertRaisesRegex(ValueError,'nonordinary member'):tree.recheck()
    def test_07_earlier_file_failure_precedes_later_unissued_witness(self):
        new=self.product()
        later=next(key for key in self.cache.items if key[1]=='z')
        self.cache.items[later]=object.__new__(base.SourceByteWitness)
        (self.root/'a').write_bytes(b'other')
        self.calls.clear()
        with self.assertRaisesRegex(ValueError,'original generation file bytes or custody changed: .*a$'):
            new.recheck()
        self.assertEqual([Path(p).name for p,_ in self.calls],['a'])
    def test_08_unissued_same_type_witness_cannot_forge_digest(self):
        new=self.product()
        first=next(key for key in self.cache.items if key[1]=='a')
        self.cache.items[first]=object.__new__(base.SourceByteWitness)
        with self.assertRaises(ValueError):new.recheck()
    def test_09_failed_capture_does_not_pollute_witness_table(self):
        new=self.product();saved=dict(self.cache.items);used=self.cache.used
        self.overrides['a']=OSError('original synthetic read failure')
        with self.assertRaisesRegex(OSError,'original synthetic read failure'):new.recheck()
        self.assertEqual(self.cache.items,saved);self.assertEqual(self.cache.used,used)
    def test_10_consumed_budget_keeps_original_hash_path(self):
        # Boundary fixture represents an already consumed allowance; it is not
        # a claim to have measured the physical peak of 256 MiB retention.
        self.cache.used=self.cache._used_bound=256<<20
        new=self.product()
        self.assertEqual(self.cache.items,{})
        hashed=[];real=admission.digest
        def observed(raw):
            hashed.append(raw);return real(raw)
        with mock.patch.object(admission,'digest',observed):new.recheck()
        self.assertEqual(hashed,[b'alpha',b'omega'])
        self.assertEqual(self.cache.used,256<<20)
    def test_11_remaining_budget_is_shared_and_not_evicted(self):
        self.cache.used=self.cache._used_bound=(256<<20)-5
        first=self.product()
        self.assertEqual(len(self.cache.items),1)
        issued=next(iter(self.cache.items.values()))
        self.assertEqual(self.cache.used,256<<20)
        other=self.root/'other';other.mkdir();(other/'a').write_bytes(b'alpha')
        second=self.product(other);second.recheck()
        self.assertEqual(len(self.cache.items),1)
        self.assertIs(next(iter(self.cache.items.values())),issued)
        self.assertEqual(self.cache.used,256<<20)
    def test_12_domains_include_complete_root_and_identity(self):
        first=self.product()
        other=self.root/'other';other.mkdir();(other/'a').write_bytes(b'alpha')
        second=self.product(other)
        roots={key[0]for key in self.cache.items}
        self.assertEqual(roots,{str(self.root),str(other)})
        self.assertEqual(len(self.cache.items),3)
        second.recheck()
    def test_13_factory_binding_change_refuses_without_fallback(self):
        new=self.product();saved=dict(self.cache.items)
        new._product_matcher=lambda _witness,_raw:('0'*40,'0'*64)
        with self.assertRaisesRegex(ValueError,'reader binding changed'):new.recheck()
        self.assertEqual(self.cache.items,saved)
    def test_14_cross_process_cache_owner_refuses(self):
        new=self.product();r,w=os.pipe();pid=os.fork()
        if pid==0:
            os.close(r)
            try:
                new.recheck();os.write(w,b'ACCEPT')
            except ValueError as error:
                os.write(w,('REFUSE:'+str(error)).encode())
            finally:
                os.close(w);os._exit(0)
        os.close(w)
        try:
            result=os.read(r,4096)
        finally:
            os.close(r);actual,status=os.waitpid(pid,0)
        self.assertEqual((actual,status),(pid,0));self.assertTrue(result.startswith(b'REFUSE:source byte witnesses'))
        new.recheck()
    def test_15_real_g3_product_factory_uses_one_bound_budget(self):
        kind=g3.compiler_type(base);current=object.__new__(kind)
        current.admission=admission
        current.context=SimpleNamespace(selection=self.read_selection)
        current._product_byte_witnesses=current._product_byte_witnesses_bound=self.cache
        new=current.product_tree(self.root)
        self.assertIs(type(new),admission.ProductEvidenceTree)
        self.assertIs(new._product_witnesses,self.cache);new.recheck()
        current._product_byte_witnesses=admission.CompleteSourceByteWitnesses()
        with self.assertRaisesRegex(ValueError,'construction binding changed'):
            current.product_tree(self.root)
    def test_17_late_initial_read_failure_keeps_witness_snapshot_empty(self):
        capture=self.read_selection.capture_file
        counts={}
        def fail_second_z(path,maximum):
            value=capture(path,maximum)
            counts[path.name]=counts.get(path.name,0)+1
            if path.name=='z' and counts[path.name]==2:
                raise OSError('late original initial read failure')
            return value
        self.read_selection.capture_file=fail_second_z
        with self.assertRaisesRegex(OSError,'late original initial read failure'):
            self.product()
        self.assertEqual(self.cache.items,{})
        self.assertEqual(self.cache.used,0)
    def test_16_existing_lineages_readers_and_recheck_boundaries_unchanged(self):
        before=ast.parse(PRODUCT_ORIGINALS[ADMISSION])
        after=ast.parse((ROOT/ADMISSION).read_bytes())
        old={node.name:node for node in before.body if isinstance(node,(ast.ClassDef,ast.FunctionDef,ast.AsyncFunctionDef))}
        new={node.name:node for node in after.body if isinstance(node,(ast.ClassDef,ast.FunctionDef,ast.AsyncFunctionDef))}
        self.assertEqual(set(new)-set(old),{'ProductEvidenceTree'})
        for name,node in old.items():self.assertEqual(ast.dump(node),ast.dump(new[name]),name)
        def nested(raw):
            top=ast.parse(raw)
            outer=next(n for n in top.body if isinstance(n,ast.FunctionDef)and n.name=='compiler_type')
            kind=next(n for n in outer.body if isinstance(n,ast.ClassDef)and n.name=='CurrentServiceCompilerV2')
            return {n.name:n for n in kind.body if isinstance(n,ast.FunctionDef)}
        old=nested(PRODUCT_ORIGINALS[G3]);new=nested((ROOT/G3).read_bytes())
        for name in ('_check_inputs','_recheck','bootstrap','start_read_workers','loaded_sources'):
            self.assertEqual(ast.dump(old[name]),ast.dump(new[name]),name)

    def test_18_real_compiler_api_exports_the_original_issuer_and_matcher(self):
        api=base.compiler_api()
        self.assertIs(api.source_byte_witness,base.source_byte_witness)
        self.assertIs(api.source_byte_match,base.source_byte_match)
        raw=b'full raw product witness through the actual compiler API'
        issued=api.source_byte_witness(raw)
        self.assertIs(type(issued),base.SourceByteWitness)
        self.assertEqual(api.source_byte_match(issued,raw),
            (hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),
             hashlib.sha256(raw).hexdigest()))
        self.assertIsNone(api.source_byte_match(issued,raw+b'!'))
        with self.assertRaisesRegex(ValueError,'original process-owned immutable source byte witness changed'):
            api.source_byte_match(object.__new__(base.SourceByteWitness),raw)
    def test_19_real_compiler_api_reaches_the_original_product_reader_and_refusal(self):
        api=base.compiler_api()
        kind=g3.compiler_type(api);current=object.__new__(kind)
        current.admission=admission
        current.context=SimpleNamespace(selection=self.read_selection)
        current._product_byte_witnesses=current._product_byte_witnesses_bound=self.cache
        product=current.product_tree(self.root)
        self.assertIs(type(product),admission.ProductEvidenceTree)
        self.assertIs(product._product_factory,api.source_byte_witness)
        self.assertIs(product._product_matcher,api.source_byte_match)
        self.assertIs(product._product_witnesses,self.cache)
        self.calls.clear();product.recheck()
        self.assertEqual([Path(p).name for p,_ in self.calls],['a','z'])
        (self.root/'a').write_bytes(b'other')
        self.calls.clear()
        with self.assertRaisesRegex(ValueError,'original generation file bytes or custody changed: .*a$'):
            product.recheck()
        self.assertEqual([Path(p).name for p,_ in self.calls],['a'])

if __name__=='__main__':
    unittest.main(verbosity=2)

