# Copyright  2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exact source-only inverses for issued complete-byte digest witnesses.

No runtime compiler imports this test/authoring helper. Every accepted input
is the complete reviewed successor; every inverse returns the complete pinned
predecessor. This source proof grants no cold, native, or whole-graph result.
"""
import hashlib

PARENT = 'f551ecf614196b1b089d0d35267a8b1a74737a3e'
PRODUCTION = {'scripts/public_current_member_compiler.py': {'after': {'bytes': 40056,
                                                         'sha256': 'af33c9452ff0887f565d19b2b48b6351e2e59640e7d101c435f0ce565d9ce292'},
                                               'before': {'bytes': 38216,
                                                          'sha256': '13c4dfcc4f55b07838e33f530b26738050a4e2210f0e2ee71cc8f7d0891815ac'},
                                               'edits': [['import stat\n'
                                                          'import subprocess\n'
                                                          'import sys\n'
                                                          'import types\n'
                                                          '\n'
                                                          'SELF = '
                                                          '"scripts/public_current_member_compiler.py"\n'
                                                          'BINDING = "native/runtime_mcp_sources.json"\n'
                                                          'CURRENT = '
                                                          '"scripts/public_hia_service_compiler.py"\n',
                                                          'import stat\n'
                                                          'import subprocess\n'
                                                          'import sys\n'
                                                          'import types\n'
                                                          'import weakref\n'
                                                          '\n'
                                                          'SELF = '
                                                          '"scripts/public_current_member_compiler.py"\n'
                                                          'BINDING = "native/runtime_mcp_sources.json"\n'
                                                          'CURRENT = '
                                                          '"scripts/public_hia_service_compiler.py"\n'],
                                                         ['    for name, value in pairs:\n'
                                                          '        require(name not in out, "duplicate JSON '
                                                          'key: " + name)\n'
                                                          '        out[name] = value\n'
                                                          '    return out\n'
                                                          '\n'
                                                          '\n'
                                                          'def read(path):\n'
                                                          '    path = Path(path)\n',
                                                          '    for name, value in pairs:\n'
                                                          '        require(name not in out, "duplicate JSON '
                                                          'key: " + name)\n'
                                                          '        out[name] = value\n'
                                                          '    return out\n'
                                                          '\n'
                                                          '\n'
                                                          'class SourceByteWitness:\n'
                                                          '    """Opaque capability for bytes actually '
                                                          'hashed by this reader\'s issuer."""\n'
                                                          "    __slots__ = ('__weakref__',)\n"
                                                          '\n'
                                                          '    def __new__(cls, raw):\n'
                                                          "        require(cls is SourceByteWitness, 'exact "
                                                          "source byte witness type required')\n"
                                                          '        return source_byte_witness(raw)\n'
                                                          '\n'
                                                          '\n'
                                                          'def _source_byte_witness_helpers():\n'
                                                          '    witness_type = SourceByteWitness\n'
                                                          '    issued = weakref.WeakKeyDictionary()\n'
                                                          '\n'
                                                          '    def source_byte_witness(raw):\n'
                                                          "        require(type(raw) is bytes, 'immutable "
                                                          "source bytes required for digest retention')\n"
                                                          '        record = (os.getpid(), raw,\n'
                                                          "            hashlib.sha1(b'blob ' + "
                                                          "str(len(raw)).encode() + b'\\0' + "
                                                          'raw).hexdigest(),\n'
                                                          '            hashlib.sha256(raw).hexdigest())\n'
                                                          '        item = object.__new__(witness_type)\n'
                                                          '        issued[item] = record\n'
                                                          '        return item\n'
                                                          '\n'
                                                          '    def source_byte_match(item, raw):\n'
                                                          '        require(type(item) is witness_type and '
                                                          'type(raw) is bytes,\n'
                                                          "                'original process-owned immutable "
                                                          "source byte witness changed')\n"
                                                          '        record = issued.get(item)\n'
                                                          '        require(record is not None and record[0] '
                                                          '== os.getpid(),\n'
                                                          "                'original process-owned immutable "
                                                          "source byte witness changed')\n"
                                                          '        return record[2:] if raw == record[1] '
                                                          'else None\n'
                                                          '\n'
                                                          '    return source_byte_witness, '
                                                          'source_byte_match\n'
                                                          '\n'
                                                          '\n'
                                                          'source_byte_witness, source_byte_match = '
                                                          '_source_byte_witness_helpers()\n'
                                                          '\n'
                                                          '\n'
                                                          'def read(path):\n'
                                                          '    path = Path(path)\n'],
                                                         ['    return projected\n'
                                                          '\n'
                                                          '\n'
                                                          '\n'
                                                          'def read_runtime_source_member(root, name, mode, '
                                                          'blob, source_bindings, binding_name):\n'
                                                          '    """Perform one original complete Runtime '
                                                          'source check without projecting its bytes."""\n'
                                                          '    path = Path(name)\n'
                                                          '    require(not path.is_absolute() and ".." not '
                                                          'in path.parts and path.as_posix() == name,\n'
                                                          '            "invalid complete Runtime source '
                                                          'path")\n'
                                                          '    raw = read(root / name)\n'
                                                          '    expected_mode = 0o755 if mode == b"100755" '
                                                          'else 0o644\n'
                                                          '    require(stat.S_IMODE((root / '
                                                          'name).stat().st_mode) == expected_mode\n'
                                                          '            and hashlib.sha1(b"blob " + '
                                                          'str(len(raw)).encode() + b"\\0" + '
                                                          'raw).hexdigest()\n'
                                                          '            == blob.decode(), "Runtime physical '
                                                          'source differs from Git: " + name)\n'
                                                          '    if name != binding_name:\n'
                                                          '        require(pin(raw) == '
                                                          'source_bindings[name],\n'
                                                          '                "complete Runtime source binding '
                                                          'differs: " + name)\n'
                                                          '    return len(raw)\n'
                                                          '\n'
                                                          '\n'
                                                          'def runtime_source_reader_binding():\n'
                                                          '    return tuple((name, globals()[name], '
                                                          'globals()[name].__code__) for name in\n'
                                                          '                 ("read_runtime_source_member", '
                                                          '"read", "require", "pin"))\n'
                                                          '\n'
                                                          '\n'
                                                          'class CurrentPublicCompiler:\n'
                                                          '    """One real cold admission, then original '
                                                          'compilation of flat public members."""\n',
                                                          '    return projected\n'
                                                          '\n'
                                                          '\n'
                                                          '\n'
                                                          'def read_runtime_source_member(root, name, mode, '
                                                          'blob, source_bindings, binding_name, *,\n'
                                                          '                               '
                                                          '_byte_witness=None, _retain_raw=False):\n'
                                                          '    """Perform one original complete Runtime '
                                                          'source check without projecting its bytes."""\n'
                                                          '    path = Path(name)\n'
                                                          '    require(not path.is_absolute() and ".." not '
                                                          'in path.parts and path.as_posix() == name,\n'
                                                          '            "invalid complete Runtime source '
                                                          'path")\n'
                                                          '    raw = read(root / name)\n'
                                                          '    expected_mode = 0o755 if mode == b"100755" '
                                                          'else 0o644\n'
                                                          '    mode_matches = stat.S_IMODE((root / '
                                                          'name).stat().st_mode) == expected_mode\n'
                                                          '    digests = (source_byte_match(_byte_witness, '
                                                          'raw)\n'
                                                          '               if mode_matches and _byte_witness '
                                                          'is not None else None)\n'
                                                          '    require(mode_matches\n'
                                                          '            and (digests[0] if digests is not '
                                                          'None else\n'
                                                          '                 hashlib.sha1(b"blob " + '
                                                          'str(len(raw)).encode() + b"\\0" + '
                                                          'raw).hexdigest())\n'
                                                          '            == blob.decode(), "Runtime physical '
                                                          'source differs from Git: " + name)\n'
                                                          '    if name != binding_name:\n'
                                                          '        actual = ({"bytes": len(raw), "sha256": '
                                                          'digests[1]} if digests is not None else '
                                                          'pin(raw))\n'
                                                          '        require(actual == source_bindings[name],\n'
                                                          '                "complete Runtime source binding '
                                                          'differs: " + name)\n'
                                                          '    return (len(raw), raw) if _retain_raw else '
                                                          'len(raw)\n'
                                                          '\n'
                                                          '\n'
                                                          'def runtime_source_reader_binding():\n'
                                                          '    return tuple((name, globals()[name], '
                                                          'globals()[name].__code__) for name in\n'
                                                          '                 ("read_runtime_source_member", '
                                                          '"read", "require", "pin",\n'
                                                          '                  "source_byte_witness", '
                                                          '"source_byte_match"))\n'
                                                          '\n'
                                                          '\n'
                                                          'class CurrentPublicCompiler:\n'
                                                          '    """One real cold admission, then original '
                                                          'compilation of flat public members."""\n']]},
 'scripts/public_hia_service_compiler.py': {'after': {'bytes': 38741,
                                                      'sha256': '31f9df0a2f16f471070617b909f91793653dfa7d3512c5b5508088f0b84e3971'},
                                            'before': {'bytes': 36864,
                                                       'sha256': 'ff582dd9706cd901c57ee7694a82bf9684d29b8ee1a85a9005c05df35348f8e0'},
                                            'edits': [['import sys\n'
                                                       'import time\n'
                                                       'import traceback\n'
                                                       'import types\n'
                                                       '\n'
                                                       "PROFILE = 'native/public_hia_service_compiler.json'\n"
                                                       "BUILDER = 'scripts/public_hia_service_external.py'\n"
                                                       "SELF = 'scripts/public_hia_service_compiler.py'\n",
                                                       'import sys\n'
                                                       'import time\n'
                                                       'import traceback\n'
                                                       'import types\n'
                                                       'import weakref\n'
                                                       '\n'
                                                       "PROFILE = 'native/public_hia_service_compiler.json'\n"
                                                       "BUILDER = 'scripts/public_hia_service_external.py'\n"
                                                       "SELF = 'scripts/public_hia_service_compiler.py'\n"],
                                                      ['def identity(raw):\n'
                                                       "    return {'bytes': len(raw), 'sha256': "
                                                       'hashlib.sha256(raw).hexdigest()}\n'
                                                       '\n'
                                                       '\n'
                                                       'def read_regular(path):\n'
                                                       '    path = Path(path)\n'
                                                       '    before = path.lstat()\n'
                                                       '    require(path.resolve(strict=True) == path and '
                                                       'stat.S_ISREG(before.st_mode)\n',
                                                       'def identity(raw):\n'
                                                       "    return {'bytes': len(raw), 'sha256': "
                                                       'hashlib.sha256(raw).hexdigest()}\n'
                                                       '\n'
                                                       '\n'
                                                       'class SourceByteWitness:\n'
                                                       '    """Opaque capability for bytes actually hashed '
                                                       'by this reader\'s issuer."""\n'
                                                       "    __slots__ = ('__weakref__',)\n"
                                                       '\n'
                                                       '    def __new__(cls, raw):\n'
                                                       "        require(cls is SourceByteWitness, 'exact "
                                                       "source byte witness type required')\n"
                                                       '        return source_byte_witness(raw)\n'
                                                       '\n'
                                                       '\n'
                                                       'def _source_byte_witness_helpers():\n'
                                                       '    witness_type = SourceByteWitness\n'
                                                       '    issued = weakref.WeakKeyDictionary()\n'
                                                       '\n'
                                                       '    def source_byte_witness(raw):\n'
                                                       "        require(type(raw) is bytes, 'immutable "
                                                       "source bytes required for digest retention')\n"
                                                       '        record = (os.getpid(), raw,\n'
                                                       "            hashlib.sha1(b'blob ' + "
                                                       "str(len(raw)).encode() + b'\\0' + raw).hexdigest(),\n"
                                                       '            hashlib.sha256(raw).hexdigest())\n'
                                                       '        item = object.__new__(witness_type)\n'
                                                       '        issued[item] = record\n'
                                                       '        return item\n'
                                                       '\n'
                                                       '    def source_byte_match(item, raw):\n'
                                                       '        require(type(item) is witness_type and '
                                                       'type(raw) is bytes,\n'
                                                       "                'original process-owned immutable "
                                                       "source byte witness changed')\n"
                                                       '        record = issued.get(item)\n'
                                                       '        require(record is not None and record[0] == '
                                                       'os.getpid(),\n'
                                                       "                'original process-owned immutable "
                                                       "source byte witness changed')\n"
                                                       '        return record[2:] if raw == record[1] else '
                                                       'None\n'
                                                       '\n'
                                                       '    return source_byte_witness, source_byte_match\n'
                                                       '\n'
                                                       '\n'
                                                       'source_byte_witness, source_byte_match = '
                                                       '_source_byte_witness_helpers()\n'
                                                       '\n'
                                                       '\n'
                                                       'def read_regular(path):\n'
                                                       '    path = Path(path)\n'
                                                       '    before = path.lstat()\n'
                                                       '    require(path.resolve(strict=True) == path and '
                                                       'stat.S_ISREG(before.st_mode)\n'],
                                                      ['    finally:\n'
                                                       '        os.close(descriptor)\n'
                                                       '\n'
                                                       '\n'
                                                       'def read_source_member(root, row, kind_reason, '
                                                       'source_reason):\n'
                                                       "    metadata, raw_name = row.split(b'\\t', 1)\n"
                                                       '    mode, kind, blob = metadata.split()\n'
                                                       "    require(kind == b'blob' and mode in (b'100644', "
                                                       "b'100755'), kind_reason)\n"
                                                       "    name = raw_name.decode('utf-8')\n"
                                                       '    raw = read_regular(root / name)\n'
                                                       "    require(hashlib.sha1(b'blob ' + "
                                                       "str(len(raw)).encode() + b'\\0' + raw).hexdigest() "
                                                       '== blob.decode()\n'
                                                       '            and bool((root / name).stat().st_mode & '
                                                       "0o111) == (mode == b'100755'),\n"
                                                       '            source_reason + name)\n'
                                                       "    return name, {**identity(raw), 'mode': "
                                                       "mode.decode(), 'git_blob': blob.decode()}\n"
                                                       '\n'
                                                       '\n'
                                                       'def source_reader_binding():\n'
                                                       '    return tuple((name, globals()[name], '
                                                       'globals()[name].__code__)\n'
                                                       "                 for name in ('read_source_member', "
                                                       "'read_regular', 'require', 'identity'))\n"
                                                       '\n'
                                                       '\n'
                                                       'def write_json(path, value):\n'
                                                       "    with path.open('x') as stream:\n",
                                                       '    finally:\n'
                                                       '        os.close(descriptor)\n'
                                                       '\n'
                                                       '\n'
                                                       'def read_source_member(root, row, kind_reason, '
                                                       'source_reason, *, _byte_witness=None, '
                                                       '_retain_raw=False):\n'
                                                       "    metadata, raw_name = row.split(b'\\t', 1)\n"
                                                       '    mode, kind, blob = metadata.split()\n'
                                                       "    require(kind == b'blob' and mode in (b'100644', "
                                                       "b'100755'), kind_reason)\n"
                                                       "    name = raw_name.decode('utf-8')\n"
                                                       '    raw = read_regular(root / name)\n'
                                                       '    digests = source_byte_match(_byte_witness, raw) '
                                                       'if _byte_witness is not None else None\n'
                                                       '    actual_blob = (digests[0] if digests is not None '
                                                       'else\n'
                                                       "        hashlib.sha1(b'blob ' + "
                                                       "str(len(raw)).encode() + b'\\0' + raw).hexdigest())\n"
                                                       '    require(actual_blob == blob.decode()\n'
                                                       '            and bool((root / name).stat().st_mode & '
                                                       "0o111) == (mode == b'100755'),\n"
                                                       '            source_reason + name)\n'
                                                       "    member = ({'bytes': len(raw), 'sha256': "
                                                       'digests[1]} if digests is not None else '
                                                       'identity(raw))\n'
                                                       "    result = name, {**member, 'mode': mode.decode(), "
                                                       "'git_blob': blob.decode()}\n"
                                                       '    return (*result, raw) if _retain_raw else '
                                                       'result\n'
                                                       '\n'
                                                       '\n'
                                                       'def source_reader_binding():\n'
                                                       '    return tuple((name, globals()[name], '
                                                       'globals()[name].__code__)\n'
                                                       "                 for name in ('read_source_member', "
                                                       "'read_regular', 'require', 'identity',\n"
                                                       "                              'source_byte_witness', "
                                                       "'source_byte_match'))\n"
                                                       '\n'
                                                       '\n'
                                                       'def write_json(path, value):\n'
                                                       "    with path.open('x') as stream:\n"],
                                                      ['        read_source_member=read_source_member, '
                                                       'source_reader_binding=source_reader_binding)\n',
                                                       '        read_source_member=read_source_member, '
                                                       'source_reader_binding=source_reader_binding,\n'
                                                       '        source_byte_witness=source_byte_witness, '
                                                       'source_byte_match=source_byte_match)\n']]},
 'scripts/public_hia_service_g3.py': {'after': {'bytes': 65086,
                                                'sha256': 'fb8f6ec45fed15e2e46b66bfd140a65b881cd2b1d532f108153c28a91c536e4f'},
                                      'before': {'bytes': 60375,
                                                 'sha256': '8ee98ff9d48acaf64928aa187bdce4f01dbe0d6ad35b932d833cf2422b3c3c21'},
                                      'edits': [["    'generate_compiler_module_v5': "
                                                 "'experiments/hia_compiler_modules_v5/generate_compiler_module_v5.py',\n"
                                                 "    'generate_compiler_module_v5_transport': "
                                                 "'experiments/hia_compiler_modules_v5/generate_compiler_module_v5_transport.py',\n"
                                                 '}\n'
                                                 'DRIVER_PINS = {\n'
                                                 "    'current_consumer_admission.py': "
                                                 "'f0d2c9703400db0c33d7d6734607e4ac79142bbf6a3b6fc5b377f9aecf5eb478',\n"
                                                 "    'run_current_consumer.py': "
                                                 "'a95d2ab00c24c91778c3329732405c6b42ebb6cec46c0f02f4baf0e73d0ec81c',\n"
                                                 "    'run_current_source_slot_bridge.py': "
                                                 "'d6e9f66e3bba5c142b2e3067b5d8292d8bed23a79cd5bbac3a53c71da14d9e6f',\n"
                                                 "    'test_current_consumer_bindings.py': "
                                                 "'ee17060ebf3b1dea0ace0ccf3b2f426f627b0899123ec78db4117bdd4160a9d9',\n"
                                                 '}\n',
                                                 "    'generate_compiler_module_v5': "
                                                 "'experiments/hia_compiler_modules_v5/generate_compiler_module_v5.py',\n"
                                                 "    'generate_compiler_module_v5_transport': "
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
                                                 "'ee17060ebf3b1dea0ace0ccf3b2f426f627b0899123ec78db4117bdd4160a9d9',\n"
                                                 '}\n'],
                                                ["    'generate_compiler_module_v5_transport': "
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
                                                              'before': {'bytes': 75527,
                                                                         'sha256': 'f0d2c9703400db0c33d7d6734607e4ac79142bbf6a3b6fc5b377f9aecf5eb478'},
                                                              'edits': [['            result.append(item)\n'
                                                                         '    flush()\n'
                                                                         '    return tuple(result), '
                                                                         'tuple(batches)\n'
                                                                         '\n'
                                                                         '_READ_WORKER_INPUTS = None\n'
                                                                         '_READ_SOURCE_INPUTS = None\n'
                                                                         '_READ_FROZEN_INPUTS = None\n'
                                                                         '_READ_RUNTIME_INPUTS = None\n'
                                                                         '\n'
                                                                         '\n'
                                                                         'def '
                                                                         '_initialize_complete_reads(inputs, '
                                                                         'source_inputs, parent, '
                                                                         'frozen_inputs=(), '
                                                                         'runtime_box=None):\n'
                                                                         '    global _READ_WORKER_INPUTS, '
                                                                         '_READ_SOURCE_INPUTS, '
                                                                         '_READ_FROZEN_INPUTS, '
                                                                         '_READ_RUNTIME_INPUTS\n'
                                                                         '    require(os.getppid() == '
                                                                         'parent, "evidence reader has a '
                                                                         'different process owner")\n'
                                                                         '    _READ_WORKER_INPUTS = inputs\n'
                                                                         '    _READ_SOURCE_INPUTS = '
                                                                         'source_inputs\n'
                                                                         '    _READ_FROZEN_INPUTS = '
                                                                         'frozen_inputs\n'
                                                                         '    _READ_RUNTIME_INPUTS = '
                                                                         'runtime_box[0] if runtime_box is '
                                                                         'not None else None\n'
                                                                         '\n'
                                                                         '\n'
                                                                         'def _read_complete_slice(index, '
                                                                         'indices):\n'
                                                                         '    root, selection, rows = '
                                                                         '_READ_WORKER_INPUTS[index]\n',
                                                                         '            result.append(item)\n'
                                                                         '    flush()\n'
                                                                         '    return tuple(result), '
                                                                         'tuple(batches)\n'
                                                                         '\n'
                                                                         '\n'
                                                                         'class '
                                                                         'CompleteSourceByteWitnesses:\n'
                                                                         '    """One reader process retains '
                                                                         'bounded, actually hashed immutable '
                                                                         'raw bytes.\n'
                                                                         '\n'
                                                                         '    This is never a file-read or '
                                                                         'admission cache. A caller obtains '
                                                                         'a witness\n'
                                                                         "    only for the original reader's "
                                                                         'current row; the reader still '
                                                                         'freshly opens\n'
                                                                         '    and reads that file and checks '
                                                                         'the full byte value before using a '
                                                                         'digest.\n'
                                                                         '    Exhausting the retention '
                                                                         'allowance keeps the original '
                                                                         'hashing path.\n'
                                                                         '    """\n'
                                                                         '    def __init__(self):\n'
                                                                         '        self.owner = os.getpid()\n'
                                                                         '        self.items = {}\n'
                                                                         '        self.used = 0\n'
                                                                         '        self._bound = self.owner, '
                                                                         'self.items\n'
                                                                         '        self._used_bound = '
                                                                         'self.used\n'
                                                                         '\n'
                                                                         '    def check_scope(self):\n'
                                                                         '        require(type(self.owner) '
                                                                         'is int and self.owner == '
                                                                         'self._bound[0] == os.getpid()\n'
                                                                         '                and '
                                                                         'type(self.items) is dict and '
                                                                         'self.items is self._bound[1]\n'
                                                                         '                and '
                                                                         'type(self.used) is int and '
                                                                         'self.used is self._used_bound\n'
                                                                         '                and 0 <= self.used '
                                                                         '<= (256 << 20) and len(self.items) '
                                                                         '<= 32768,\n'
                                                                         '                "source byte '
                                                                         'witnesses left their original '
                                                                         'bounded reader process")\n'
                                                                         '\n'
                                                                         '    def get(self, key):\n'
                                                                         '        self.check_scope()\n'
                                                                         '        return '
                                                                         'self.items.get(key)\n'
                                                                         '\n'
                                                                         '    def retain(self, key, raw, '
                                                                         'factory):\n'
                                                                         '        self.check_scope()\n'
                                                                         '        require(type(raw) is '
                                                                         'bytes, "immutable complete source '
                                                                         'bytes required")\n'
                                                                         '        if key not in self.items '
                                                                         'and len(self.items) < 32768 and '
                                                                         'len(raw) <= (256 << 20) - '
                                                                         'self.used:\n'
                                                                         '            self.items[key] = '
                                                                         'factory(raw)\n'
                                                                         '            self.used += len(raw)\n'
                                                                         '            self._used_bound = '
                                                                         'self.used\n'
                                                                         '\n'
                                                                         '\n'
                                                                         '_READ_SOURCE_WITNESSES = None\n'
                                                                         '_READ_RUNTIME_WITNESSES = None\n'
                                                                         '_READ_WITNESS_OWNER = None\n'
                                                                         '\n'
                                                                         '_READ_WORKER_INPUTS = None\n'
                                                                         '_READ_SOURCE_INPUTS = None\n'
                                                                         '_READ_FROZEN_INPUTS = None\n'
                                                                         '_READ_RUNTIME_INPUTS = None\n'
                                                                         '\n'
                                                                         '\n'
                                                                         'def '
                                                                         '_initialize_complete_reads(inputs, '
                                                                         'source_inputs, parent, '
                                                                         'frozen_inputs=(), '
                                                                         'runtime_box=None):\n'
                                                                         '    global _READ_WORKER_INPUTS, '
                                                                         '_READ_SOURCE_INPUTS, '
                                                                         '_READ_FROZEN_INPUTS, '
                                                                         '_READ_RUNTIME_INPUTS\n'
                                                                         '    global _READ_SOURCE_WITNESSES, '
                                                                         '_READ_RUNTIME_WITNESSES, '
                                                                         '_READ_WITNESS_OWNER\n'
                                                                         '    require(os.getppid() == '
                                                                         'parent, "evidence reader has a '
                                                                         'different process owner")\n'
                                                                         '    _READ_WORKER_INPUTS = inputs\n'
                                                                         '    _READ_SOURCE_INPUTS = '
                                                                         'source_inputs\n'
                                                                         '    _READ_FROZEN_INPUTS = '
                                                                         'frozen_inputs\n'
                                                                         '    _READ_RUNTIME_INPUTS = '
                                                                         'runtime_box[0] if runtime_box is '
                                                                         'not None else None\n'
                                                                         '    _READ_SOURCE_WITNESSES = '
                                                                         'CompleteSourceByteWitnesses()\n'
                                                                         '    _READ_RUNTIME_WITNESSES = '
                                                                         'CompleteSourceByteWitnesses()\n'
                                                                         '    _READ_WITNESS_OWNER = '
                                                                         '(os.getpid(), '
                                                                         '_READ_SOURCE_WITNESSES, '
                                                                         '_READ_RUNTIME_WITNESSES)\n'
                                                                         '\n'
                                                                         '\n'
                                                                         'def _read_complete_slice(index, '
                                                                         'indices):\n'
                                                                         '    root, selection, rows = '
                                                                         '_READ_WORKER_INPUTS[index]\n'],
                                                                        ['    return index, indices, count, '
                                                                         'size\n'
                                                                         '\n'
                                                                         '\n'
                                                                         'def _read_complete_sources(rows, '
                                                                         'kind_reason, source_reason):\n'
                                                                         '    root, reader, _bindings = '
                                                                         '_READ_SOURCE_INPUTS\n'
                                                                         '    return tuple(reader(root, row, '
                                                                         'kind_reason, source_reason) for '
                                                                         'row in rows)\n'
                                                                         '\n'
                                                                         '\n'
                                                                         'def '
                                                                         '_read_complete_runtime_sources(index, '
                                                                         'rows, source_bindings, '
                                                                         'binding_name):\n'
                                                                         '    root, reader, bindings, '
                                                                         '_binding_name, _binding_bytes = '
                                                                         '_READ_RUNTIME_INPUTS\n'
                                                                         '    for name, function, code in '
                                                                         'bindings:\n'
                                                                         '        '
                                                                         'require(reader.__globals__.get(name) '
                                                                         'is function and function.__code__ '
                                                                         'is code,\n'
                                                                         '                "complete Runtime '
                                                                         'source reader execution changed")\n'
                                                                         '    count, size = 0, 0\n'
                                                                         '    for name, mode, blob in rows:\n'
                                                                         '        size += reader(root, name, '
                                                                         'mode, blob, source_bindings, '
                                                                         'binding_name)\n'
                                                                         '        count += 1\n'
                                                                         '    return index, count, size\n'
                                                                         '\n'
                                                                         '\n',
                                                                         '    return index, indices, count, '
                                                                         'size\n'
                                                                         '\n'
                                                                         '\n'
                                                                         'def _read_complete_sources(rows, '
                                                                         'kind_reason, source_reason):\n'
                                                                         '    root, reader, bindings = '
                                                                         '_READ_SOURCE_INPUTS\n'
                                                                         '    if len(bindings) == 4:\n'
                                                                         '        return tuple(reader(root, '
                                                                         'row, kind_reason, source_reason) '
                                                                         'for row in rows)\n'
                                                                         '    require(_READ_WITNESS_OWNER[0] '
                                                                         '== os.getpid()\n'
                                                                         '            and '
                                                                         '_READ_SOURCE_WITNESSES is '
                                                                         '_READ_WITNESS_OWNER[1],\n'
                                                                         '            "complete compiler '
                                                                         'source byte witness owner '
                                                                         'changed")\n'
                                                                         '    result = []\n'
                                                                         '    for row in rows:\n'
                                                                         '        name, member, raw = '
                                                                         'reader(root, row, kind_reason, '
                                                                         'source_reason,\n'
                                                                         '            '
                                                                         '_byte_witness=_READ_SOURCE_WITNESSES.get(row), '
                                                                         '_retain_raw=True)\n'
                                                                         '        '
                                                                         '_READ_SOURCE_WITNESSES.retain(row, '
                                                                         'raw, bindings[-2][1])\n'
                                                                         '        result.append((name, '
                                                                         'member))\n'
                                                                         '    return tuple(result)\n'
                                                                         '\n'
                                                                         '\n'
                                                                         'def '
                                                                         '_read_complete_runtime_sources(index, '
                                                                         'rows, source_bindings, '
                                                                         'binding_name):\n'
                                                                         '    root, reader, bindings, '
                                                                         '_binding_name, _binding_bytes = '
                                                                         '_READ_RUNTIME_INPUTS\n'
                                                                         '    for name, function, code in '
                                                                         'bindings:\n'
                                                                         '        '
                                                                         'require(reader.__globals__.get(name) '
                                                                         'is function and function.__code__ '
                                                                         'is code,\n'
                                                                         '                "complete Runtime '
                                                                         'source reader execution changed")\n'
                                                                         '    count, size = 0, 0\n'
                                                                         '    if len(bindings) != 4:\n'
                                                                         '        '
                                                                         'require(_READ_WITNESS_OWNER[0] == '
                                                                         'os.getpid()\n'
                                                                         '                and '
                                                                         '_READ_RUNTIME_WITNESSES is '
                                                                         '_READ_WITNESS_OWNER[2],\n'
                                                                         '                "complete Runtime '
                                                                         'source byte witness owner '
                                                                         'changed")\n'
                                                                         '    for name, mode, blob in rows:\n'
                                                                         '        if len(bindings) == 4:\n'
                                                                         '            size += reader(root, '
                                                                         'name, mode, blob, source_bindings, '
                                                                         'binding_name)\n'
                                                                         '        else:\n'
                                                                         '            key = name, mode, '
                                                                         'blob, binding_name\n'
                                                                         '            length, raw = '
                                                                         'reader(root, name, mode, blob, '
                                                                         'source_bindings, binding_name,\n'
                                                                         '                '
                                                                         '_byte_witness=_READ_RUNTIME_WITNESSES.get(key), '
                                                                         '_retain_raw=True)\n'
                                                                         '            '
                                                                         '_READ_RUNTIME_WITNESSES.retain(key, '
                                                                         'raw, bindings[-2][1])\n'
                                                                         '            size += length\n'
                                                                         '        count += 1\n'
                                                                         '    return index, count, size\n'
                                                                         '\n'
                                                                         '\n'],
                                                                        ['                    and '
                                                                         'type(source_inputs[2]) is tuple\n'
                                                                         '                    and '
                                                                         'all(type(row) is tuple and '
                                                                         'len(row) == 3\n'
                                                                         '                            and '
                                                                         'type(row[1]) is '
                                                                         'type(_read_complete_sources)\n'
                                                                         '                            and '
                                                                         'row[1].__code__ is row[2] for row '
                                                                         'in source_inputs[2])\n'
                                                                         '                    and '
                                                                         'tuple(row[0] for row in '
                                                                         'source_inputs[2])\n'
                                                                         '                        == '
                                                                         "('read_source_member', "
                                                                         "'read_regular', 'require', "
                                                                         "'identity'),\n"
                                                                         '                    "explicit '
                                                                         'complete compiler source reader '
                                                                         'binding required")\n'
                                                                         '        self.source_inputs = '
                                                                         'source_inputs\n'
                                                                         '        '
                                                                         'require(type(frozen_batches) is '
                                                                         'tuple\n'
                                                                         '                and '
                                                                         'all(type(batch) is '
                                                                         'FrozenFileReadBatch for batch in '
                                                                         'frozen_batches),\n',
                                                                         '                    and '
                                                                         'type(source_inputs[2]) is tuple\n'
                                                                         '                    and '
                                                                         'all(type(row) is tuple and '
                                                                         'len(row) == 3\n'
                                                                         '                            and '
                                                                         'type(row[1]) is '
                                                                         'type(_read_complete_sources)\n'
                                                                         '                            and '
                                                                         'row[1].__code__ is row[2] for row '
                                                                         'in source_inputs[2])\n'
                                                                         '                    and '
                                                                         'tuple(row[0] for row in '
                                                                         'source_inputs[2]) in (\n'
                                                                         '                        '
                                                                         "('read_source_member', "
                                                                         "'read_regular', 'require', "
                                                                         "'identity'),\n"
                                                                         '                        '
                                                                         "('read_source_member', "
                                                                         "'read_regular', 'require', "
                                                                         "'identity',\n"
                                                                         '                         '
                                                                         "'source_byte_witness', "
                                                                         "'source_byte_match')),\n"
                                                                         '                    "explicit '
                                                                         'complete compiler source reader '
                                                                         'binding required")\n'
                                                                         '        self.source_inputs = '
                                                                         'source_inputs\n'
                                                                         '        '
                                                                         'require(type(frozen_batches) is '
                                                                         'tuple\n'
                                                                         '                and '
                                                                         'all(type(batch) is '
                                                                         'FrozenFileReadBatch for batch in '
                                                                         'frozen_batches),\n'],
                                                                        ['                and type(bindings) '
                                                                         'is tuple\n'
                                                                         '                and all(type(row) '
                                                                         'is tuple and len(row) == 3\n'
                                                                         '                        and '
                                                                         'type(row[1]) is '
                                                                         'type(_read_complete_sources)\n'
                                                                         '                        and '
                                                                         'row[1].__code__ is row[2] for row '
                                                                         'in bindings)\n'
                                                                         '                and tuple(row[0] '
                                                                         'for row in bindings) ==\n'
                                                                         '                    '
                                                                         '("read_runtime_source_member", '
                                                                         '"read", "require", "pin")\n'
                                                                         '                and reader is '
                                                                         'bindings[0][1]\n'
                                                                         '                and '
                                                                         'type(binding_name) is str and '
                                                                         'bool(binding_name)\n'
                                                                         '                and not '
                                                                         'Path(binding_name).is_absolute() '
                                                                         'and ".." not in '
                                                                         'Path(binding_name).parts\n'
                                                                         '                and '
                                                                         'Path(binding_name).as_posix() == '
                                                                         'binding_name\n',
                                                                         '                and type(bindings) '
                                                                         'is tuple\n'
                                                                         '                and all(type(row) '
                                                                         'is tuple and len(row) == 3\n'
                                                                         '                        and '
                                                                         'type(row[1]) is '
                                                                         'type(_read_complete_sources)\n'
                                                                         '                        and '
                                                                         'row[1].__code__ is row[2] for row '
                                                                         'in bindings)\n'
                                                                         '                and tuple(row[0] '
                                                                         'for row in bindings) in (\n'
                                                                         '                    '
                                                                         '("read_runtime_source_member", '
                                                                         '"read", "require", "pin"),\n'
                                                                         '                    '
                                                                         '("read_runtime_source_member", '
                                                                         '"read", "require", "pin",\n'
                                                                         '                     '
                                                                         '"source_byte_witness", '
                                                                         '"source_byte_match"))\n'
                                                                         '                and reader is '
                                                                         'bindings[0][1]\n'
                                                                         '                and '
                                                                         'type(binding_name) is str and '
                                                                         'bool(binding_name)\n'
                                                                         '                and not '
                                                                         'Path(binding_name).is_absolute() '
                                                                         'and ".." not in '
                                                                         'Path(binding_name).parts\n'
                                                                         '                and '
                                                                         'Path(binding_name).as_posix() == '
                                                                         'binding_name\n'],
                                                                        ['            self.items[key] = '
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
CONTROLS = {'authoring/current_g3_fresh_profile_v1/source_controls.py': {'after': {'bytes': 32965,
                                                                        'sha256': 'f78dc725c7df9de8163d71209ca6e61e6dd7d438b68bda2f6041d042bbf340de'},
                                                              'before': {'bytes': 32387,
                                                                         'sha256': 'ef753671f23a7d84dbb9e613523a5f8b1f2534a6d5471d6dc1ea4fc593494aa8'},
                                                              'edits': [["    if {'bytes': len(restored), "
                                                                         "'sha256': "
                                                                         'hashlib.sha256(restored).hexdigest()} '
                                                                         "!= {'bytes': 60375, 'sha256': "
                                                                         "'debb07086f04bec9b85467c056cb62b8e062a165dd7ccafb30241cfe1894cd7f'}:\n"
                                                                         "        raise ValueError('complete "
                                                                         'original fresh-profile source '
                                                                         "differs')\n"
                                                                         '    return restored\n'
                                                                         '\n'
                                                                         '\n'
                                                                         '\n'
                                                                         'class Fixture:\n'
                                                                         '    def __init__(self, root, '
                                                                         'workers=4):\n',
                                                                         "    if {'bytes': len(restored), "
                                                                         "'sha256': "
                                                                         'hashlib.sha256(restored).hexdigest()} '
                                                                         "!= {'bytes': 60375, 'sha256': "
                                                                         "'debb07086f04bec9b85467c056cb62b8e062a165dd7ccafb30241cfe1894cd7f'}:\n"
                                                                         "        raise ValueError('complete "
                                                                         'original fresh-profile source '
                                                                         "differs')\n"
                                                                         '    return restored\n'
                                                                         '\n'
                                                                         '\n'
                                                                         '\n'
                                                                         'def '
                                                                         'source_before_digest_witnesses(name, '
                                                                         'raw):\n'
                                                                         '    """Admit the complete digest '
                                                                         'successor and restore only its '
                                                                         'reviewed edits."""\n'
                                                                         '    path = ROOT / '
                                                                         "'authoring/current_source_digest_v1/source_inverse.py'\n"
                                                                         "    namespace = {'__file__': "
                                                                         'str(path)}\n'
                                                                         '    '
                                                                         'exec(compile(path.read_bytes(), '
                                                                         "str(path), 'exec', "
                                                                         'dont_inherit=True), namespace)\n'
                                                                         '    return '
                                                                         "namespace['restore'](name, raw)\n"
                                                                         '\n'
                                                                         '\n'
                                                                         'class Fixture:\n'
                                                                         '    def __init__(self, root, '
                                                                         'workers=4):\n'],
                                                                        ['            '
                                                                         'self.assertEqual(reads, expected)\n'
                                                                         '            '
                                                                         'self.assertEqual(len(expected), '
                                                                         '5)\n'
                                                                         '\n'
                                                                         '    def '
                                                                         'test_full_predecessor_g3_source_inverse_preserves_every_old_check(self):\n'
                                                                         '        text = '
                                                                         'source_before_frozen_file_reads(source_before_complete_read_pools((ROOT '
                                                                         '/ '
                                                                         "'scripts/public_hia_service_g3.py').read_bytes())).decode()\n"
                                                                         '        start = '
                                                                         'text.index("FRESH_PROFILE_FIELD = '
                                                                         '\'external_profile_author\'\\n")\n'
                                                                         "        end = text.index('def "
                                                                         "selected_read_workers(profile):\\n', "
                                                                         'start)\n'
                                                                         '        text = text[:start] + '
                                                                         'text[end:]\n'
                                                                         '        additions = [\n',
                                                                         '            '
                                                                         'self.assertEqual(reads, expected)\n'
                                                                         '            '
                                                                         'self.assertEqual(len(expected), '
                                                                         '5)\n'
                                                                         '\n'
                                                                         '    def '
                                                                         'test_full_predecessor_g3_source_inverse_preserves_every_old_check(self):\n'
                                                                         '        text = '
                                                                         "source_before_frozen_file_reads(source_before_complete_read_pools(source_before_digest_witnesses('scripts/public_hia_service_g3.py', "
                                                                         '(ROOT / '
                                                                         "'scripts/public_hia_service_g3.py').read_bytes()))).decode()\n"
                                                                         '        start = '
                                                                         'text.index("FRESH_PROFILE_FIELD = '
                                                                         '\'external_profile_author\'\\n")\n'
                                                                         "        end = text.index('def "
                                                                         "selected_read_workers(profile):\\n', "
                                                                         'start)\n'
                                                                         '        text = text[:start] + '
                                                                         'text[end:]\n'
                                                                         '        additions = [\n'],
                                                                        ['                         '
                                                                         "'97f0bda34f5cfcb79a2b8b896328933540eeefd5d99ca62c9e16c3d943a58b26')\n"
                                                                         '\n'
                                                                         '\n'
                                                                         '    def '
                                                                         'test_complete_frozen_file_read_pin_inverse_restores_original_source(self):\n'
                                                                         '        raw = '
                                                                         'source_before_complete_read_pools((ROOT '
                                                                         '/ '
                                                                         "'scripts/public_hia_service_g3.py').read_bytes())\n"
                                                                         '        restored = '
                                                                         'source_before_frozen_file_reads(raw)\n'
                                                                         '        '
                                                                         'self.assertEqual(len(restored), '
                                                                         '60375)\n'
                                                                         '        '
                                                                         'self.assertEqual(hashlib.sha256(restored).hexdigest(), '
                                                                         "'debb07086f04bec9b85467c056cb62b8e062a165dd7ccafb30241cfe1894cd7f')\n"
                                                                         '        '
                                                                         'self.assertEqual(restored.replace(b"    '
                                                                         "'current_consumer_admission.py': "
                                                                         '\'0bd6f7e878c97f112fdf4e76adb9848924c387aa0dbd991b688d71f9882e470e\',\\n", '
                                                                         'b"    '
                                                                         "'current_consumer_admission.py': "
                                                                         '\'6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd\',\\n", '
                                                                         '1), raw)\n'
                                                                         '\n'
                                                                         '    def '
                                                                         'test_frozen_file_read_source_inverse_rejects_foreign_or_mutable_bytes(self):\n'
                                                                         '        raw = '
                                                                         'source_before_complete_read_pools((ROOT '
                                                                         '/ '
                                                                         "'scripts/public_hia_service_g3.py').read_bytes())\n"
                                                                         '        candidates = (raw + '
                                                                         "b'\\n', bytearray(raw),\n"
                                                                         '                      '
                                                                         'raw.replace(b"    '
                                                                         "'current_consumer_admission.py': "
                                                                         '\'6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd\',\\n", '
                                                                         'b"    '
                                                                         "'current_consumer_admission.py': "
                                                                         '\'0bd6f7e878c97f112fdf4e76adb9848924c387aa0dbd991b688d71f9882e470e\',\\n", '
                                                                         '1),\n'
                                                                         '                      '
                                                                         'raw.replace(b"    '
                                                                         "'current_consumer_admission.py': "
                                                                         '\'6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd\',\\n", '
                                                                         "b'', 1),\n"
                                                                         '                      '
                                                                         'raw.replace(b"    '
                                                                         "'current_consumer_admission.py': "
                                                                         '\'6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd\',\\n", '
                                                                         'b"    '
                                                                         "'current_consumer_admission.py': "
                                                                         '\'6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd\',\\n" '
                                                                         '* 2, 1))\n',
                                                                         '                         '
                                                                         "'97f0bda34f5cfcb79a2b8b896328933540eeefd5d99ca62c9e16c3d943a58b26')\n"
                                                                         '\n'
                                                                         '\n'
                                                                         '    def '
                                                                         'test_complete_frozen_file_read_pin_inverse_restores_original_source(self):\n'
                                                                         '        raw = '
                                                                         "source_before_complete_read_pools(source_before_digest_witnesses('scripts/public_hia_service_g3.py', "
                                                                         '(ROOT / '
                                                                         "'scripts/public_hia_service_g3.py').read_bytes()))\n"
                                                                         '        restored = '
                                                                         'source_before_frozen_file_reads(raw)\n'
                                                                         '        '
                                                                         'self.assertEqual(len(restored), '
                                                                         '60375)\n'
                                                                         '        '
                                                                         'self.assertEqual(hashlib.sha256(restored).hexdigest(), '
                                                                         "'debb07086f04bec9b85467c056cb62b8e062a165dd7ccafb30241cfe1894cd7f')\n"
                                                                         '        '
                                                                         'self.assertEqual(restored.replace(b"    '
                                                                         "'current_consumer_admission.py': "
                                                                         '\'0bd6f7e878c97f112fdf4e76adb9848924c387aa0dbd991b688d71f9882e470e\',\\n", '
                                                                         'b"    '
                                                                         "'current_consumer_admission.py': "
                                                                         '\'6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd\',\\n", '
                                                                         '1), raw)\n'
                                                                         '\n'
                                                                         '    def '
                                                                         'test_frozen_file_read_source_inverse_rejects_foreign_or_mutable_bytes(self):\n'
                                                                         '        raw = '
                                                                         "source_before_complete_read_pools(source_before_digest_witnesses('scripts/public_hia_service_g3.py', "
                                                                         '(ROOT / '
                                                                         "'scripts/public_hia_service_g3.py').read_bytes()))\n"
                                                                         '        candidates = (raw + '
                                                                         "b'\\n', bytearray(raw),\n"
                                                                         '                      '
                                                                         'raw.replace(b"    '
                                                                         "'current_consumer_admission.py': "
                                                                         '\'6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd\',\\n", '
                                                                         'b"    '
                                                                         "'current_consumer_admission.py': "
                                                                         '\'0bd6f7e878c97f112fdf4e76adb9848924c387aa0dbd991b688d71f9882e470e\',\\n", '
                                                                         '1),\n'
                                                                         '                      '
                                                                         'raw.replace(b"    '
                                                                         "'current_consumer_admission.py': "
                                                                         '\'6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd\',\\n", '
                                                                         "b'', 1),\n"
                                                                         '                      '
                                                                         'raw.replace(b"    '
                                                                         "'current_consumer_admission.py': "
                                                                         '\'6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd\',\\n", '
                                                                         'b"    '
                                                                         "'current_consumer_admission.py': "
                                                                         '\'6de6bc7e1543decd33c11f4712ac4d046bb36df1b53323101f1f53c1b6ca3cdd\',\\n" '
                                                                         '* 2, 1))\n']]},
 'authoring/current_g3_session_v1/source_controls.py': {'after': {'bytes': 15067,
                                                                  'sha256': '7435d4595511fea7fb4c2796ae85c85e676735597d7638ec385d1daabf03169f'},
                                                        'before': {'bytes': 14592,
                                                                   'sha256': 'b21dd281b536ce0232ebc1f7419a0419556e83d719e715b18eeb84606c69d05e'},
                                                        'edits': [[' restored=raw.replace(after,before,1)\n'
                                                                   " if stamp(restored)!={'bytes': 75291, "
                                                                   "'sha256': "
                                                                   "'7f1198cdc17854130fd67b0087512a4bf0c9a23d9919328f350e9337a4d39f51'}:\n"
                                                                   '  raise ValueError("complete context '
                                                                   'scheduling inverse differs")\n'
                                                                   ' return restored\n'
                                                                   '\n'
                                                                   'class '
                                                                   'ConstructionSessionControls(unittest.TestCase):\n'
                                                                   ' def fixture(self,temporary):\n'
                                                                   '  root=Path(temporary)\n',
                                                                   ' restored=raw.replace(after,before,1)\n'
                                                                   " if stamp(restored)!={'bytes': 75291, "
                                                                   "'sha256': "
                                                                   "'7f1198cdc17854130fd67b0087512a4bf0c9a23d9919328f350e9337a4d39f51'}:\n"
                                                                   '  raise ValueError("complete context '
                                                                   'scheduling inverse differs")\n'
                                                                   ' return restored\n'
                                                                   '\n'
                                                                   'def source_before_digest_witnesses(name, '
                                                                   'raw):\n'
                                                                   '    """Admit the complete digest '
                                                                   'successor and restore only its reviewed '
                                                                   'edits."""\n'
                                                                   '    path = ROOT / '
                                                                   "'authoring/current_source_digest_v1/source_inverse.py'\n"
                                                                   "    namespace = {'__file__': str(path)}\n"
                                                                   '    exec(compile(path.read_bytes(), '
                                                                   "str(path), 'exec', dont_inherit=True), "
                                                                   'namespace)\n'
                                                                   "    return namespace['restore'](name, "
                                                                   'raw)\n'
                                                                   '\n'
                                                                   '\n'
                                                                   'class '
                                                                   'ConstructionSessionControls(unittest.TestCase):\n'
                                                                   ' def fixture(self,temporary):\n'
                                                                   '  root=Path(temporary)\n'],
                                                                  [' def '
                                                                   'test_original_context_evidence_and_product_admission_are_unchanged(self):\n'
                                                                   '  '
                                                                   'proof=json.loads((Path(__file__).parent/"SOURCE_INVERSE.json").read_bytes())\n'
                                                                   '  row=next(x for x in proof["files"] if '
                                                                   'x["current_path"].endswith("current_consumer_admission.py"))\n'
                                                                   '  '
                                                                   'old=(ROOT/row["original_path"]).read_bytes();new=(ROOT/row["current_path"]).read_bytes()\n'
                                                                   '  '
                                                                   'new=source_before_context_read_boundary(new)\n'
                                                                   '  for name in '
                                                                   '("EvidenceTree","CurrentG3","bind_owner","admit_consumer","admit_bridge",\n'
                                                                   '   '
                                                                   '"validate_child","reconcile_compile","reconcile_packer"):\n'
                                                                   '   '
                                                                   'self.assertEqual(function(old,name),function(new,name),name)\n',
                                                                   ' def '
                                                                   'test_original_context_evidence_and_product_admission_are_unchanged(self):\n'
                                                                   '  '
                                                                   'proof=json.loads((Path(__file__).parent/"SOURCE_INVERSE.json").read_bytes())\n'
                                                                   '  row=next(x for x in proof["files"] if '
                                                                   'x["current_path"].endswith("current_consumer_admission.py"))\n'
                                                                   '  '
                                                                   'old=(ROOT/row["original_path"]).read_bytes();new=(ROOT/row["current_path"]).read_bytes()\n'
                                                                   '  '
                                                                   "new=source_before_digest_witnesses('scripts/service_current_g3/current_consumer_admission.py',new)\n"
                                                                   '  '
                                                                   'new=source_before_context_read_boundary(new)\n'
                                                                   '  for name in '
                                                                   '("EvidenceTree","CurrentG3","bind_owner","admit_consumer","admit_bridge",\n'
                                                                   '   '
                                                                   '"validate_child","reconcile_compile","reconcile_packer"):\n'
                                                                   '   '
                                                                   'self.assertEqual(function(old,name),function(new,name),name)\n']]},
 'authoring/current_g3_session_v1/test_absolute_member_index.py': {'after': {'bytes': 7053,
                                                                             'sha256': '3db3f67c67242480d468caa98ef2c04b93c4e3452844d8082d5ca6dc1c68a652'},
                                                                   'before': {'bytes': 6945,
                                                                              'sha256': '5f1d72d0033713526df23184a80f6d734dd149f48671afe6ada27508eadf3746'},
                                                                   'edits': [['    self.assertEqual({str(p) '
                                                                              'for p in '
                                                                              'paths},set(tree.paths))\n'
                                                                              '    '
                                                                              'self.assertIs(pool.path_inputs[i],tree.paths);tree.recheck()\n'
                                                                              ' def '
                                                                              'test02_all_four_original_worker_functions_remain_exact(self):\n'
                                                                              '  before=(D).read_text()\n'
                                                                              '  '
                                                                              "after=(R/'hia/scripts/service_current_g3/current_consumer_admission.py').read_text()\n"
                                                                              '  for name in '
                                                                              "('_initialize_complete_reads','_read_complete_slice','_read_complete_frozen_slice','_read_complete_sources'):\n"
                                                                              '   left=next(x for x in '
                                                                              'ast.parse(before).body if '
                                                                              'isinstance(x,ast.FunctionDef) '
                                                                              'and x.name==name)\n'
                                                                              '   right=next(x for x in '
                                                                              'ast.parse(after).body if '
                                                                              'isinstance(x,ast.FunctionDef) '
                                                                              'and x.name==name)\n'
                                                                              '   '
                                                                              'self.assertEqual(ast.get_source_segment(before,left),ast.get_source_segment(after,right))\n',
                                                                              '    self.assertEqual({str(p) '
                                                                              'for p in '
                                                                              'paths},set(tree.paths))\n'
                                                                              '    '
                                                                              'self.assertIs(pool.path_inputs[i],tree.paths);tree.recheck()\n'
                                                                              ' def '
                                                                              'test02_all_four_original_worker_functions_remain_exact(self):\n'
                                                                              '  before=(D).read_text()\n'
                                                                              '  '
                                                                              "after=legacy.source_before_digest_witnesses('scripts/service_current_g3/current_consumer_admission.py',(R/'hia/scripts/service_current_g3/current_consumer_admission.py').read_bytes()).decode()\n"
                                                                              '  for name in '
                                                                              "('_initialize_complete_reads','_read_complete_slice','_read_complete_frozen_slice','_read_complete_sources'):\n"
                                                                              '   left=next(x for x in '
                                                                              'ast.parse(before).body if '
                                                                              'isinstance(x,ast.FunctionDef) '
                                                                              'and x.name==name)\n'
                                                                              '   right=next(x for x in '
                                                                              'ast.parse(after).body if '
                                                                              'isinstance(x,ast.FunctionDef) '
                                                                              'and x.name==name)\n'
                                                                              '   '
                                                                              'self.assertEqual(ast.get_source_segment(before,left),ast.get_source_segment(after,right))\n']]},
 'authoring/current_g3_session_v1/test_complete_read_source_contract.py': {'after': {'bytes': 15900,
                                                                                     'sha256': '30ab3c4a820b6fd327ba0865ab999f4dffb708390ebbd584063ebf1d5380eda9'},
                                                                           'before': {'bytes': 14701,
                                                                                      'sha256': '93fe1e2ba778a3835e398802db9e65626efb3e8bf798fc3edc2f2de22de5e451'},
                                                                           'edits': [[' if '
                                                                                      'len(nodes)!=1:raise '
                                                                                      "ValueError('unique "
                                                                                      'Runtime source '
                                                                                      'inverse helper '
                                                                                      "required')\n"
                                                                                      ' '
                                                                                      "env={'hashlib':hashlib}\n"
                                                                                      ' '
                                                                                      "exec(compile(ast.Module(body=nodes,type_ignores=[]),'<reviewed-runtime-inverse>','exec',dont_inherit=True),env)\n"
                                                                                      ' return '
                                                                                      "env['source_before_runtime_read_pool'](raw)\n"
                                                                                      'class '
                                                                                      'CompleteReadSourceContractControls(unittest.TestCase):\n'
                                                                                      ' def setUp(self):\n'
                                                                                      '  '
                                                                                      "self.author=(ROOT/'authoring/current_registry_source_v2/integrate_source.py').read_text()\n"
                                                                                      '  '
                                                                                      "self.inputs=(ROOT/'authoring/current_registry_source_v2/INPUTS.json').read_bytes()\n"
                                                                                      ' def '
                                                                                      'inverse(self,source=None,raw=None):\n'
                                                                                      '  return '
                                                                                      'registry.inverse_complete_read_author(\n'
                                                                                      '   self.author if '
                                                                                      'source is None else '
                                                                                      'source,self,self.inputs '
                                                                                      'if raw is None else '
                                                                                      'raw)\n'
                                                                                      ' def '
                                                                                      'test_complete_author_and_input_inverse_are_exact_106c(self):\n'
                                                                                      '  '
                                                                                      'source,raw=self.inverse()\n'
                                                                                      '  '
                                                                                      'self.assertEqual(len(source.encode()),52336)\n'
                                                                                      '  '
                                                                                      "self.assertEqual(hashlib.sha256(source.encode()).hexdigest(),'0e207cb2f4a249a0882473150601e098e3da8ce6bd6d20b985af8dc609eabedc')\n",
                                                                                      ' if '
                                                                                      'len(nodes)!=1:raise '
                                                                                      "ValueError('unique "
                                                                                      'Runtime source '
                                                                                      'inverse helper '
                                                                                      "required')\n"
                                                                                      ' '
                                                                                      "env={'hashlib':hashlib}\n"
                                                                                      ' '
                                                                                      "exec(compile(ast.Module(body=nodes,type_ignores=[]),'<reviewed-runtime-inverse>','exec',dont_inherit=True),env)\n"
                                                                                      ' return '
                                                                                      "env['source_before_runtime_read_pool'](raw)\n"
                                                                                      'def '
                                                                                      'source_before_digest_witnesses(name, '
                                                                                      'raw):\n'
                                                                                      '    """Admit the '
                                                                                      'complete digest '
                                                                                      'successor and restore '
                                                                                      'only its reviewed '
                                                                                      'edits."""\n'
                                                                                      '    path = ROOT / '
                                                                                      "'authoring/current_source_digest_v1/source_inverse.py'\n"
                                                                                      '    namespace = '
                                                                                      "{'__file__': "
                                                                                      'str(path)}\n'
                                                                                      '    '
                                                                                      'exec(compile(path.read_bytes(), '
                                                                                      "str(path), 'exec', "
                                                                                      'dont_inherit=True), '
                                                                                      'namespace)\n'
                                                                                      '    return '
                                                                                      "namespace['restore'](name, "
                                                                                      'raw)\n'
                                                                                      '\n'
                                                                                      '\n'
                                                                                      'class '
                                                                                      'CompleteReadSourceContractControls(unittest.TestCase):\n'
                                                                                      ' def setUp(self):\n'
                                                                                      '  '
                                                                                      "self.author=(ROOT/'authoring/current_registry_source_v2/integrate_source.py').read_text()\n"
                                                                                      '  '
                                                                                      "self.inputs=(ROOT/'authoring/current_registry_source_v2/INPUTS.json').read_bytes()\n"
                                                                                      ' def '
                                                                                      'inverse(self,source=None,raw=None):\n'
                                                                                      '  '
                                                                                      'source,raw=registry.inverse_source_byte_author(\n'
                                                                                      '   self.author if '
                                                                                      'source is None else '
                                                                                      'source,self,self.inputs '
                                                                                      'if raw is None else '
                                                                                      'raw)\n'
                                                                                      '  return '
                                                                                      'registry.inverse_complete_read_author(source,self,raw)\n'
                                                                                      ' def '
                                                                                      'test_complete_author_and_input_inverse_are_exact_106c(self):\n'
                                                                                      '  '
                                                                                      'source,raw=self.inverse()\n'
                                                                                      '  '
                                                                                      'self.assertEqual(len(source.encode()),52336)\n'
                                                                                      '  '
                                                                                      "self.assertEqual(hashlib.sha256(source.encode()).hexdigest(),'0e207cb2f4a249a0882473150601e098e3da8ce6bd6d20b985af8dc609eabedc')\n"],
                                                                                     ['  for raw in cases:\n'
                                                                                      '   with '
                                                                                      'self.subTest(kind=type(raw).__name__,size=len(raw)),self.assertRaises((AssertionError,ValueError,SyntaxError)):\n'
                                                                                      '    '
                                                                                      'self.inverse(raw=raw)\n'
                                                                                      ' def '
                                                                                      'test_fresh_g3_pin_inverse_restores_complete_106c(self):\n'
                                                                                      '  '
                                                                                      "raw=(ROOT/'scripts/public_hia_service_g3.py').read_bytes()\n"
                                                                                      '  '
                                                                                      'prior=fresh.source_before_complete_read_pools(raw)\n'
                                                                                      '  '
                                                                                      'self.assertEqual(len(prior),60375)\n'
                                                                                      '  '
                                                                                      "self.assertEqual(hashlib.sha256(prior).hexdigest(),'41b11eb33ec6f1219425a2e48227b05cceed27b031f1a00262a031a0efdce411')\n"
                                                                                      '  '
                                                                                      'self.assertNotEqual(raw,prior)\n'
                                                                                      '  '
                                                                                      'restored=fresh.source_before_frozen_file_reads(prior)\n'
                                                                                      '  '
                                                                                      "self.assertEqual(hashlib.sha256(restored).hexdigest(),'debb07086f04bec9b85467c056cb62b8e062a165dd7ccafb30241cfe1894cd7f')\n"
                                                                                      ' def '
                                                                                      'test_fresh_pin_inverse_refuses_old_mutable_omitted_or_repeated_fields(self):\n'
                                                                                      '  '
                                                                                      "raw=(ROOT/'scripts/public_hia_service_g3.py').read_bytes()\n"
                                                                                      '  line=next(x for x '
                                                                                      'in '
                                                                                      'raw.splitlines(keepends=True) '
                                                                                      'if '
                                                                                      'b"\'current_consumer_admission.py\': '
                                                                                      '" in x)\n'
                                                                                      '  for changed in '
                                                                                      "(bytearray(raw),raw+b'\\n',raw.replace(line,b'',1),raw.replace(line,line+line,1),\n"
                                                                                      '                  '
                                                                                      'fresh.source_before_complete_read_pools(raw)):\n'
                                                                                      '   with '
                                                                                      'self.subTest(kind=type(changed).__name__,size=len(changed)),self.assertRaises(ValueError):\n',
                                                                                      '  for raw in cases:\n'
                                                                                      '   with '
                                                                                      'self.subTest(kind=type(raw).__name__,size=len(raw)),self.assertRaises((AssertionError,ValueError,SyntaxError)):\n'
                                                                                      '    '
                                                                                      'self.inverse(raw=raw)\n'
                                                                                      ' def '
                                                                                      'test_fresh_g3_pin_inverse_restores_complete_106c(self):\n'
                                                                                      '  '
                                                                                      "raw=source_before_digest_witnesses('scripts/public_hia_service_g3.py',(ROOT/'scripts/public_hia_service_g3.py').read_bytes())\n"
                                                                                      '  '
                                                                                      'prior=fresh.source_before_complete_read_pools(raw)\n'
                                                                                      '  '
                                                                                      'self.assertEqual(len(prior),60375)\n'
                                                                                      '  '
                                                                                      "self.assertEqual(hashlib.sha256(prior).hexdigest(),'41b11eb33ec6f1219425a2e48227b05cceed27b031f1a00262a031a0efdce411')\n"
                                                                                      '  '
                                                                                      'self.assertNotEqual(raw,prior)\n'
                                                                                      '  '
                                                                                      'restored=fresh.source_before_frozen_file_reads(prior)\n'
                                                                                      '  '
                                                                                      "self.assertEqual(hashlib.sha256(restored).hexdigest(),'debb07086f04bec9b85467c056cb62b8e062a165dd7ccafb30241cfe1894cd7f')\n"
                                                                                      ' def '
                                                                                      'test_fresh_pin_inverse_refuses_old_mutable_omitted_or_repeated_fields(self):\n'
                                                                                      '  '
                                                                                      "raw=source_before_digest_witnesses('scripts/public_hia_service_g3.py',(ROOT/'scripts/public_hia_service_g3.py').read_bytes())\n"
                                                                                      '  line=next(x for x '
                                                                                      'in '
                                                                                      'raw.splitlines(keepends=True) '
                                                                                      'if '
                                                                                      'b"\'current_consumer_admission.py\': '
                                                                                      '" in x)\n'
                                                                                      '  for changed in '
                                                                                      "(bytearray(raw),raw+b'\\n',raw.replace(line,b'',1),raw.replace(line,line+line,1),\n"
                                                                                      '                  '
                                                                                      'fresh.source_before_complete_read_pools(raw)):\n'
                                                                                      '   with '
                                                                                      'self.subTest(kind=type(changed).__name__,size=len(changed)),self.assertRaises(ValueError):\n'],
                                                                                     ['    '
                                                                                      'restored=restored.replace(after,before,1)\n'
                                                                                      '   '
                                                                                      "original=(ROOT/row['original_path']).read_bytes()\n"
                                                                                      '   '
                                                                                      'self.assertEqual(restored.encode(),original)\n'
                                                                                      ' def '
                                                                                      'test_context_inverse_preserves_complete_reviewed_source(self):\n'
                                                                                      '  '
                                                                                      "raw=(ROOT/'scripts/service_current_g3/current_consumer_admission.py').read_bytes()\n"
                                                                                      '  '
                                                                                      'restored=context_inverse(raw)\n'
                                                                                      '  '
                                                                                      "self.assertEqual({'bytes':len(restored),'sha256':hashlib.sha256(restored).hexdigest()},{'bytes': "
                                                                                      "75291, 'sha256': "
                                                                                      "'7f1198cdc17854130fd67b0087512a4bf0c9a23d9919328f350e9337a4d39f51'})\n"
                                                                                      '  before=b"        '
                                                                                      'for capture in '
                                                                                      'self.captures:\\n            '
                                                                                      'capture.recheck()\\n        '
                                                                                      'require(self.chain.snapshot(self.observer, '
                                                                                      'self.selection)[0] == '
                                                                                      'self.pins,\\n                '
                                                                                      '\\"admitted compiler '
                                                                                      'inventory '
                                                                                      'changed\\")\\n        '
                                                                                      'require(driver_snapshot(self.selection, '
                                                                                      'self.observer)[0] == '
                                                                                      'self.driver_pins,\\n                '
                                                                                      '\\"current consumer '
                                                                                      'driver inventory '
                                                                                      'changed\\")\\n"\n'
                                                                                      '  after=b"        # '
                                                                                      'No successful context '
                                                                                      'leaves this boundary '
                                                                                      'until every original '
                                                                                      'read\\n        # and '
                                                                                      'both fresh source '
                                                                                      'snapshots have '
                                                                                      'completed in their '
                                                                                      'original '
                                                                                      'order.\\n        with '
                                                                                      'context_read_boundary(self.captures):\\n            '
                                                                                      'for capture in '
                                                                                      'self.captures:\\n                '
                                                                                      'capture.recheck()\\n            '
                                                                                      'require(self.chain.snapshot(self.observer, '
                                                                                      'self.selection)[0] == '
                                                                                      'self.pins,\\n                    '
                                                                                      '\\"admitted compiler '
                                                                                      'inventory '
                                                                                      'changed\\")\\n            '
                                                                                      'require(driver_snapshot(self.selection, '
                                                                                      'self.observer)[0] == '
                                                                                      'self.driver_pins,\\n                    '
                                                                                      '\\"current consumer '
                                                                                      'driver inventory '
                                                                                      'changed\\")\\n"\n',
                                                                                      '    '
                                                                                      'restored=restored.replace(after,before,1)\n'
                                                                                      '   '
                                                                                      "original=(ROOT/row['original_path']).read_bytes()\n"
                                                                                      '   '
                                                                                      'self.assertEqual(restored.encode(),original)\n'
                                                                                      ' def '
                                                                                      'test_context_inverse_preserves_complete_reviewed_source(self):\n'
                                                                                      '  '
                                                                                      "raw=source_before_digest_witnesses('scripts/service_current_g3/current_consumer_admission.py',(ROOT/'scripts/service_current_g3/current_consumer_admission.py').read_bytes())\n"
                                                                                      '  '
                                                                                      'restored=context_inverse(raw)\n'
                                                                                      '  '
                                                                                      "self.assertEqual({'bytes':len(restored),'sha256':hashlib.sha256(restored).hexdigest()},{'bytes': "
                                                                                      "75291, 'sha256': "
                                                                                      "'7f1198cdc17854130fd67b0087512a4bf0c9a23d9919328f350e9337a4d39f51'})\n"
                                                                                      '  before=b"        '
                                                                                      'for capture in '
                                                                                      'self.captures:\\n            '
                                                                                      'capture.recheck()\\n        '
                                                                                      'require(self.chain.snapshot(self.observer, '
                                                                                      'self.selection)[0] == '
                                                                                      'self.pins,\\n                '
                                                                                      '\\"admitted compiler '
                                                                                      'inventory '
                                                                                      'changed\\")\\n        '
                                                                                      'require(driver_snapshot(self.selection, '
                                                                                      'self.observer)[0] == '
                                                                                      'self.driver_pins,\\n                '
                                                                                      '\\"current consumer '
                                                                                      'driver inventory '
                                                                                      'changed\\")\\n"\n'
                                                                                      '  after=b"        # '
                                                                                      'No successful context '
                                                                                      'leaves this boundary '
                                                                                      'until every original '
                                                                                      'read\\n        # and '
                                                                                      'both fresh source '
                                                                                      'snapshots have '
                                                                                      'completed in their '
                                                                                      'original '
                                                                                      'order.\\n        with '
                                                                                      'context_read_boundary(self.captures):\\n            '
                                                                                      'for capture in '
                                                                                      'self.captures:\\n                '
                                                                                      'capture.recheck()\\n            '
                                                                                      'require(self.chain.snapshot(self.observer, '
                                                                                      'self.selection)[0] == '
                                                                                      'self.pins,\\n                    '
                                                                                      '\\"admitted compiler '
                                                                                      'inventory '
                                                                                      'changed\\")\\n            '
                                                                                      'require(driver_snapshot(self.selection, '
                                                                                      'self.observer)[0] == '
                                                                                      'self.driver_pins,\\n                    '
                                                                                      '\\"current consumer '
                                                                                      'driver inventory '
                                                                                      'changed\\")\\n"\n'],
                                                                                     ['   node=next(node for '
                                                                                      'node in '
                                                                                      'ast.parse(text).body '
                                                                                      'if '
                                                                                      'isinstance(node,ast.ClassDef) '
                                                                                      'and '
                                                                                      "node.name=='CurrentG3')\n"
                                                                                      '   return '
                                                                                      'ast.get_source_segment(text.decode(),node)\n'
                                                                                      '  '
                                                                                      'self.assertEqual(context(restored),context(original))\n'
                                                                                      ' def '
                                                                                      'test_context_inverse_refuses_mutable_missing_repeated_and_foreign_bytes(self):\n'
                                                                                      '  '
                                                                                      "raw=(ROOT/'scripts/service_current_g3/current_consumer_admission.py').read_bytes()\n"
                                                                                      '  after=b"        # '
                                                                                      'No successful context '
                                                                                      'leaves this boundary '
                                                                                      'until every original '
                                                                                      'read\\n        # and '
                                                                                      'both fresh source '
                                                                                      'snapshots have '
                                                                                      'completed in their '
                                                                                      'original '
                                                                                      'order.\\n        with '
                                                                                      'context_read_boundary(self.captures):\\n            '
                                                                                      'for capture in '
                                                                                      'self.captures:\\n                '
                                                                                      'capture.recheck()\\n            '
                                                                                      'require(self.chain.snapshot(self.observer, '
                                                                                      'self.selection)[0] == '
                                                                                      'self.pins,\\n                    '
                                                                                      '\\"admitted compiler '
                                                                                      'inventory '
                                                                                      'changed\\")\\n            '
                                                                                      'require(driver_snapshot(self.selection, '
                                                                                      'self.observer)[0] == '
                                                                                      'self.driver_pins,\\n                    '
                                                                                      '\\"current consumer '
                                                                                      'driver inventory '
                                                                                      'changed\\")\\n"\n'
                                                                                      '  for changed in '
                                                                                      "(bytearray(raw),raw+b'\\n',raw.replace(after,b'',1),\n"
                                                                                      '                  '
                                                                                      'raw.replace(after,after+after,1),context_inverse(raw),\n'
                                                                                      '                  '
                                                                                      "raw.replace(b'class "
                                                                                      "CurrentG3:',b'class "
                                                                                      "ForeignG3:',1)):\n"
                                                                                      '   with '
                                                                                      'self.subTest(kind=type(changed).__name__,size=len(changed)),self.assertRaises(ValueError):\n'
                                                                                      '    '
                                                                                      'context_inverse(changed)\n'
                                                                                      ' def '
                                                                                      'test_context_control_inverse_retains_all_original_fourteen_methods(self):\n'
                                                                                      '  '
                                                                                      "raw=(ROOT/'authoring/current_g3_session_v1/source_controls.py').read_bytes()\n"
                                                                                      '  text=raw.decode()\n'
                                                                                      '  nodes=[node for '
                                                                                      'node in '
                                                                                      'ast.parse(text).body '
                                                                                      'if '
                                                                                      'isinstance(node,ast.FunctionDef)\n'
                                                                                      '         and '
                                                                                      "node.name=='source_before_context_read_boundary']\n"
                                                                                      '  '
                                                                                      'self.assertEqual(len(nodes),1)\n',
                                                                                      '   node=next(node for '
                                                                                      'node in '
                                                                                      'ast.parse(text).body '
                                                                                      'if '
                                                                                      'isinstance(node,ast.ClassDef) '
                                                                                      'and '
                                                                                      "node.name=='CurrentG3')\n"
                                                                                      '   return '
                                                                                      'ast.get_source_segment(text.decode(),node)\n'
                                                                                      '  '
                                                                                      'self.assertEqual(context(restored),context(original))\n'
                                                                                      ' def '
                                                                                      'test_context_inverse_refuses_mutable_missing_repeated_and_foreign_bytes(self):\n'
                                                                                      '  '
                                                                                      "raw=source_before_digest_witnesses('scripts/service_current_g3/current_consumer_admission.py',(ROOT/'scripts/service_current_g3/current_consumer_admission.py').read_bytes())\n"
                                                                                      '  after=b"        # '
                                                                                      'No successful context '
                                                                                      'leaves this boundary '
                                                                                      'until every original '
                                                                                      'read\\n        # and '
                                                                                      'both fresh source '
                                                                                      'snapshots have '
                                                                                      'completed in their '
                                                                                      'original '
                                                                                      'order.\\n        with '
                                                                                      'context_read_boundary(self.captures):\\n            '
                                                                                      'for capture in '
                                                                                      'self.captures:\\n                '
                                                                                      'capture.recheck()\\n            '
                                                                                      'require(self.chain.snapshot(self.observer, '
                                                                                      'self.selection)[0] == '
                                                                                      'self.pins,\\n                    '
                                                                                      '\\"admitted compiler '
                                                                                      'inventory '
                                                                                      'changed\\")\\n            '
                                                                                      'require(driver_snapshot(self.selection, '
                                                                                      'self.observer)[0] == '
                                                                                      'self.driver_pins,\\n                    '
                                                                                      '\\"current consumer '
                                                                                      'driver inventory '
                                                                                      'changed\\")\\n"\n'
                                                                                      '  for changed in '
                                                                                      "(bytearray(raw),raw+b'\\n',raw.replace(after,b'',1),\n"
                                                                                      '                  '
                                                                                      'raw.replace(after,after+after,1),context_inverse(raw),\n'
                                                                                      '                  '
                                                                                      "raw.replace(b'class "
                                                                                      "CurrentG3:',b'class "
                                                                                      "ForeignG3:',1)):\n"
                                                                                      '   with '
                                                                                      'self.subTest(kind=type(changed).__name__,size=len(changed)),self.assertRaises(ValueError):\n'
                                                                                      '    '
                                                                                      'context_inverse(changed)\n'
                                                                                      ' def '
                                                                                      'test_context_control_inverse_retains_all_original_fourteen_methods(self):\n'
                                                                                      '  '
                                                                                      "raw=source_before_digest_witnesses('authoring/current_g3_session_v1/source_controls.py',(ROOT/'authoring/current_g3_session_v1/source_controls.py').read_bytes())\n"
                                                                                      '  text=raw.decode()\n'
                                                                                      '  nodes=[node for '
                                                                                      'node in '
                                                                                      'ast.parse(text).body '
                                                                                      'if '
                                                                                      'isinstance(node,ast.FunctionDef)\n'
                                                                                      '         and '
                                                                                      "node.name=='source_before_context_read_boundary']\n"
                                                                                      '  '
                                                                                      'self.assertEqual(len(nodes),1)\n'],
                                                                                     ['  '
                                                                                      "self.assertEqual(hashlib.sha256(text.encode()).hexdigest(),'170441be8c5fa8d62b5b1e1afd54ba93ff8f9f61f0a3a298412b461c82c46f83')\n"
                                                                                      '  clazz=next(node for '
                                                                                      'node in '
                                                                                      'ast.parse(text).body '
                                                                                      'if '
                                                                                      'isinstance(node,ast.ClassDef) '
                                                                                      'and '
                                                                                      "node.name=='ConstructionSessionControls')\n"
                                                                                      '  '
                                                                                      'self.assertEqual(len([node '
                                                                                      'for node in '
                                                                                      'clazz.body if '
                                                                                      'isinstance(node,ast.FunctionDef) '
                                                                                      'and '
                                                                                      "node.name.startswith('test_')]),14)\n"
                                                                                      ' def '
                                                                                      'test_retained_control_inverse_retains_all_original_eighteen_methods(self):\n'
                                                                                      '  '
                                                                                      "raw=(ROOT/'authoring/current_g3_session_v1/test_retained_evidence_bytes.py').read_bytes()\n"
                                                                                      '  text=raw.decode()\n'
                                                                                      '  call="  '
                                                                                      'current=legacy.source_before_context_read_boundary(current)\\n"\n'
                                                                                      '  '
                                                                                      'self.assertEqual(text.count(call),1)\n'
                                                                                      '  '
                                                                                      "restored=text.replace(call,'',1)\n",
                                                                                      '  '
                                                                                      "self.assertEqual(hashlib.sha256(text.encode()).hexdigest(),'170441be8c5fa8d62b5b1e1afd54ba93ff8f9f61f0a3a298412b461c82c46f83')\n"
                                                                                      '  clazz=next(node for '
                                                                                      'node in '
                                                                                      'ast.parse(text).body '
                                                                                      'if '
                                                                                      'isinstance(node,ast.ClassDef) '
                                                                                      'and '
                                                                                      "node.name=='ConstructionSessionControls')\n"
                                                                                      '  '
                                                                                      'self.assertEqual(len([node '
                                                                                      'for node in '
                                                                                      'clazz.body if '
                                                                                      'isinstance(node,ast.FunctionDef) '
                                                                                      'and '
                                                                                      "node.name.startswith('test_')]),14)\n"
                                                                                      ' def '
                                                                                      'test_retained_control_inverse_retains_all_original_eighteen_methods(self):\n'
                                                                                      '  '
                                                                                      "raw=source_before_digest_witnesses('authoring/current_g3_session_v1/test_retained_evidence_bytes.py',(ROOT/'authoring/current_g3_session_v1/test_retained_evidence_bytes.py').read_bytes())\n"
                                                                                      '  text=raw.decode()\n'
                                                                                      '  call="  '
                                                                                      'current=legacy.source_before_context_read_boundary(current)\\n"\n'
                                                                                      '  '
                                                                                      'self.assertEqual(text.count(call),1)\n'
                                                                                      '  '
                                                                                      "restored=text.replace(call,'',1)\n"],
                                                                                     ['  '
                                                                                      "self.assertEqual(hashlib.sha256(restored.encode()).hexdigest(),'8297aa5d39e7745fd5d79df6a9d9fd4a2f01a1ee2136bd1e272bc357db5932e8')\n"
                                                                                      '  clazz=next(node for '
                                                                                      'node in '
                                                                                      'ast.parse(restored).body '
                                                                                      'if '
                                                                                      'isinstance(node,ast.ClassDef) '
                                                                                      'and '
                                                                                      "node.name=='RetainedEvidenceControls')\n"
                                                                                      '  '
                                                                                      'self.assertEqual(len([node '
                                                                                      'for node in '
                                                                                      'clazz.body if '
                                                                                      'isinstance(node,ast.FunctionDef) '
                                                                                      'and '
                                                                                      "node.name.startswith('test_')]),18)\n"
                                                                                      ' def '
                                                                                      'test_runtime_source_inverse_restores_entire_frozen_public_compiler(self):\n'
                                                                                      '  '
                                                                                      "raw=(ROOT/'scripts/public_current_member_compiler.py').read_bytes()\n"
                                                                                      '  '
                                                                                      'restored=runtime_inverse(raw)\n'
                                                                                      '  '
                                                                                      'self.assertEqual(len(restored),36528)\n'
                                                                                      '  '
                                                                                      "self.assertEqual(hashlib.sha256(restored).hexdigest(),'17ec1f2a41cf84082b406bf93d4130a59a97c25e6eaed4b1c9b033d74ff7bc9f')\n"
                                                                                      '  '
                                                                                      "self.assertEqual(restored,(ROOT/'authoring/current_g3_session_v1/runtime_source_reference/public_current_member_compiler_106c.py').read_bytes())\n",
                                                                                      '  '
                                                                                      "self.assertEqual(hashlib.sha256(restored.encode()).hexdigest(),'8297aa5d39e7745fd5d79df6a9d9fd4a2f01a1ee2136bd1e272bc357db5932e8')\n"
                                                                                      '  clazz=next(node for '
                                                                                      'node in '
                                                                                      'ast.parse(restored).body '
                                                                                      'if '
                                                                                      'isinstance(node,ast.ClassDef) '
                                                                                      'and '
                                                                                      "node.name=='RetainedEvidenceControls')\n"
                                                                                      '  '
                                                                                      'self.assertEqual(len([node '
                                                                                      'for node in '
                                                                                      'clazz.body if '
                                                                                      'isinstance(node,ast.FunctionDef) '
                                                                                      'and '
                                                                                      "node.name.startswith('test_')]),18)\n"
                                                                                      ' def '
                                                                                      'test_runtime_source_inverse_restores_entire_frozen_public_compiler(self):\n'
                                                                                      '  '
                                                                                      "raw=source_before_digest_witnesses('scripts/public_current_member_compiler.py',(ROOT/'scripts/public_current_member_compiler.py').read_bytes())\n"
                                                                                      '  '
                                                                                      'restored=runtime_inverse(raw)\n'
                                                                                      '  '
                                                                                      'self.assertEqual(len(restored),36528)\n'
                                                                                      '  '
                                                                                      "self.assertEqual(hashlib.sha256(restored).hexdigest(),'17ec1f2a41cf84082b406bf93d4130a59a97c25e6eaed4b1c9b033d74ff7bc9f')\n"
                                                                                      '  '
                                                                                      "self.assertEqual(restored,(ROOT/'authoring/current_g3_session_v1/runtime_source_reference/public_current_member_compiler_106c.py').read_bytes())\n"],
                                                                                     ['   '
                                                                                      'self.assertEqual(restored.count(before),1)\n'
                                                                                      '   '
                                                                                      'restored=restored.replace(before,after,1)\n'
                                                                                      '  '
                                                                                      'self.assertEqual(restored,raw)\n'
                                                                                      ' def '
                                                                                      'test_runtime_source_inverse_refuses_mutable_old_and_unreviewed_edits(self):\n'
                                                                                      '  '
                                                                                      "raw=(ROOT/'scripts/public_current_member_compiler.py').read_bytes()\n"
                                                                                      "  anchor=b'def "
                                                                                      "read_runtime_source_member('\n"
                                                                                      '  for changed in '
                                                                                      "(bytearray(raw),raw+b'\\n',runtime_inverse(raw),\n"
                                                                                      '                  '
                                                                                      "raw.replace(anchor,b'def "
                                                                                      "changed_runtime_source_member(',1),\n"
                                                                                      '                  '
                                                                                      "raw.replace(b'class "
                                                                                      "CurrentPublicCompiler:',b'class "
                                                                                      "OtherPublicCompiler:',1)):\n"
                                                                                      '   with '
                                                                                      'self.subTest(kind=type(changed).__name__,size=len(changed)),self.assertRaises(ValueError):\n'
                                                                                      '    '
                                                                                      'runtime_inverse(changed)\n'
                                                                                      ' def '
                                                                                      'test_fork_control_inverse_retains_all_original_eight_methods(self):\n'
                                                                                      '  '
                                                                                      "text=(ROOT/'authoring/current_g3_session_v1/test_fork_read_worker_policy.py').read_text()\n"
                                                                                      '  nodes=[node for '
                                                                                      'node in '
                                                                                      'ast.parse(text).body '
                                                                                      'if '
                                                                                      'isinstance(node,ast.FunctionDef) '
                                                                                      'and '
                                                                                      "node.name=='source_before_runtime_read_pool']\n"
                                                                                      '  '
                                                                                      'self.assertEqual(len(nodes),1)\n'
                                                                                      '  '
                                                                                      "helper=ast.get_source_segment(text,nodes[0])+'\\n\\n\\n'\n"
                                                                                      '  '
                                                                                      'self.assertEqual(text.count(helper),1)\n',
                                                                                      '   '
                                                                                      'self.assertEqual(restored.count(before),1)\n'
                                                                                      '   '
                                                                                      'restored=restored.replace(before,after,1)\n'
                                                                                      '  '
                                                                                      'self.assertEqual(restored,raw)\n'
                                                                                      ' def '
                                                                                      'test_runtime_source_inverse_refuses_mutable_old_and_unreviewed_edits(self):\n'
                                                                                      '  '
                                                                                      "raw=source_before_digest_witnesses('scripts/public_current_member_compiler.py',(ROOT/'scripts/public_current_member_compiler.py').read_bytes())\n"
                                                                                      "  anchor=b'def "
                                                                                      "read_runtime_source_member('\n"
                                                                                      '  for changed in '
                                                                                      "(bytearray(raw),raw+b'\\n',runtime_inverse(raw),\n"
                                                                                      '                  '
                                                                                      "raw.replace(anchor,b'def "
                                                                                      "changed_runtime_source_member(',1),\n"
                                                                                      '                  '
                                                                                      "raw.replace(b'class "
                                                                                      "CurrentPublicCompiler:',b'class "
                                                                                      "OtherPublicCompiler:',1)):\n"
                                                                                      '   with '
                                                                                      'self.subTest(kind=type(changed).__name__,size=len(changed)),self.assertRaises(ValueError):\n'
                                                                                      '    '
                                                                                      'runtime_inverse(changed)\n'
                                                                                      ' def '
                                                                                      'test_fork_control_inverse_retains_all_original_eight_methods(self):\n'
                                                                                      '  '
                                                                                      "text=source_before_digest_witnesses('authoring/current_g3_session_v1/test_fork_read_worker_policy.py',(ROOT/'authoring/current_g3_session_v1/test_fork_read_worker_policy.py').read_bytes()).decode()\n"
                                                                                      '  nodes=[node for '
                                                                                      'node in '
                                                                                      'ast.parse(text).body '
                                                                                      'if '
                                                                                      'isinstance(node,ast.FunctionDef) '
                                                                                      'and '
                                                                                      "node.name=='source_before_runtime_read_pool']\n"
                                                                                      '  '
                                                                                      'self.assertEqual(len(nodes),1)\n'
                                                                                      '  '
                                                                                      "helper=ast.get_source_segment(text,nodes[0])+'\\n\\n\\n'\n"
                                                                                      '  '
                                                                                      'self.assertEqual(text.count(helper),1)\n']]},
 'authoring/current_g3_session_v1/test_fork_read_worker_policy.py': {'after': {'bytes': 20280,
                                                                               'sha256': '9e8261079b72bed2483ece6b4692917974f14551d66431e444fab71ef56f1d85'},
                                                                     'before': {'bytes': 19842,
                                                                                'sha256': '48f5f7cea2b4181692601347a43a8264d7dae97f260774faa4d46baf519646e0'},
                                                                     'edits': [['        action()\n'
                                                                                '    except (ValueError, '
                                                                                'OSError) as error:\n'
                                                                                '        return '
                                                                                'type(error).__name__, '
                                                                                'str(error)\n'
                                                                                "    return 'accepted', "
                                                                                'None\n'
                                                                                '\n'
                                                                                '\n'
                                                                                'class '
                                                                                'ForkReadWorkerPolicyControls(unittest.TestCase):\n'
                                                                                '    def fixture(self, '
                                                                                'temporary):\n',
                                                                                '        action()\n'
                                                                                '    except (ValueError, '
                                                                                'OSError) as error:\n'
                                                                                '        return '
                                                                                'type(error).__name__, '
                                                                                'str(error)\n'
                                                                                "    return 'accepted', "
                                                                                'None\n'
                                                                                '\n'
                                                                                '\n'
                                                                                'def '
                                                                                'source_before_digest_witnesses(name, '
                                                                                'raw):\n'
                                                                                '    """Admit the complete '
                                                                                'digest successor and '
                                                                                'restore only its reviewed '
                                                                                'edits."""\n'
                                                                                '    path = ROOT / '
                                                                                "'authoring/current_source_digest_v1/source_inverse.py'\n"
                                                                                '    namespace = '
                                                                                "{'__file__': str(path)}\n"
                                                                                '    '
                                                                                'exec(compile(path.read_bytes(), '
                                                                                "str(path), 'exec', "
                                                                                'dont_inherit=True), '
                                                                                'namespace)\n'
                                                                                '    return '
                                                                                "namespace['restore'](name, "
                                                                                'raw)\n'
                                                                                '\n'
                                                                                '\n'
                                                                                'class '
                                                                                'ForkReadWorkerPolicyControls(unittest.TestCase):\n'
                                                                                '    def fixture(self, '
                                                                                'temporary):\n'],
                                                                               ['        }\n'
                                                                                '        for path, digest in '
                                                                                'frozen.items():\n'
                                                                                '            raw = (ROOT / '
                                                                                'path).read_bytes()\n'
                                                                                '            if path == '
                                                                                "'scripts/public_current_member_compiler.py':\n"
                                                                                '                raw = '
                                                                                'source_before_runtime_read_pool(raw)\n'
                                                                                '            '
                                                                                'self.assertEqual(hashlib.sha256(raw).hexdigest(), '
                                                                                'digest)\n'
                                                                                '        for role, filename '
                                                                                "in (('serial', "
                                                                                "'qualify_images.py'), "
                                                                                "('packing', "
                                                                                "'qualify_packing.py')):\n"
                                                                                '            raw = (ROOT / '
                                                                                "'authoring/current_authority' "
                                                                                '/ filename).read_bytes()\n',
                                                                                '        }\n'
                                                                                '        for path, digest in '
                                                                                'frozen.items():\n'
                                                                                '            raw = (ROOT / '
                                                                                'path).read_bytes()\n'
                                                                                '            if path == '
                                                                                "'scripts/public_current_member_compiler.py':\n"
                                                                                '                raw = '
                                                                                'source_before_digest_witnesses(path, '
                                                                                'raw)\n'
                                                                                '                raw = '
                                                                                'source_before_runtime_read_pool(raw)\n'
                                                                                '            '
                                                                                'self.assertEqual(hashlib.sha256(raw).hexdigest(), '
                                                                                'digest)\n'
                                                                                '        for role, filename '
                                                                                "in (('serial', "
                                                                                "'qualify_images.py'), "
                                                                                "('packing', "
                                                                                "'qualify_packing.py')):\n"
                                                                                '            raw = (ROOT / '
                                                                                "'authoring/current_authority' "
                                                                                '/ '
                                                                                'filename).read_bytes()\n']]},
 'authoring/current_g3_session_v1/test_ordered_context_boundary.py': {'after': {'bytes': 12011,
                                                                                'sha256': '40d92705c6563f60e9b20b8b79b1412d67d645a9df4ebb2ba7dd63faf3b6f828'},
                                                                      'before': {'bytes': 11535,
                                                                                 'sha256': '50f78385cb5eb7efa36ec86da5391cf14d4850d290ae046762fb0087859f1a67'},
                                                                      'edits': [['def result(call):\n'
                                                                                 ' try:call()\n'
                                                                                 ' except BaseException as '
                                                                                 'error:return '
                                                                                 'type(error),str(error)\n'
                                                                                 ' return None,None\n'
                                                                                 'class '
                                                                                 'ContextQueueControls(unittest.TestCase):\n'
                                                                                 ' '
                                                                                 '@contextlib.contextmanager\n'
                                                                                 ' def '
                                                                                 'fixture(self,gate=False):\n'
                                                                                 '  global ENTERED,RELEASE\n',
                                                                                 'def result(call):\n'
                                                                                 ' try:call()\n'
                                                                                 ' except BaseException as '
                                                                                 'error:return '
                                                                                 'type(error),str(error)\n'
                                                                                 ' return None,None\n'
                                                                                 'def '
                                                                                 'source_before_digest_witnesses(name, '
                                                                                 'raw):\n'
                                                                                 '    """Admit the complete '
                                                                                 'digest successor and '
                                                                                 'restore only its reviewed '
                                                                                 'edits."""\n'
                                                                                 '    path = R / '
                                                                                 "'hia/authoring/current_source_digest_v1/source_inverse.py'\n"
                                                                                 '    namespace = '
                                                                                 "{'__file__': str(path)}\n"
                                                                                 '    '
                                                                                 'exec(compile(path.read_bytes(), '
                                                                                 "str(path), 'exec', "
                                                                                 'dont_inherit=True), '
                                                                                 'namespace)\n'
                                                                                 '    return '
                                                                                 "namespace['restore'](name, "
                                                                                 'raw)\n'
                                                                                 '\n'
                                                                                 '\n'
                                                                                 'class '
                                                                                 'ContextQueueControls(unittest.TestCase):\n'
                                                                                 ' '
                                                                                 '@contextlib.contextmanager\n'
                                                                                 ' def '
                                                                                 'fixture(self,gate=False):\n'
                                                                                 '  global '
                                                                                 'ENTERED,RELEASE\n'],
                                                                                ['  '
                                                                                 "self.run_boundary(items(),lambda:calls.append('snapshot'))\n"
                                                                                 '  '
                                                                                 "self.assertEqual(calls,['first','second','snapshot'])\n"
                                                                                 ' def '
                                                                                 'test17_all_original_worker_functions_byte_exact(self):\n'
                                                                                 '  old=(D).read_text()\n'
                                                                                 '  '
                                                                                 "new=(R/'hia/scripts/service_current_g3/current_consumer_admission.py').read_text()\n"
                                                                                 '  for name in '
                                                                                 "('_initialize_complete_reads','_read_complete_slice','_read_complete_frozen_slice','_read_complete_sources'):\n"
                                                                                 '   l=next(n for n in '
                                                                                 'ast.parse(old).body if '
                                                                                 'isinstance(n,ast.FunctionDef) '
                                                                                 'and n.name==name)\n'
                                                                                 '   r=next(n for n in '
                                                                                 'ast.parse(new).body if '
                                                                                 'isinstance(n,ast.FunctionDef) '
                                                                                 'and n.name==name)\n'
                                                                                 '   '
                                                                                 'self.assertEqual(ast.get_source_segment(old,l),ast.get_source_segment(new,r))\n',
                                                                                 '  '
                                                                                 "self.run_boundary(items(),lambda:calls.append('snapshot'))\n"
                                                                                 '  '
                                                                                 "self.assertEqual(calls,['first','second','snapshot'])\n"
                                                                                 ' def '
                                                                                 'test17_all_original_worker_functions_byte_exact(self):\n'
                                                                                 '  old=(D).read_text()\n'
                                                                                 '  '
                                                                                 "new=source_before_digest_witnesses('scripts/service_current_g3/current_consumer_admission.py',(R/'hia/scripts/service_current_g3/current_consumer_admission.py').read_bytes()).decode()\n"
                                                                                 '  for name in '
                                                                                 "('_initialize_complete_reads','_read_complete_slice','_read_complete_frozen_slice','_read_complete_sources'):\n"
                                                                                 '   l=next(n for n in '
                                                                                 'ast.parse(old).body if '
                                                                                 'isinstance(n,ast.FunctionDef) '
                                                                                 'and n.name==name)\n'
                                                                                 '   r=next(n for n in '
                                                                                 'ast.parse(new).body if '
                                                                                 'isinstance(n,ast.FunctionDef) '
                                                                                 'and n.name==name)\n'
                                                                                 '   '
                                                                                 'self.assertEqual(ast.get_source_segment(old,l),ast.get_source_segment(new,r))\n']]},
 'authoring/current_g3_session_v1/test_retained_evidence_bytes.py': {'after': {'bytes': 12602,
                                                                               'sha256': '4cee6bcf2bf4abc49c1cc30584e6a79cf584b27ac5c89ca6b72575ec5afc11de'},
                                                                     'before': {'bytes': 12486,
                                                                                'sha256': '4b71d10a3f05beca86ecefb4b99af1c32f704ecfb282ad8434bb7ccc56449873'},
                                                                     'edits': [['    first.check_scope()\n'
                                                                                '   second.close()\n'
                                                                                ' def '
                                                                                'test_reference_classes_and_native_children_are_unchanged(self):\n'
                                                                                '  '
                                                                                'current=(H/"scripts/service_current_g3/current_consumer_admission.py").read_bytes()\n'
                                                                                '  '
                                                                                'current=legacy.source_before_context_read_boundary(current)\n'
                                                                                '  '
                                                                                'original=(H/"authoring/current_registry_source_v2/retained/scripts/service_current_g3/current_consumer_admission.py").read_bytes()\n'
                                                                                '  for name in '
                                                                                '("EvidenceTree","CurrentG3","bind_owner","admit_consumer","admit_bridge"):\n'
                                                                                '   '
                                                                                'self.assertEqual(legacy.function(current,name),legacy.function(original,name),name)\n',
                                                                                '    first.check_scope()\n'
                                                                                '   second.close()\n'
                                                                                ' def '
                                                                                'test_reference_classes_and_native_children_are_unchanged(self):\n'
                                                                                '  '
                                                                                'current=(H/"scripts/service_current_g3/current_consumer_admission.py").read_bytes()\n'
                                                                                '  '
                                                                                "current=legacy.source_before_digest_witnesses('scripts/service_current_g3/current_consumer_admission.py',current)\n"
                                                                                '  '
                                                                                'current=legacy.source_before_context_read_boundary(current)\n'
                                                                                '  '
                                                                                'original=(H/"authoring/current_registry_source_v2/retained/scripts/service_current_g3/current_consumer_admission.py").read_bytes()\n'
                                                                                '  for name in '
                                                                                '("EvidenceTree","CurrentG3","bind_owner","admit_consumer","admit_bridge"):\n'
                                                                                '   '
                                                                                'self.assertEqual(legacy.function(current,name),legacy.function(original,name),name)\n']]}}
METADATA = {'authoring/current_service_1419_v1/SOURCE_ADAPTERS.json': {'after': {'bytes': 88774, 'sha256': '2a0712cefb736cc5f9bdf84dd287c06027557b86a0618e7435fd160597c30a6b'},
                                                            'before': {'bytes': 83712,
                                                                       'sha256': '241e738fc2208a43c8e3f649eb46279a4e55e593d5b7c996c016bea834e32f60'},
                                                            'edits': [['      ],\n'
                                                                       '      [\n'
                                                                       '        "# Copyright 2026 '
                                                                       'TrillionniumFoundation; '
                                                                       'SPDX-License-Identifier: '
                                                                       'Apache-2.0\\n\\"\\"\\"Compile the '
                                                                       'complete v9 HIA service with its '
                                                                       'admitted current native '
                                                                       'compiler.\\n\\nThe public graph '
                                                                       'keeps its separate, unchanged d3e '
                                                                       'compiler contract. '
                                                                       'This\\nconstructor admits the '
                                                                       'current compiler through the '
                                                                       'original complete cold\\nreader and '
                                                                       'every physical phase '
                                                                       'archive/journal. An isolated '
                                                                       'interpreter then\\ninvokes its '
                                                                       'original native compile_stage for '
                                                                       'all 64 service images. Neither\\nan '
                                                                       'old service ELF nor a schema '
                                                                       'substitution can supply a '
                                                                       'component.\\n\\"\\"\\"\\nfrom '
                                                                       '__future__ import '
                                                                       'annotations\\n\\nimport '
                                                                       'argparse\\nimport hashlib\\nimport '
                                                                       'json\\nimport os\\nfrom pathlib '
                                                                       'import Path\\nimport re\\nimport '
                                                                       'stat\\nimport subprocess\\nimport '
                                                                       'sys\\nimport time\\nimport '
                                                                       'traceback\\nimport '
                                                                       'types\\n\\nPROFILE = '
                                                                       "'native/public_hia_service_compiler.json'\\nBUILDER "
                                                                       '= '
                                                                       "'scripts/public_hia_service_external.py'\\nSELF "
                                                                       '= '
                                                                       "'scripts/public_hia_service_compiler.py'\\nCURRENT_1419_EXTERNAL "
                                                                       '= '
                                                                       "'native/public_hia_service_current_1419_sources.json'\\nCURRENT_1419_BUILDER "
                                                                       '= '
                                                                       "'scripts/public_hia_service_external_1419.py'\\nCURRENT_1419_SOURCE "
                                                                       "= {\\n    'reviewed_source': "
                                                                       "'1419c7764ec2dbcb469ed55aa0055104289b3b2a',\\n    "
                                                                       "'reviewed_source_tree': "
                                                                       "'85021805cc3e41da710240f8bab73e0318441852',\\n    "
                                                                       "'retained_prefix': "
                                                                       "'authoring/public_hia_service_current_1419',\\n    "
                                                                       "'schema': "
                                                                       "'hepta.runtime.public-hia-service-external-sources.v2',\\n    "
                                                                       "'profile': "
                                                                       "'current-core-twelve-tool-v1',\\n}\\n\\n\\ndef "
                                                                       'require(value, reason):\\n    if not '
                                                                       'value:\\n        raise '
                                                                       'ValueError(reason)\\n\\n\\ndef '
                                                                       'unique(pairs):\\n    result = '
                                                                       '{}\\n    for name, value in '
                                                                       'pairs:\\n        require(name not in '
                                                                       "result, 'duplicate JSON key: ' + "
                                                                       'name)\\n        result[name] = '
                                                                       'value\\n    return '
                                                                       'result\\n\\n\\ndef '
                                                                       'identity(raw):\\n    return '
                                                                       "{'bytes': len(raw), 'sha256': "
                                                                       'hashlib.sha256(raw).hexdigest()}\\n\\n\\ndef '
                                                                       'read_regular(path):\\n    path = '
                                                                       'Path(path)\\n    before = '
                                                                       'path.lstat()\\n    '
                                                                       'require(path.resolve(strict=True) == '
                                                                       'path and '
                                                                       'stat.S_ISREG(before.st_mode)\\n            '
                                                                       "and before.st_nlink == 1, 'ordinary "
                                                                       "single-link input required: ' + "
                                                                       "str(path))\\n    fields = ('st_dev', "
                                                                       "'st_ino', 'st_mode', 'st_nlink', "
                                                                       "'st_size', 'st_mtime_ns', "
                                                                       "'st_ctime_ns')\\n    stamp = lambda "
                                                                       'info: tuple(getattr(info, name) for '
                                                                       'name in fields)\\n    # The checked '
                                                                       'path may be replaced before open. '
                                                                       'Pin the descriptor and\\n    # '
                                                                       'refuse a replacement FIFO without '
                                                                       'waiting for a writer.\\n    '
                                                                       'descriptor = os.open(path, '
                                                                       'os.O_RDONLY | os.O_CLOEXEC | '
                                                                       'os.O_NOFOLLOW | os.O_NONBLOCK)\\n    '
                                                                       'try:\\n        '
                                                                       'require(stamp(os.fstat(descriptor)) '
                                                                       '== stamp(before),\\n                '
                                                                       "'input changed before read: ' + "
                                                                       'str(path))\\n        remaining, '
                                                                       'chunks = before.st_size + 1, '
                                                                       '[]\\n        while '
                                                                       'remaining:\\n            chunk = '
                                                                       'os.read(descriptor, min(remaining, '
                                                                       '1024 * 1024))\\n            if not '
                                                                       'chunk:\\n                '
                                                                       'break\\n            '
                                                                       'chunks.append(chunk)\\n            '
                                                                       'remaining -= len(chunk)\\n        '
                                                                       "raw = b''.join(chunks)\\n        "
                                                                       'require(len(raw) == '
                                                                       'before.st_size\\n                and '
                                                                       'stamp(os.fstat(descriptor)) == '
                                                                       'stamp(before)\\n                and '
                                                                       'stamp(path.lstat()) == '
                                                                       'stamp(before),\\n                '
                                                                       "'input changed during read: ' + "
                                                                       'str(path))\\n        return '
                                                                       'raw\\n    finally:\\n        '
                                                                       'os.close(descriptor)\\n\\n\\ndef '
                                                                       'write_json(path, value):\\n    with '
                                                                       "path.open('x') as stream:\\n        "
                                                                       'json.dump(value, stream, '
                                                                       'sort_keys=True, indent=2, '
                                                                       'allow_nan=False)\\n        '
                                                                       "stream.write('\\\\n')\\n\\n\\ndef "
                                                                       'load_module(name, path):\\n    raw = '
                                                                       'read_regular(path)\\n    module = '
                                                                       'types.ModuleType(name)\\n    '
                                                                       'module.__file__ = str(path)\\n    '
                                                                       "exec(compile(raw, str(path), 'exec', "
                                                                       'dont_inherit=True), '
                                                                       'module.__dict__)\\n    return '
                                                                       'module\\n\\n\\nclass '
                                                                       'SourceBoundCompilerModules:\\n    '
                                                                       '\\"\\"\\"Execute admitted compiler '
                                                                       'modules directly from their bound '
                                                                       'source bytes.\\"\\"\\"\\n\\n    def '
                                                                       '__init__(self, root, '
                                                                       'sources):\\n        self.root, '
                                                                       'self.sources = root, '
                                                                       'sources\\n        self.module_paths, '
                                                                       'self.executed = {}, {}\\n\\n    '
                                                                       '@staticmethod\\n    def '
                                                                       'owns(name):\\n        return name in '
                                                                       "('hepta', 'tools') or "
                                                                       "name.startswith(('hepta.', "
                                                                       "'tools.'))\\n\\n    def "
                                                                       'find_spec(self, fullname, path=None, '
                                                                       'target=None):\\n        if not '
                                                                       'self.owns(fullname):\\n            '
                                                                       'return None\\n        from '
                                                                       'importlib.util import '
                                                                       'spec_from_loader\\n        relative '
                                                                       "= fullname.replace('.', "
                                                                       "'/')\\n        package = relative + "
                                                                       "'/__init__.py'\\n        if package "
                                                                       'in self.sources:\\n            '
                                                                       'relative, is_package = package, '
                                                                       "True\\n        elif relative + '.py' "
                                                                       'in self.sources:\\n            '
                                                                       'relative, is_package = relative + '
                                                                       "'.py', False\\n        elif fullname "
                                                                       "== 'tools':\\n            spec = "
                                                                       'spec_from_loader(fullname, '
                                                                       'loader=None, '
                                                                       'is_package=True)\\n            '
                                                                       'spec.submodule_search_locations = '
                                                                       '[str(self.root / '
                                                                       "'tools')]\\n            return "
                                                                       'spec\\n        else:\\n            '
                                                                       "raise ModuleNotFoundError('unbound "
                                                                       "current compiler import: ' + "
                                                                       'fullname)\\n        require(target '
                                                                       "is None, 'current compiler module "
                                                                       "reload is not admitted')\\n        "
                                                                       'self.module_paths[fullname] = '
                                                                       'relative\\n        return '
                                                                       'spec_from_loader(fullname, self, '
                                                                       'origin=str(self.root / '
                                                                       'relative),\\n                                '
                                                                       'is_package=is_package)\\n\\n    def '
                                                                       'create_module(self, spec):\\n        '
                                                                       'return None\\n\\n    def '
                                                                       'exec_module(self, module):\\n        '
                                                                       'relative = '
                                                                       'self.module_paths[module.__name__]\\n        '
                                                                       'path = self.root / '
                                                                       'relative\\n        raw = '
                                                                       'read_regular(path)\\n        '
                                                                       'require(identity(raw) == {key: '
                                                                       'self.sources[relative][key]\\n                                  '
                                                                       "for key in ('bytes', "
                                                                       "'sha256')},\\n                "
                                                                       "'compiler module changed before "
                                                                       "source execution: ' + "
                                                                       'relative)\\n        module.__file__ '
                                                                       '= str(path)\\n        '
                                                                       'self.executed[module.__name__] = '
                                                                       '(relative, module)\\n        '
                                                                       "exec(compile(raw, str(path), 'exec', "
                                                                       'dont_inherit=True), '
                                                                       'module.__dict__)\\n\\n    def '
                                                                       'install(self):\\n        require(not '
                                                                       'any(self.owns(name) for name in '
                                                                       'sys.modules),\\n                '
                                                                       "'current compiler package was loaded "
                                                                       "before source admission')\\n        "
                                                                       'sys.meta_path.insert(0, '
                                                                       'self)\\n\\n\\ndef '
                                                                       'selected_profile_path(runtime, '
                                                                       'name):\\n    \\"\\"\\"Select one '
                                                                       'explicit named profile inside the '
                                                                       'Runtime source tree.\\"\\"\\"\\n    '
                                                                       'require(type(name) is '
                                                                       'str\\n            and '
                                                                       "re.fullmatch(r'native/[a-z][a-z0-9_]{0,127}\\\\.json', "
                                                                       'name) is not None,\\n            '
                                                                       "'compiler profile must be a named "
                                                                       "native source file')\\n    return "
                                                                       'Path(runtime) / name\\n\\n\\ndef '
                                                                       'selected_service_builder(runtime, '
                                                                       'external_sources):\\n    '
                                                                       '\\"\\"\\"Select the separately named '
                                                                       '1419 domain before any native '
                                                                       'construction.\\"\\"\\"\\n    '
                                                                       'selected_profile_path(runtime, '
                                                                       'external_sources)\\n    if '
                                                                       'external_sources != '
                                                                       'CURRENT_1419_EXTERNAL:\\n        '
                                                                       'return BUILDER\\n    path = '
                                                                       'selected_profile_path(runtime, '
                                                                       'external_sources)\\n    raw = '
                                                                       'read_regular(path)\\n    manifest = '
                                                                       'json.loads(raw, '
                                                                       'object_pairs_hook=unique)\\n    '
                                                                       'require(type(manifest) is '
                                                                       'dict\\n            and '
                                                                       'all(manifest.get(key) == value for '
                                                                       'key, value in '
                                                                       'CURRENT_1419_SOURCE.items()),\\n            '
                                                                       "'explicit 1419 service source domain "
                                                                       "differs')\\n    "
                                                                       'require(read_regular(path) == raw, '
                                                                       "'selected service source changed "
                                                                       "during selection')\\n    return "
                                                                       'CURRENT_1419_BUILDER\\n\\n\\nclass '
                                                                       'CurrentServiceCompiler:\\n    '
                                                                       '\\"\\"\\"A source-bound cold '
                                                                       'compiler adapter, separate from '
                                                                       'legacy '
                                                                       'NativeBuild.\\"\\"\\"\\n\\n    def '
                                                                       '__init__(self, runtime, source, '
                                                                       'cold, area, *, '
                                                                       'compiler_profile=PROFILE):\\n        '
                                                                       'self.runtime = '
                                                                       'Path(runtime).absolute()\\n        '
                                                                       'self.hepta = '
                                                                       'Path(source).absolute()\\n        '
                                                                       'self.cold = '
                                                                       'Path(cold).absolute()\\n        '
                                                                       'self.area = '
                                                                       'Path(area).absolute()\\n        '
                                                                       'self.root = self.area / '
                                                                       "'modules-build'\\n        "
                                                                       'require(self.runtime.resolve(strict=True) '
                                                                       '== self.runtime\\n                '
                                                                       'and self.hepta.resolve(strict=True) '
                                                                       '== self.hepta,\\n                '
                                                                       "'canonical runtime and compiler "
                                                                       'source directories '
                                                                       "required')\\n        "
                                                                       'self.profile_path = '
                                                                       'selected_profile_path(self.runtime, '
                                                                       'compiler_profile)\\n        '
                                                                       'self.profile_raw = '
                                                                       'read_regular(self.profile_path)\\n        '
                                                                       'self.profile = '
                                                                       'json.loads(self.profile_raw, '
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       "require(self.profile['schema'] == "
                                                                       "'hepta.runtime.public-hia-service-compiler.v1'\\n                "
                                                                       "and self.profile['compile_entry'] == "
                                                                       "'tools.qualify_hia_selfhost.compile_stage'\\n                "
                                                                       'and [self.profile[k] for k in '
                                                                       "('source_capacity', "
                                                                       "'output_capacity', "
                                                                       "'workspace_capacity')]\\n                    "
                                                                       '== [1 << 20] * 3,\\n                '
                                                                       "'current compiler source or original "
                                                                       "capacity profile differs')\\n        "
                                                                       'self.source_identity = '
                                                                       'self.git_identity()\\n        '
                                                                       'self.sources = '
                                                                       'self.read_source_tree()\\n        '
                                                                       'self.source_loader = '
                                                                       'SourceBoundCompilerModules(self.hepta, '
                                                                       'self.sources)\\n        '
                                                                       'self.source_loader.install()\\n        '
                                                                       'sys.dont_write_bytecode = '
                                                                       'True\\n        from '
                                                                       'tools.hia_cold_compiler import '
                                                                       'read_cold_build_inputs\\n        '
                                                                       'from tools.hia_native_cold_chain '
                                                                       'import '
                                                                       'retained_evidence_pin\\n        from '
                                                                       'tools.qualify_hia_selfhost import '
                                                                       'compile_stage\\n        from '
                                                                       'hepta.hia_agent_assembly import '
                                                                       'assemble_program\\n        '
                                                                       'self.compile_stage = '
                                                                       'compile_stage\\n        '
                                                                       'self.assemble_program = '
                                                                       'assemble_program\\n        '
                                                                       'self.inputs = '
                                                                       'read_cold_build_inputs(self.cold)\\n        '
                                                                       'limits = '
                                                                       "self.profile['native_cold']\\n        "
                                                                       'require(self.inputs.native and '
                                                                       'self.inputs.source_head == '
                                                                       "self.profile['source_commit']\\n                "
                                                                       'and len(self.inputs.sources) == '
                                                                       "limits['source_count'],\\n                "
                                                                       "'complete original native cold "
                                                                       "source admission differs')\\n        "
                                                                       'contract = '
                                                                       'json.loads(read_regular(self.hepta / '
                                                                       "'docs/HIA_SELFHOST_CORE_SUPPORT.json'),\\n                              "
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       'cold_contract = '
                                                                       "contract['native_cold_qualification']\\n        "
                                                                       'report = '
                                                                       'self.inputs.report\\n        '
                                                                       'require(all(cold_contract[key] == '
                                                                       'report[key] == '
                                                                       'limits[key]\\n                    '
                                                                       'for key in '
                                                                       "('qualification_wall_limit_seconds', "
                                                                       "'cleanup_wall_limit_seconds')),\\n                "
                                                                       "'original cold deadline or cleanup "
                                                                       "bound differs')\\n        catalog = "
                                                                       "{row['id']: row for row in "
                                                                       "cold_contract['phase_plan_catalog']}\\n        "
                                                                       'require(len(catalog) == '
                                                                       "len(report['phases']) == "
                                                                       "limits['phase_count']\\n                "
                                                                       "and sum(row['node_count'] for row in "
                                                                       "report['phases']) == "
                                                                       "limits['node_count'],\\n                "
                                                                       "'complete original cold phase or "
                                                                       "node domain differs')\\n        "
                                                                       'location = '
                                                                       'self.inputs.compiler.parent.parent.parent\\n        '
                                                                       'phases, seen = [], set()\\n        '
                                                                       'for row in '
                                                                       "report['phases']:\\n            name "
                                                                       "= row['id']\\n            "
                                                                       'require(name in catalog and name not '
                                                                       "in seen, 'duplicate or unknown cold "
                                                                       "phase')\\n            "
                                                                       'seen.add(name)\\n            '
                                                                       'require(all(row[key] == '
                                                                       'catalog[name][key]\\n                        '
                                                                       "for key in ('kind', 'family', "
                                                                       "'label', 'plan_sha256', "
                                                                       "'node_count'))\\n                    "
                                                                       "and row['returncode'] == 0 and "
                                                                       "row['nodes_retained'] == "
                                                                       "row['node_count']\\n                    "
                                                                       "and row['sealed'] is True and "
                                                                       "row['cleanup_complete'] is "
                                                                       'True,\\n                    '
                                                                       "'original complete cold phase "
                                                                       "admission differs: ' + "
                                                                       'name)\\n            archive = '
                                                                       "location / 'qualification' / (name + "
                                                                       "'.hiaqar')\\n            journal = "
                                                                       "location / 'qualification' / name / "
                                                                       "'evidence.hiaqj'\\n            "
                                                                       'archive_pin, journal_pin = '
                                                                       'retained_evidence_pin(archive), '
                                                                       'retained_evidence_pin(journal)\\n            '
                                                                       "require(archive_pin['sha256'] == "
                                                                       "row['archive_sha256']\\n                    "
                                                                       "and journal_pin['sha256'] == "
                                                                       "row['journal_sha256'],\\n                    "
                                                                       "'complete physical cold archive or "
                                                                       "journal differs: ' + "
                                                                       'name)\\n            '
                                                                       "phases.append({'id': name, "
                                                                       "'archive': {'path': str(archive), "
                                                                       '**archive_pin},\\n                           '
                                                                       "'journal': {'path': str(journal), "
                                                                       '**journal_pin}})\\n        '
                                                                       'require(seen == set(catalog), '
                                                                       "'complete cold phase coverage "
                                                                       "differs')\\n        self.compiler = "
                                                                       'self.inputs.compiler\\n        '
                                                                       'self.compiler_sha256 = '
                                                                       "self.profile['compiler']['sha256']\\n        "
                                                                       'require(identity(read_regular(self.compiler)) '
                                                                       '== '
                                                                       "self.profile['compiler'],\\n                "
                                                                       "'current cold compiler image "
                                                                       "differs')\\n        "
                                                                       'self.inputs.unchanged()\\n        '
                                                                       "self.authority = {'schema': "
                                                                       "'hepta.runtime.current-service-compiler-admission.v1',\\n            "
                                                                       "'source_identity': "
                                                                       'self.source_identity, '
                                                                       "'source_inputs': "
                                                                       'self.sources,\\n            '
                                                                       "'profile': "
                                                                       'identity(self.profile_raw), '
                                                                       "'cold_receipt': "
                                                                       'identity(read_regular(self.cold)),\\n            '
                                                                       "'compiler': "
                                                                       "self.profile['compiler'], "
                                                                       "'original_complete_admission_executed': "
                                                                       'True,\\n            '
                                                                       "'original_physical_phase_readback': "
                                                                       "phases, 'cold_limits': "
                                                                       'limits,\\n            '
                                                                       "'loaded_compiler_sources': "
                                                                       'self.loaded_sources(),\\n            '
                                                                       "'source_bytes_executed_directly': "
                                                                       'True,\\n            '
                                                                       "'legacy_runtime_compiler_changed': "
                                                                       'False, '
                                                                       "'whole_public_runtime_qualified': "
                                                                       'False}\\n        '
                                                                       'write_json(self.area / '
                                                                       "'COMPILER_ADMISSION.json', "
                                                                       'self.authority)\\n        '
                                                                       "self.identity = {'commit': "
                                                                       "self.profile['source_commit'], "
                                                                       "'tree': "
                                                                       "self.profile['source_tree'],\\n            "
                                                                       "'admission': "
                                                                       'identity(read_regular(self.area / '
                                                                       "'COMPILER_ADMISSION.json')),\\n            "
                                                                       "'native_cold_source_count': "
                                                                       "limits['source_count']}\\n        "
                                                                       'self.root.mkdir(mode=0o700)\\n\\n    '
                                                                       'def git(self, *arguments):\\n        '
                                                                       'return '
                                                                       "subprocess.check_output(['/usr/bin/git', "
                                                                       "'--no-replace-objects', '-C', "
                                                                       'str(self.hepta),\\n            '
                                                                       '*arguments], env=dict(os.environ, '
                                                                       "GIT_NO_LAZY_FETCH='1', "
                                                                       "GIT_OPTIONAL_LOCKS='0'), "
                                                                       'timeout=30)\\n\\n    def '
                                                                       'git_identity(self):\\n        result '
                                                                       "= {'commit': self.git('rev-parse', "
                                                                       "'HEAD').strip().decode(),\\n                  "
                                                                       "'tree': self.git('rev-parse', "
                                                                       "'HEAD^{tree}').strip().decode(),\\n                  "
                                                                       "'tracked_status': self.git('status', "
                                                                       "'--porcelain=v1', "
                                                                       "'--untracked-files=no').strip().decode()}\\n        "
                                                                       "require(result == {'commit': "
                                                                       "self.profile['source_commit'], "
                                                                       "'tree': "
                                                                       "self.profile['source_tree'],\\n                           "
                                                                       "'tracked_status': ''}, 'current "
                                                                       'compiler checkout identity '
                                                                       "differs')\\n        return "
                                                                       'result\\n\\n    def '
                                                                       'read_source_tree(self):\\n        '
                                                                       'contract_path = '
                                                                       "'docs/HIA_SELFHOST_CORE_SUPPORT.json'\\n        "
                                                                       'contract = '
                                                                       'json.loads(read_regular(self.hepta / '
                                                                       'contract_path), '
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       'closure = '
                                                                       "contract['source_identity']['files']\\n        "
                                                                       'require(isinstance(closure, dict) '
                                                                       'and all(isinstance(name, '
                                                                       'str)\\n                and not '
                                                                       "Path(name).is_absolute() and '..' "
                                                                       'not in Path(name).parts for name in '
                                                                       "closure),\\n                'invalid "
                                                                       'complete compiler source '
                                                                       "closure')\\n        tree = "
                                                                       "self.git('ls-tree', '-rz', 'HEAD', "
                                                                       "'--', 'hepta', 'tools', "
                                                                       "'examples/hia_bootstrap',\\n                        "
                                                                       'contract_path, '
                                                                       "'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',\\n                        "
                                                                       "*(':(literal)' + name for name in "
                                                                       'closure))\\n        result = '
                                                                       '{}\\n        for row in '
                                                                       "tree.split(b'\\\\0'):\\n            "
                                                                       'if not row:\\n                '
                                                                       'continue\\n            metadata, '
                                                                       "raw_name = row.split(b'\\\\t', "
                                                                       '1)\\n            mode, kind, blob = '
                                                                       'metadata.split()\\n            '
                                                                       "require(kind == b'blob' and mode in "
                                                                       "(b'100644', b'100755'), 'compiler "
                                                                       'source tree kind '
                                                                       "differs')\\n            name = "
                                                                       "raw_name.decode('utf-8')\\n            "
                                                                       'raw = read_regular(self.hepta / '
                                                                       'name)\\n            '
                                                                       "require(hashlib.sha1(b'blob ' + "
                                                                       "str(len(raw)).encode() + b'\\\\0' + "
                                                                       'raw).hexdigest() == '
                                                                       'blob.decode()\\n                    '
                                                                       'and bool((self.hepta / '
                                                                       'name).stat().st_mode & 0o111) == '
                                                                       '(mode == '
                                                                       "b'100755'),\\n                    "
                                                                       "'compiler physical source or mode "
                                                                       "differs from Git: ' + "
                                                                       'name)\\n            result[name] = '
                                                                       "{**identity(raw), 'mode': "
                                                                       "mode.decode(), 'git_blob': "
                                                                       'blob.decode()}\\n        '
                                                                       'require(result and '
                                                                       'all(result.get(name, '
                                                                       "{}).get('sha256') == "
                                                                       'expected\\n                               '
                                                                       'for name, expected in '
                                                                       'closure.items()),\\n                '
                                                                       "'complete current compiler contract "
                                                                       "source closure differs')\\n        "
                                                                       'return result\\n\\n    def '
                                                                       'loaded_sources(self):\\n        '
                                                                       'result = {}\\n        for name, '
                                                                       'module in '
                                                                       'sorted(sys.modules.items()):\\n            '
                                                                       "if name == 'hepta' or "
                                                                       "name.startswith('hepta.') or name == "
                                                                       "'tools' or "
                                                                       "name.startswith('tools.'):\\n                "
                                                                       'filename = getattr(module, '
                                                                       "'__file__', None)\\n                "
                                                                       'if not '
                                                                       'filename:\\n                    '
                                                                       'continue\\n                path = '
                                                                       'Path(filename).resolve(strict=True)\\n                '
                                                                       'require(path.is_relative_to(self.hepta), '
                                                                       "'loaded compiler module escaped its "
                                                                       "source root')\\n                "
                                                                       'relative = '
                                                                       'str(path.relative_to(self.hepta))\\n                '
                                                                       'require(self.source_loader.executed.get(name) '
                                                                       '== (relative, '
                                                                       'module),\\n                        '
                                                                       "'compiler package did not execute "
                                                                       'its admitted source '
                                                                       "bytes')\\n                raw = "
                                                                       'read_regular(path)\\n                '
                                                                       'require(relative in self.sources and '
                                                                       'identity(raw) '
                                                                       '==\\n                        {key: '
                                                                       'self.sources[relative][key] for key '
                                                                       "in ('bytes', "
                                                                       "'sha256')},\\n                        "
                                                                       "'loaded compiler module differs from "
                                                                       'complete admitted '
                                                                       "source')\\n                "
                                                                       'result[relative] = '
                                                                       'self.sources[relative]\\n        '
                                                                       'return result\\n\\n    def '
                                                                       'bootstrap(self):\\n        '
                                                                       'require(identity(read_regular(self.compiler)) '
                                                                       '== '
                                                                       "self.profile['compiler'],\\n                "
                                                                       "'admitted compiler "
                                                                       "changed')\\n        return "
                                                                       'self.compiler\\n\\n    def '
                                                                       '_recheck(self):\\n        '
                                                                       'self.inputs.unchanged()\\n        '
                                                                       'require(self.git_identity() == '
                                                                       'self.source_identity and '
                                                                       'self.read_source_tree() == '
                                                                       'self.sources\\n                and '
                                                                       'read_regular(self.profile_path) == '
                                                                       'self.profile_raw,\\n                '
                                                                       "'complete current compiler source "
                                                                       'changed during '
                                                                       "construction')\\n        "
                                                                       'self.bootstrap()\\n        '
                                                                       'self.loaded_sources()\\n\\n    def '
                                                                       'compile(self, name, source_path, '
                                                                       'standalone=None, '
                                                                       "buffer_profile='history.v1'):\\n        "
                                                                       'require(type(name) is str and '
                                                                       "re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,63}', "
                                                                       'name)\\n                and '
                                                                       'standalone is None and '
                                                                       'buffer_profile == '
                                                                       "'history.v1',\\n                "
                                                                       "'unsupported current service "
                                                                       "compiler invocation')\\n        path "
                                                                       '= '
                                                                       'Path(source_path).resolve(strict=True)\\n        '
                                                                       'source = '
                                                                       'read_regular(path)\\n        '
                                                                       "require(path.suffix == '.hepta' and "
                                                                       '0 < len(source) <= '
                                                                       "self.profile['source_capacity'],\\n                "
                                                                       "'source exceeds original native "
                                                                       "compiler capacity')\\n        "
                                                                       'document = '
                                                                       'self.assemble_program(source).as_dict()\\n        '
                                                                       'entry = '
                                                                       "document['functions'][0]\\n        "
                                                                       "require([p['type'] for p in "
                                                                       "entry['params']] == ['readbuf', "
                                                                       "'mutbuf', "
                                                                       "'mutbuf']\\n                and "
                                                                       "entry['returns'] == ['u32'] and not "
                                                                       "document.get('exports'),\\n                "
                                                                       "'complete service component entry "
                                                                       "ABI differs')\\n        folder = "
                                                                       'self.root / name\\n        '
                                                                       'folder.mkdir(mode=0o700)\\n        '
                                                                       '(folder / (name + '
                                                                       "'.hepta')).write_bytes(source)\\n        "
                                                                       'compiler_raw = '
                                                                       'read_regular(self.bootstrap())\\n        '
                                                                       'image, receipt = '
                                                                       "self.compile_stage(folder, 'module', "
                                                                       'self.compiler, source)\\n        raw '
                                                                       '= read_regular(image)\\n        '
                                                                       'require(0 < len(raw) <= '
                                                                       "self.profile['output_capacity'] and "
                                                                       'not '
                                                                       "raw.startswith(b'\\\\x7fELF')\\n                "
                                                                       'and read_regular(path) == source and '
                                                                       'read_regular(self.compiler) == '
                                                                       'compiler_raw,\\n                '
                                                                       "'complete native compiler result or "
                                                                       "input custody differs')\\n        "
                                                                       "manifest = {'schema': "
                                                                       "'hepta.runtime.native-module.v1', "
                                                                       "'name': name,\\n            'abi': "
                                                                       "'hepta.runtime.borrowed-bytes.linux-x86_64.v1', "
                                                                       "'target': "
                                                                       "'linux-x86_64',\\n            "
                                                                       "'compiler_commit': "
                                                                       "self.profile['source_commit'], "
                                                                       "'compiler_sha256': "
                                                                       'self.compiler_sha256,\\n            '
                                                                       "'source': name + '.hepta', "
                                                                       "'source_sha256': "
                                                                       "identity(source)['sha256'],\\n            "
                                                                       "'image': image.name, 'image_sha256': "
                                                                       "identity(raw)['sha256'],\\n            "
                                                                       "'input_capacity': 128 << 20, "
                                                                       "'output_capacity': 128 << 20, "
                                                                       "'workspace_capacity': 256 << "
                                                                       "20,\\n            'buffer_profile': "
                                                                       "'history.v1', 'qualification': "
                                                                       "'original_native_cold_admission', "
                                                                       "'standalone': None}\\n        "
                                                                       "write_json(folder / 'build.json', "
                                                                       "{'compile_receipt': "
                                                                       'receipt,\\n                   '
                                                                       "'compiler_dependency': "
                                                                       'self.identity, '
                                                                       "'whole_runtime_replaced': "
                                                                       'False})\\n        write_json(folder '
                                                                       "/ 'manifest.json', "
                                                                       'manifest)\\n        return folder / '
                                                                       "'manifest.json'\\n\\n\\ndef "
                                                                       'current_g3_module(runtime):\\n    '
                                                                       '\\"\\"\\"Load the explicit service '
                                                                       'adapter without changing the legacy '
                                                                       'constructor.\\"\\"\\"\\n    return '
                                                                       "load_module('hia_complete_current_service_g3', "
                                                                       'Path(runtime).absolute() / '
                                                                       "'scripts/public_hia_service_g3.py')\\n\\n\\ndef "
                                                                       'compiler_api():\\n    return '
                                                                       'types.SimpleNamespace(CurrentServiceCompiler=CurrentServiceCompiler,\\n        '
                                                                       'SourceBoundCompilerModules=SourceBoundCompilerModules, '
                                                                       'PROFILE=PROFILE,\\n        '
                                                                       'selected_profile_path=selected_profile_path, '
                                                                       'read_regular=read_regular, '
                                                                       'write_json=write_json)\\n\\n\\ndef '
                                                                       'author_profile(runtime, source, '
                                                                       'cold, output, *, expected_commit, '
                                                                       'expected_tree,\\n                   '
                                                                       'g3_baseline=None, '
                                                                       'g3_generations=None):\\n    '
                                                                       '\\"\\"\\"Derive the service profile '
                                                                       'only after the complete original '
                                                                       'cold gate.\\"\\"\\"\\n    '
                                                                       'require((g3_baseline is None) == '
                                                                       "(g3_generations is None), 'both "
                                                                       'complete G3 lineage directories are '
                                                                       "required')\\n    if g3_baseline is "
                                                                       'not None:\\n        return '
                                                                       'current_g3_module(runtime).author_profile(compiler_api(), '
                                                                       'runtime, source, cold, '
                                                                       'output,\\n            '
                                                                       'expected_commit=expected_commit, '
                                                                       'expected_tree=expected_tree,\\n            '
                                                                       'g3_baseline=g3_baseline, '
                                                                       'g3_generations=g3_generations)\\n    '
                                                                       'runtime, source, cold, output = '
                                                                       '(Path(value).absolute()\\n                                    '
                                                                       'for value in (runtime, source, cold, '
                                                                       'output))\\n    '
                                                                       'require(source.resolve(strict=True) '
                                                                       '== source\\n            and '
                                                                       'runtime.resolve(strict=True) == '
                                                                       'runtime\\n            and '
                                                                       'output.parent.resolve(strict=True) '
                                                                       '== output.parent\\n            and '
                                                                       "not output.exists(), 'fresh "
                                                                       'canonical profile authoring inputs '
                                                                       "required')\\n    require(not "
                                                                       'output.is_relative_to(runtime) and '
                                                                       'not '
                                                                       'output.is_relative_to(source),\\n            '
                                                                       "'profile authoring output must be "
                                                                       "outside both source trees')\\n    "
                                                                       "require(re.fullmatch(r'[0-9a-f]{40}', "
                                                                       'expected_commit) is not '
                                                                       'None\\n            and '
                                                                       "re.fullmatch(r'[0-9a-f]{40}', "
                                                                       'expected_tree) is not '
                                                                       "None,\\n            'profile author "
                                                                       'requires an explicitly locked source '
                                                                       "commit/tree')\\n    "
                                                                       'output.mkdir(mode=0o700)\\n    '
                                                                       'author_path = runtime / SELF\\n    '
                                                                       'author_raw = '
                                                                       'read_regular(author_path)\\n    '
                                                                       'cold_raw = read_regular(cold)\\n    '
                                                                       'index_path = '
                                                                       "cold.with_suffix('.generations.json')\\n    "
                                                                       'index_raw = '
                                                                       'read_regular(index_path)\\n    '
                                                                       'contract_path = source / '
                                                                       "'docs/HIA_SELFHOST_CORE_SUPPORT.json'\\n    "
                                                                       'contract_raw = '
                                                                       'read_regular(contract_path)\\n    '
                                                                       'contract = json.loads(contract_raw, '
                                                                       'object_pairs_hook=unique)\\n    '
                                                                       'expected_sources = '
                                                                       "dict(contract['source_identity']['files'])\\n    "
                                                                       "require('docs/HIA_SELFHOST_CORE_SUPPORT.json' "
                                                                       'not in '
                                                                       "expected_sources,\\n            'the "
                                                                       'source contract cannot contain its '
                                                                       "own recursive digest')\\n    "
                                                                       "expected_sources['docs/HIA_SELFHOST_CORE_SUPPORT.json'] "
                                                                       '= '
                                                                       "identity(contract_raw)['sha256']\\n    "
                                                                       'index = json.loads(index_raw, '
                                                                       'object_pairs_hook=unique)\\n    '
                                                                       "outcome = {'schema': "
                                                                       "'hepta.runtime.current-service-compiler-profile-author.v1',\\n        "
                                                                       "'status': 'INCOMPLETE', "
                                                                       "'profile_author': "
                                                                       'identity(author_raw),\\n        '
                                                                       "'cold_receipt': identity(cold_raw), "
                                                                       "'generation_index': "
                                                                       'identity(index_raw),\\n        '
                                                                       "'source_contract': "
                                                                       'identity(contract_raw),\\n        '
                                                                       "'whole_public_runtime_qualified': "
                                                                       "False, 'production_activated': "
                                                                       'False}\\n    try:\\n        '
                                                                       "require(index.get('schema') == "
                                                                       "'hepta.hia.native-cold-generation-index.v1'\\n                "
                                                                       "and index.get('source_head') == "
                                                                       'expected_commit\\n                '
                                                                       "and len(index.get('generations', "
                                                                       '[])) == 3,\\n                '
                                                                       "'original native generation location "
                                                                       'index required for profile '
                                                                       "authoring')\\n        # This "
                                                                       'candidate grants no admission. The '
                                                                       'original reader below must\\n        '
                                                                       '# validate all generations, all '
                                                                       'sources, every phase and both '
                                                                       'journals.\\n        image = '
                                                                       "Path(index['generations'][-1]['produced_image'])\\n        "
                                                                       'require(image.is_absolute(), '
                                                                       "'original cold compiler path must be "
                                                                       "absolute')\\n        native = "
                                                                       "contract['native_cold_qualification']\\n        "
                                                                       'catalog = '
                                                                       "native['phase_plan_catalog']\\n        "
                                                                       'require(type(catalog) is list and '
                                                                       "catalog, 'complete original cold "
                                                                       "phase catalog required')\\n        "
                                                                       "profile = {'schema': "
                                                                       "'hepta.runtime.public-hia-service-compiler.v1',\\n            "
                                                                       "'source_commit': expected_commit, "
                                                                       "'source_tree': "
                                                                       'expected_tree,\\n            '
                                                                       "'compiler': "
                                                                       'identity(read_regular(image)),\\n            '
                                                                       "'native_cold': {\\n                "
                                                                       "'source_count': "
                                                                       'len(expected_sources),\\n                '
                                                                       "'phase_count': "
                                                                       'len(catalog),\\n                '
                                                                       "'node_count': sum(row['node_count'] "
                                                                       'for row in '
                                                                       'catalog),\\n                '
                                                                       "'qualification_wall_limit_seconds': "
                                                                       "native['qualification_wall_limit_seconds'],\\n                "
                                                                       "'cleanup_wall_limit_seconds': "
                                                                       "native['cleanup_wall_limit_seconds']},\\n            "
                                                                       "'compile_entry': "
                                                                       "'tools.qualify_hia_selfhost.compile_stage',\\n            "
                                                                       "'source_capacity': 1 << 20, "
                                                                       "'output_capacity': 1 << "
                                                                       '20,\\n            '
                                                                       "'workspace_capacity': 1 << 20, "
                                                                       "'legacy_runtime_compiler_changed': "
                                                                       'False,\\n            '
                                                                       "'service_runtime_python_required': "
                                                                       'False}\\n        private = output / '
                                                                       "'candidate-runtime'\\n        "
                                                                       '(private / '
                                                                       "'native').mkdir(mode=0o700, "
                                                                       'parents=True)\\n        '
                                                                       'write_json(private / PROFILE, '
                                                                       'profile)\\n        area = output / '
                                                                       "'complete-cold-admission'\\n        "
                                                                       'area.mkdir(mode=0o700)\\n        '
                                                                       'admitted = '
                                                                       'CurrentServiceCompiler(private, '
                                                                       'source, cold, area)\\n        '
                                                                       'admitted._recheck()\\n        '
                                                                       'require(admitted.inputs.sources == '
                                                                       'expected_sources,\\n                '
                                                                       "'complete native exported source map "
                                                                       'differs from contract plus contract '
                                                                       "document')\\n        "
                                                                       'require(read_regular(author_path) == '
                                                                       'author_raw and read_regular(cold) == '
                                                                       'cold_raw\\n                and '
                                                                       'read_regular(index_path) == '
                                                                       'index_raw and '
                                                                       'read_regular(contract_path) == '
                                                                       'contract_raw,\\n                '
                                                                       "'profile authoring inputs changed "
                                                                       'during complete cold '
                                                                       "admission')\\n        target = "
                                                                       'output / '
                                                                       "'public_hia_service_compiler.json'\\n        "
                                                                       'write_json(target, '
                                                                       'profile)\\n        '
                                                                       "outcome.update(status='COMPLETE_ORIGINAL_COLD_PROFILE_ADMITTED',\\n            "
                                                                       'source_identity=admitted.source_identity, '
                                                                       'profile=identity(read_regular(target)),\\n            '
                                                                       'profile_path=str(target), '
                                                                       "compiler=profile['compiler'],\\n            "
                                                                       "native_cold=profile['native_cold'],\\n            "
                                                                       'complete_original_cold_admission_executed=True,\\n            '
                                                                       "complete_physical_phase_readback=admitted.authority['original_physical_phase_readback'],\\n            "
                                                                       'admission=identity(read_regular(area '
                                                                       '/ '
                                                                       "'COMPILER_ADMISSION.json')),\\n            "
                                                                       'source_bytes_executed_directly=True)\\n        '
                                                                       'return outcome\\n    except '
                                                                       'BaseException:\\n        '
                                                                       "outcome['error'] = "
                                                                       'traceback.format_exc()\\n        '
                                                                       'raise\\n    finally:\\n        '
                                                                       'write_json(output / '
                                                                       "'PROFILE_AUTHOR.json', "
                                                                       'outcome)\\n\\n\\ndef '
                                                                       'construct(runtime, source, cold, '
                                                                       'output, *, '
                                                                       'compiler_profile=PROFILE,\\n              '
                                                                       "external_sources='native/public_hia_service_external_sources.json',\\n              "
                                                                       'g3_baseline=None, '
                                                                       'g3_generations=None):\\n    output = '
                                                                       'Path(output).absolute()\\n    '
                                                                       'require(output.parent.resolve(strict=True) '
                                                                       '== output.parent and not '
                                                                       'output.exists(),\\n            '
                                                                       "'fresh canonical current compiler "
                                                                       'construction directory '
                                                                       "required')\\n    "
                                                                       'output.mkdir(mode=0o700)\\n    '
                                                                       'started = time.monotonic_ns()\\n    '
                                                                       "outcome = {'schema': "
                                                                       "'hepta.runtime.current-service-construction.v1', "
                                                                       "'status': "
                                                                       "'INCOMPLETE',\\n               "
                                                                       "'legacy_runtime_compiler_changed': "
                                                                       'False, '
                                                                       "'whole_public_runtime_qualified': "
                                                                       'False}\\n    compiler = None\\n    '
                                                                       'try:\\n        builder_name = '
                                                                       'selected_service_builder(Path(runtime).absolute(), '
                                                                       'external_sources)\\n        '
                                                                       'builder_path = '
                                                                       'Path(runtime).absolute() / '
                                                                       'builder_name\\n        builder_raw = '
                                                                       'read_regular(builder_path)\\n        '
                                                                       'selected = '
                                                                       'json.loads(read_regular(selected_profile_path(Path(runtime).absolute(), '
                                                                       'compiler_profile)),\\n                              '
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       "if selected['schema'] == "
                                                                       "'hepta.runtime.public-hia-service-compiler.v2':\\n            "
                                                                       'require(g3_baseline is not None and '
                                                                       'g3_generations is not '
                                                                       'None,\\n                    '
                                                                       "'explicit current G3 profile "
                                                                       'requires its complete baseline and '
                                                                       "generations')\\n            compiler "
                                                                       '= '
                                                                       'current_g3_module(runtime).compiler_type(compiler_api())(\\n                '
                                                                       'runtime, source, cold, output, '
                                                                       'compiler_profile=compiler_profile,\\n                '
                                                                       'g3_baseline=g3_baseline, '
                                                                       'g3_generations=g3_generations)\\n        '
                                                                       'else:\\n            '
                                                                       'require(g3_baseline is None and '
                                                                       'g3_generations is '
                                                                       "None,\\n                    'legacy "
                                                                       'single-compiler profile cannot '
                                                                       "consume G3 lineage')\\n            "
                                                                       'compiler = '
                                                                       'CurrentServiceCompiler(\\n                '
                                                                       'runtime, source, cold, output, '
                                                                       'compiler_profile=compiler_profile)\\n        '
                                                                       'require(compiler.runtime / '
                                                                       'builder_name == builder_path, '
                                                                       "'selected service builder root "
                                                                       "differs')\\n        builder = "
                                                                       "load_module('hia_current_complete_service_builder', "
                                                                       'builder_path)\\n        '
                                                                       'require(read_regular(builder_path) '
                                                                       "== builder_raw, 'selected service "
                                                                       'builder changed during '
                                                                       "loading')\\n        target, report = "
                                                                       'builder.build_service(compiler.runtime, '
                                                                       'compiler, '
                                                                       'output,\\n                                              '
                                                                       'external_sources=external_sources)\\n        '
                                                                       'require(read_regular(builder_path) '
                                                                       "== builder_raw, 'selected service "
                                                                       'builder changed during '
                                                                       "construction')\\n        "
                                                                       'compiler._recheck()\\n        '
                                                                       'write_json(output / '
                                                                       "'LOADED_COMPILER_SOURCES.json', "
                                                                       'compiler.loaded_sources())\\n        '
                                                                       "outcome.update(status='ACTUAL_COMPLETE_SOURCE_NATIVE_PASS', "
                                                                       'executable=str(target),\\n            '
                                                                       'executable_pin=identity(read_regular(target)), '
                                                                       'compiler=(compiler.bootstrap()\\n                '
                                                                       "if selected['schema'] == "
                                                                       "'hepta.runtime.public-hia-service-compiler.v2' "
                                                                       'else '
                                                                       "compiler.profile['compiler']),\\n            "
                                                                       'compiler_dependency=compiler.identity, '
                                                                       "fresh_compile_count=report['fresh_compile_count'],\\n            "
                                                                       "fresh_role_count=report['fresh_role_count'], "
                                                                       "runtime_hia_image_instances=report['runtime_hia_image_instances'],\\n            "
                                                                       "service_report='public-hia-service-fresh/build.json',\\n            "
                                                                       'service_report_pin=identity(read_regular(output '
                                                                       '/ '
                                                                       "'public-hia-service-fresh/build.json')))\\n        "
                                                                       'return outcome\\n    except '
                                                                       'BaseException:\\n        '
                                                                       "outcome['error'] = "
                                                                       'traceback.format_exc()\\n        '
                                                                       'raise\\n    finally:\\n        if '
                                                                       'compiler is not None and '
                                                                       "selected['schema'] == "
                                                                       "'hepta.runtime.public-hia-service-compiler.v2':\\n            "
                                                                       'compiler.close_session()\\n        '
                                                                       "outcome['elapsed_ns'] = "
                                                                       'time.monotonic_ns() - '
                                                                       'started\\n        write_json(output '
                                                                       "/ 'RESULT.json', "
                                                                       'outcome)\\n\\n\\ndef '
                                                                       'build_fresh_service(root, '
                                                                       'current_hepta, cold_receipt, folder, '
                                                                       '*, '
                                                                       'compiler_profile=PROFILE,\\n                        '
                                                                       "external_sources='native/public_hia_service_external_sources.json',\\n                        "
                                                                       'g3_baseline=None, '
                                                                       'g3_generations=None):\\n    '
                                                                       '\\"\\"\\"Isolate current compiler '
                                                                       "modules from the public graph's old "
                                                                       'compiler.\\"\\"\\"\\n    root, '
                                                                       'source, cold = '
                                                                       '(Path(value).absolute() for value in '
                                                                       '(root, current_hepta, '
                                                                       'cold_receipt))\\n    '
                                                                       'selected_profile_path(root, '
                                                                       'compiler_profile)\\n    '
                                                                       'selected_profile_path(root, '
                                                                       'external_sources)\\n    '
                                                                       'require((g3_baseline is None) == '
                                                                       "(g3_generations is None), 'both "
                                                                       'complete G3 lineage directories are '
                                                                       "required')\\n    area = "
                                                                       'Path(folder).absolute() / '
                                                                       "'public-hia-current-compiler'\\n    "
                                                                       'require(area.parent.resolve(strict=True) '
                                                                       '== area.parent and not '
                                                                       "area.exists(),\\n            'fresh "
                                                                       'current service compiler dependency '
                                                                       "output required')\\n    "
                                                                       'area.mkdir(mode=0o700)\\n    names = '
                                                                       '(SELF, BUILDER, '
                                                                       'compiler_profile)\\n    builder_name '
                                                                       '= selected_service_builder(root, '
                                                                       'external_sources)\\n    if '
                                                                       'builder_name != BUILDER:\\n        '
                                                                       'names += (builder_name,)\\n    if '
                                                                       'external_sources != '
                                                                       "'native/public_hia_service_external_sources.json':\\n        "
                                                                       'names += (external_sources,)\\n    '
                                                                       'if g3_baseline is not '
                                                                       'None:\\n        names += '
                                                                       "('scripts/public_hia_service_g3.py',\\n            "
                                                                       "'scripts/service_current_g3/current_consumer_admission.py',\\n            "
                                                                       "'scripts/service_current_g3/run_current_consumer.py',\\n            "
                                                                       "'scripts/service_current_g3/run_current_source_slot_bridge.py',\\n            "
                                                                       "'scripts/service_current_g3/test_current_consumer_bindings.py',\\n            "
                                                                       "'scripts/service_word64/project_word64_workspace.py',\\n            "
                                                                       "'scripts/service_word64/project_word64_v1.py',\\n            "
                                                                       "'scripts/service_bulk/project_buffer_fill_range.py')\\n    "
                                                                       'source_inputs = {name: '
                                                                       'identity(read_regular(root / name)) '
                                                                       'for name in names}\\n    command = '
                                                                       "[sys.executable, '-I', '-B', "
                                                                       "str(root / SELF), '--runtime', "
                                                                       'str(root),\\n               '
                                                                       "'--hepta', str(source), '--cold', "
                                                                       "str(cold), '--output', str(area / "
                                                                       "'construction')]\\n    if "
                                                                       'compiler_profile != '
                                                                       'PROFILE:\\n        command += '
                                                                       "['--compiler-profile', "
                                                                       'compiler_profile]\\n    if '
                                                                       'external_sources != '
                                                                       "'native/public_hia_service_external_sources.json':\\n        "
                                                                       "command += ['--external-sources', "
                                                                       'external_sources]\\n    if '
                                                                       'g3_baseline is not None:\\n        '
                                                                       "command += ['--g3-baseline', "
                                                                       'str(Path(g3_baseline).absolute()),\\n                    '
                                                                       "'--g3-generations', "
                                                                       'str(Path(g3_generations).absolute())]\\n    '
                                                                       "process = {'command': command, "
                                                                       "'status': 'RUNNING', "
                                                                       "'isolated_compiler_interpreter': "
                                                                       'True,\\n               '
                                                                       "'parent_compiler_package_reused': "
                                                                       "False, 'source_inputs': "
                                                                       'source_inputs}\\n    started = '
                                                                       'time.monotonic_ns()\\n    '
                                                                       'try:\\n        # Preserve original '
                                                                       'compiler/observer ownership and '
                                                                       'per-call deadlines.\\n        # The '
                                                                       'enclosing public build retains its '
                                                                       'own original CI job '
                                                                       'deadline.\\n        with (area / '
                                                                       "'construction.stdout').open('xb') as "
                                                                       'stdout, (area / '
                                                                       "'construction.stderr').open('xb') as "
                                                                       'stderr:\\n            result = '
                                                                       'subprocess.run(command, cwd=root, '
                                                                       'stdin=subprocess.DEVNULL,\\n                                    '
                                                                       'stdout=stdout, stderr=stderr, '
                                                                       'check=False)\\n        '
                                                                       'process.update(returncode=result.returncode, '
                                                                       "status='PASS' if result.returncode "
                                                                       "== 0 else 'FAIL')\\n        "
                                                                       'require(result.returncode == 0, '
                                                                       "'current native service construction "
                                                                       'failed; see complete '
                                                                       "receipt')\\n        "
                                                                       'require(all(identity(read_regular(root '
                                                                       '/ name)) == expected for name, '
                                                                       'expected in '
                                                                       'source_inputs.items()),\\n                '
                                                                       "'current compiler adapter sources "
                                                                       'changed during '
                                                                       "construction')\\n        outcome = "
                                                                       'json.loads(read_regular(area / '
                                                                       "'construction/RESULT.json'), "
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       "require(outcome['status'] == "
                                                                       "'ACTUAL_COMPLETE_SOURCE_NATIVE_PASS'\\n                "
                                                                       "and outcome['fresh_compile_count'] "
                                                                       '== 64 and '
                                                                       "outcome['fresh_role_count'] == "
                                                                       '24\\n                and '
                                                                       "outcome['runtime_hia_image_instances'] "
                                                                       "== 61,\\n                'complete "
                                                                       'service construction domain '
                                                                       "differs')\\n        target = "
                                                                       "Path(outcome['executable'])\\n        "
                                                                       'require(target.is_relative_to(area / '
                                                                       "'construction') and "
                                                                       'identity(read_regular(target)) == '
                                                                       "outcome['executable_pin'],\\n                "
                                                                       "'complete current service executable "
                                                                       "differs')\\n        report_path = "
                                                                       "area / 'construction' / "
                                                                       "outcome['service_report']\\n        "
                                                                       'raw = '
                                                                       'read_regular(report_path)\\n        '
                                                                       'require(identity(raw) == '
                                                                       "outcome['service_report_pin'], "
                                                                       "'current service report "
                                                                       "differs')\\n        report = "
                                                                       'json.loads(raw, '
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       "require(report['executable'] == "
                                                                       "outcome['executable_pin'], 'current "
                                                                       'service output binding '
                                                                       "differs')\\n        "
                                                                       "report['current_compiler_construction'] "
                                                                       '= outcome\\n        return target, '
                                                                       'report\\n    except '
                                                                       'BaseException:\\n        '
                                                                       "process['error'] = "
                                                                       'traceback.format_exc()\\n        '
                                                                       'raise\\n    finally:\\n        '
                                                                       "process['elapsed_ns'] = "
                                                                       'time.monotonic_ns() - '
                                                                       'started\\n        for name in '
                                                                       "('stdout', 'stderr'):\\n            "
                                                                       "path = area / ('construction.' + "
                                                                       'name)\\n            if '
                                                                       'path.exists():\\n                '
                                                                       'process[name] = '
                                                                       'identity(read_regular(path))\\n        '
                                                                       "write_json(area / 'PROCESS.json', "
                                                                       'process)\\n\\n\\nif __name__ == '
                                                                       "'__main__':\\n    parser = "
                                                                       'argparse.ArgumentParser(description=__doc__)\\n    '
                                                                       "for name in ('runtime', 'hepta', "
                                                                       "'cold', 'output'):\\n        "
                                                                       "parser.add_argument('--' + name, "
                                                                       'type=Path, required=True)\\n    '
                                                                       "parser.add_argument('--author-profile', "
                                                                       "action='store_true')\\n    "
                                                                       "parser.add_argument('--expected-hepta-commit')\\n    "
                                                                       "parser.add_argument('--expected-hepta-tree')\\n    "
                                                                       "parser.add_argument('--compiler-profile', "
                                                                       'default=PROFILE,\\n                        '
                                                                       "help='explicit named profile under "
                                                                       "Runtime native/')\\n    "
                                                                       "parser.add_argument('--external-sources', "
                                                                       "default='native/public_hia_service_external_sources.json',\\n                        "
                                                                       "help='explicit same-compiler service "
                                                                       'source manifest under Runtime '
                                                                       "native/')\\n    "
                                                                       "parser.add_argument('--g3-baseline', "
                                                                       'type=Path)\\n    '
                                                                       "parser.add_argument('--g3-generations', "
                                                                       'type=Path)\\n    args = '
                                                                       'parser.parse_args()\\n    if '
                                                                       'args.author_profile:\\n        if '
                                                                       '(args.compiler_profile != '
                                                                       'PROFILE\\n                or '
                                                                       'args.external_sources != '
                                                                       "'native/public_hia_service_external_sources.json'):\\n            "
                                                                       "parser.error('profile authoring "
                                                                       'derives a new profile from the '
                                                                       "complete cold receipt')\\n        if "
                                                                       'args.expected_hepta_commit is None '
                                                                       'or args.expected_hepta_tree is '
                                                                       'None:\\n            '
                                                                       "parser.error('profile authoring "
                                                                       'requires an explicit current Hepta '
                                                                       "commit and tree')\\n        result = "
                                                                       'author_profile(args.runtime, '
                                                                       'args.hepta, args.cold, '
                                                                       'args.output,\\n            '
                                                                       'expected_commit=args.expected_hepta_commit, '
                                                                       'expected_tree=args.expected_hepta_tree,\\n            '
                                                                       'g3_baseline=args.g3_baseline, '
                                                                       'g3_generations=args.g3_generations)\\n    '
                                                                       'else:\\n        result = '
                                                                       'construct(args.runtime, args.hepta, '
                                                                       'args.cold, '
                                                                       'args.output,\\n            '
                                                                       'compiler_profile=args.compiler_profile, '
                                                                       'external_sources=args.external_sources,\\n            '
                                                                       'g3_baseline=args.g3_baseline, '
                                                                       'g3_generations=args.g3_generations)\\n    '
                                                                       'print(json.dumps(result, '
                                                                       'sort_keys=True), flush=True)\\n",\n'
                                                                       '        "# Copyright 2026 '
                                                                       'TrillionniumFoundation; '
                                                                       'SPDX-License-Identifier: '
                                                                       'Apache-2.0\\n\\"\\"\\"Compile the '
                                                                       'complete v9 HIA service with its '
                                                                       'admitted current native '
                                                                       'compiler.\\n\\nThe public graph '
                                                                       'keeps its separate, unchanged d3e '
                                                                       'compiler contract. '
                                                                       'This\\nconstructor admits the '
                                                                       'current compiler through the '
                                                                       'original complete cold\\nreader and '
                                                                       'every physical phase '
                                                                       'archive/journal. An isolated '
                                                                       'interpreter then\\ninvokes its '
                                                                       'original native compile_stage for '
                                                                       'all 64 service images. Neither\\nan '
                                                                       'old service ELF nor a schema '
                                                                       'substitution can supply a '
                                                                       'component.\\n\\"\\"\\"\\nfrom '
                                                                       '__future__ import '
                                                                       'annotations\\n\\nimport '
                                                                       'argparse\\nimport hashlib\\nimport '
                                                                       'json\\nimport os\\nfrom pathlib '
                                                                       'import Path\\nimport re\\nimport '
                                                                       'stat\\nimport subprocess\\nimport '
                                                                       'sys\\nimport time\\nimport '
                                                                       'traceback\\nimport '
                                                                       'types\\n\\nPROFILE = '
                                                                       "'native/public_hia_service_compiler.json'\\nBUILDER "
                                                                       '= '
                                                                       "'scripts/public_hia_service_external.py'\\nSELF "
                                                                       '= '
                                                                       "'scripts/public_hia_service_compiler.py'\\nCURRENT_1419_EXTERNAL "
                                                                       '= '
                                                                       "'native/public_hia_service_current_1419_sources.json'\\nCURRENT_1419_BUILDER "
                                                                       '= '
                                                                       "'scripts/public_hia_service_external_1419.py'\\nCURRENT_1419_SOURCE "
                                                                       "= {\\n    'reviewed_source': "
                                                                       "'1419c7764ec2dbcb469ed55aa0055104289b3b2a',\\n    "
                                                                       "'reviewed_source_tree': "
                                                                       "'85021805cc3e41da710240f8bab73e0318441852',\\n    "
                                                                       "'retained_prefix': "
                                                                       "'authoring/public_hia_service_current_1419',\\n    "
                                                                       "'schema': "
                                                                       "'hepta.runtime.public-hia-service-external-sources.v2',\\n    "
                                                                       "'profile': "
                                                                       "'current-core-twelve-tool-v1',\\n}\\n\\n\\ndef "
                                                                       'require(value, reason):\\n    if not '
                                                                       'value:\\n        raise '
                                                                       'ValueError(reason)\\n\\n\\ndef '
                                                                       'unique(pairs):\\n    result = '
                                                                       '{}\\n    for name, value in '
                                                                       'pairs:\\n        require(name not in '
                                                                       "result, 'duplicate JSON key: ' + "
                                                                       'name)\\n        result[name] = '
                                                                       'value\\n    return '
                                                                       'result\\n\\n\\ndef '
                                                                       'identity(raw):\\n    return '
                                                                       "{'bytes': len(raw), 'sha256': "
                                                                       'hashlib.sha256(raw).hexdigest()}\\n\\n\\ndef '
                                                                       'read_regular(path):\\n    path = '
                                                                       'Path(path)\\n    before = '
                                                                       'path.lstat()\\n    '
                                                                       'require(path.resolve(strict=True) == '
                                                                       'path and '
                                                                       'stat.S_ISREG(before.st_mode)\\n            '
                                                                       "and before.st_nlink == 1, 'ordinary "
                                                                       "single-link input required: ' + "
                                                                       "str(path))\\n    fields = ('st_dev', "
                                                                       "'st_ino', 'st_mode', 'st_nlink', "
                                                                       "'st_size', 'st_mtime_ns', "
                                                                       "'st_ctime_ns')\\n    stamp = lambda "
                                                                       'info: tuple(getattr(info, name) for '
                                                                       'name in fields)\\n    # The checked '
                                                                       'path may be replaced before open. '
                                                                       'Pin the descriptor and\\n    # '
                                                                       'refuse a replacement FIFO without '
                                                                       'waiting for a writer.\\n    '
                                                                       'descriptor = os.open(path, '
                                                                       'os.O_RDONLY | os.O_CLOEXEC | '
                                                                       'os.O_NOFOLLOW | os.O_NONBLOCK)\\n    '
                                                                       'try:\\n        '
                                                                       'require(stamp(os.fstat(descriptor)) '
                                                                       '== stamp(before),\\n                '
                                                                       "'input changed before read: ' + "
                                                                       'str(path))\\n        remaining, '
                                                                       'chunks = before.st_size + 1, '
                                                                       '[]\\n        while '
                                                                       'remaining:\\n            chunk = '
                                                                       'os.read(descriptor, min(remaining, '
                                                                       '1024 * 1024))\\n            if not '
                                                                       'chunk:\\n                '
                                                                       'break\\n            '
                                                                       'chunks.append(chunk)\\n            '
                                                                       'remaining -= len(chunk)\\n        '
                                                                       "raw = b''.join(chunks)\\n        "
                                                                       'require(len(raw) == '
                                                                       'before.st_size\\n                and '
                                                                       'stamp(os.fstat(descriptor)) == '
                                                                       'stamp(before)\\n                and '
                                                                       'stamp(path.lstat()) == '
                                                                       'stamp(before),\\n                '
                                                                       "'input changed during read: ' + "
                                                                       'str(path))\\n        return '
                                                                       'raw\\n    finally:\\n        '
                                                                       'os.close(descriptor)\\n\\n\\ndef '
                                                                       'read_source_member(root, row, '
                                                                       'kind_reason, source_reason):\\n    '
                                                                       'metadata, raw_name = '
                                                                       "row.split(b'\\\\t', 1)\\n    mode, "
                                                                       'kind, blob = metadata.split()\\n    '
                                                                       "require(kind == b'blob' and mode in "
                                                                       "(b'100644', b'100755'), "
                                                                       'kind_reason)\\n    name = '
                                                                       "raw_name.decode('utf-8')\\n    raw = "
                                                                       'read_regular(root / name)\\n    '
                                                                       "require(hashlib.sha1(b'blob ' + "
                                                                       "str(len(raw)).encode() + b'\\\\0' + "
                                                                       'raw).hexdigest() == '
                                                                       'blob.decode()\\n            and '
                                                                       'bool((root / name).stat().st_mode & '
                                                                       '0o111) == (mode == '
                                                                       "b'100755'),\\n            "
                                                                       'source_reason + name)\\n    return '
                                                                       "name, {**identity(raw), 'mode': "
                                                                       "mode.decode(), 'git_blob': "
                                                                       'blob.decode()}\\n\\n\\ndef '
                                                                       'source_reader_binding():\\n    '
                                                                       'return tuple((name, globals()[name], '
                                                                       'globals()[name].__code__)\\n                 '
                                                                       "for name in ('read_source_member', "
                                                                       "'read_regular', 'require', "
                                                                       "'identity'))\\n\\n\\ndef "
                                                                       'write_json(path, value):\\n    with '
                                                                       "path.open('x') as stream:\\n        "
                                                                       'json.dump(value, stream, '
                                                                       'sort_keys=True, indent=2, '
                                                                       'allow_nan=False)\\n        '
                                                                       "stream.write('\\\\n')\\n\\n\\ndef "
                                                                       'load_module(name, path):\\n    raw = '
                                                                       'read_regular(path)\\n    module = '
                                                                       'types.ModuleType(name)\\n    '
                                                                       'module.__file__ = str(path)\\n    '
                                                                       "exec(compile(raw, str(path), 'exec', "
                                                                       'dont_inherit=True), '
                                                                       'module.__dict__)\\n    return '
                                                                       'module\\n\\n\\nclass '
                                                                       'SourceBoundCompilerModules:\\n    '
                                                                       '\\"\\"\\"Execute admitted compiler '
                                                                       'modules directly from their bound '
                                                                       'source bytes.\\"\\"\\"\\n\\n    def '
                                                                       '__init__(self, root, '
                                                                       'sources):\\n        self.root, '
                                                                       'self.sources = root, '
                                                                       'sources\\n        self.module_paths, '
                                                                       'self.executed = {}, {}\\n\\n    '
                                                                       '@staticmethod\\n    def '
                                                                       'owns(name):\\n        return name in '
                                                                       "('hepta', 'tools') or "
                                                                       "name.startswith(('hepta.', "
                                                                       "'tools.'))\\n\\n    def "
                                                                       'find_spec(self, fullname, path=None, '
                                                                       'target=None):\\n        if not '
                                                                       'self.owns(fullname):\\n            '
                                                                       'return None\\n        from '
                                                                       'importlib.util import '
                                                                       'spec_from_loader\\n        relative '
                                                                       "= fullname.replace('.', "
                                                                       "'/')\\n        package = relative + "
                                                                       "'/__init__.py'\\n        if package "
                                                                       'in self.sources:\\n            '
                                                                       'relative, is_package = package, '
                                                                       "True\\n        elif relative + '.py' "
                                                                       'in self.sources:\\n            '
                                                                       'relative, is_package = relative + '
                                                                       "'.py', False\\n        elif fullname "
                                                                       "== 'tools':\\n            spec = "
                                                                       'spec_from_loader(fullname, '
                                                                       'loader=None, '
                                                                       'is_package=True)\\n            '
                                                                       'spec.submodule_search_locations = '
                                                                       '[str(self.root / '
                                                                       "'tools')]\\n            return "
                                                                       'spec\\n        else:\\n            '
                                                                       "raise ModuleNotFoundError('unbound "
                                                                       "current compiler import: ' + "
                                                                       'fullname)\\n        require(target '
                                                                       "is None, 'current compiler module "
                                                                       "reload is not admitted')\\n        "
                                                                       'self.module_paths[fullname] = '
                                                                       'relative\\n        return '
                                                                       'spec_from_loader(fullname, self, '
                                                                       'origin=str(self.root / '
                                                                       'relative),\\n                                '
                                                                       'is_package=is_package)\\n\\n    def '
                                                                       'create_module(self, spec):\\n        '
                                                                       'return None\\n\\n    def '
                                                                       'exec_module(self, module):\\n        '
                                                                       'relative = '
                                                                       'self.module_paths[module.__name__]\\n        '
                                                                       'path = self.root / '
                                                                       'relative\\n        raw = '
                                                                       'read_regular(path)\\n        '
                                                                       'require(identity(raw) == {key: '
                                                                       'self.sources[relative][key]\\n                                  '
                                                                       "for key in ('bytes', "
                                                                       "'sha256')},\\n                "
                                                                       "'compiler module changed before "
                                                                       "source execution: ' + "
                                                                       'relative)\\n        module.__file__ '
                                                                       '= str(path)\\n        '
                                                                       'self.executed[module.__name__] = '
                                                                       '(relative, module)\\n        '
                                                                       "exec(compile(raw, str(path), 'exec', "
                                                                       'dont_inherit=True), '
                                                                       'module.__dict__)\\n\\n    def '
                                                                       'install(self):\\n        require(not '
                                                                       'any(self.owns(name) for name in '
                                                                       'sys.modules),\\n                '
                                                                       "'current compiler package was loaded "
                                                                       "before source admission')\\n        "
                                                                       'sys.meta_path.insert(0, '
                                                                       'self)\\n\\n\\ndef '
                                                                       'selected_profile_path(runtime, '
                                                                       'name):\\n    \\"\\"\\"Select one '
                                                                       'explicit named profile inside the '
                                                                       'Runtime source tree.\\"\\"\\"\\n    '
                                                                       'require(type(name) is '
                                                                       'str\\n            and '
                                                                       "re.fullmatch(r'native/[a-z][a-z0-9_]{0,127}\\\\.json', "
                                                                       'name) is not None,\\n            '
                                                                       "'compiler profile must be a named "
                                                                       "native source file')\\n    return "
                                                                       'Path(runtime) / name\\n\\n\\ndef '
                                                                       'selected_service_builder(runtime, '
                                                                       'external_sources):\\n    '
                                                                       '\\"\\"\\"Select the separately named '
                                                                       '1419 domain before any native '
                                                                       'construction.\\"\\"\\"\\n    '
                                                                       'selected_profile_path(runtime, '
                                                                       'external_sources)\\n    if '
                                                                       'external_sources != '
                                                                       'CURRENT_1419_EXTERNAL:\\n        '
                                                                       'return BUILDER\\n    path = '
                                                                       'selected_profile_path(runtime, '
                                                                       'external_sources)\\n    raw = '
                                                                       'read_regular(path)\\n    manifest = '
                                                                       'json.loads(raw, '
                                                                       'object_pairs_hook=unique)\\n    '
                                                                       'require(type(manifest) is '
                                                                       'dict\\n            and '
                                                                       'all(manifest.get(key) == value for '
                                                                       'key, value in '
                                                                       'CURRENT_1419_SOURCE.items()),\\n            '
                                                                       "'explicit 1419 service source domain "
                                                                       "differs')\\n    "
                                                                       'require(read_regular(path) == raw, '
                                                                       "'selected service source changed "
                                                                       "during selection')\\n    return "
                                                                       'CURRENT_1419_BUILDER\\n\\n\\nclass '
                                                                       'CurrentServiceCompiler:\\n    '
                                                                       '\\"\\"\\"A source-bound cold '
                                                                       'compiler adapter, separate from '
                                                                       'legacy '
                                                                       'NativeBuild.\\"\\"\\"\\n\\n    def '
                                                                       '__init__(self, runtime, source, '
                                                                       'cold, area, *, '
                                                                       'compiler_profile=PROFILE):\\n        '
                                                                       'self.runtime = '
                                                                       'Path(runtime).absolute()\\n        '
                                                                       'self.hepta = '
                                                                       'Path(source).absolute()\\n        '
                                                                       'self.cold = '
                                                                       'Path(cold).absolute()\\n        '
                                                                       'self.area = '
                                                                       'Path(area).absolute()\\n        '
                                                                       'self.root = self.area / '
                                                                       "'modules-build'\\n        "
                                                                       'require(self.runtime.resolve(strict=True) '
                                                                       '== self.runtime\\n                '
                                                                       'and self.hepta.resolve(strict=True) '
                                                                       '== self.hepta,\\n                '
                                                                       "'canonical runtime and compiler "
                                                                       'source directories '
                                                                       "required')\\n        "
                                                                       'self.profile_path = '
                                                                       'selected_profile_path(self.runtime, '
                                                                       'compiler_profile)\\n        '
                                                                       'self.profile_raw = '
                                                                       'read_regular(self.profile_path)\\n        '
                                                                       'self.profile = '
                                                                       'json.loads(self.profile_raw, '
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       "require(self.profile['schema'] == "
                                                                       "'hepta.runtime.public-hia-service-compiler.v1'\\n                "
                                                                       "and self.profile['compile_entry'] == "
                                                                       "'tools.qualify_hia_selfhost.compile_stage'\\n                "
                                                                       'and [self.profile[k] for k in '
                                                                       "('source_capacity', "
                                                                       "'output_capacity', "
                                                                       "'workspace_capacity')]\\n                    "
                                                                       '== [1 << 20] * 3,\\n                '
                                                                       "'current compiler source or original "
                                                                       "capacity profile differs')\\n        "
                                                                       'self.source_identity = '
                                                                       'self.git_identity()\\n        '
                                                                       'self.sources = '
                                                                       'self.read_source_tree()\\n        '
                                                                       'self.source_loader = '
                                                                       'SourceBoundCompilerModules(self.hepta, '
                                                                       'self.sources)\\n        '
                                                                       'self.source_loader.install()\\n        '
                                                                       'sys.dont_write_bytecode = '
                                                                       'True\\n        from '
                                                                       'tools.hia_cold_compiler import '
                                                                       'read_cold_build_inputs\\n        '
                                                                       'from tools.hia_native_cold_chain '
                                                                       'import '
                                                                       'retained_evidence_pin\\n        from '
                                                                       'tools.qualify_hia_selfhost import '
                                                                       'compile_stage\\n        from '
                                                                       'hepta.hia_agent_assembly import '
                                                                       'assemble_program\\n        '
                                                                       'self.compile_stage = '
                                                                       'compile_stage\\n        '
                                                                       'self.assemble_program = '
                                                                       'assemble_program\\n        '
                                                                       'self.inputs = '
                                                                       'read_cold_build_inputs(self.cold)\\n        '
                                                                       'limits = '
                                                                       "self.profile['native_cold']\\n        "
                                                                       'require(self.inputs.native and '
                                                                       'self.inputs.source_head == '
                                                                       "self.profile['source_commit']\\n                "
                                                                       'and len(self.inputs.sources) == '
                                                                       "limits['source_count'],\\n                "
                                                                       "'complete original native cold "
                                                                       "source admission differs')\\n        "
                                                                       'contract = '
                                                                       'json.loads(read_regular(self.hepta / '
                                                                       "'docs/HIA_SELFHOST_CORE_SUPPORT.json'),\\n                              "
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       'cold_contract = '
                                                                       "contract['native_cold_qualification']\\n        "
                                                                       'report = '
                                                                       'self.inputs.report\\n        '
                                                                       'require(all(cold_contract[key] == '
                                                                       'report[key] == '
                                                                       'limits[key]\\n                    '
                                                                       'for key in '
                                                                       "('qualification_wall_limit_seconds', "
                                                                       "'cleanup_wall_limit_seconds')),\\n                "
                                                                       "'original cold deadline or cleanup "
                                                                       "bound differs')\\n        catalog = "
                                                                       "{row['id']: row for row in "
                                                                       "cold_contract['phase_plan_catalog']}\\n        "
                                                                       'require(len(catalog) == '
                                                                       "len(report['phases']) == "
                                                                       "limits['phase_count']\\n                "
                                                                       "and sum(row['node_count'] for row in "
                                                                       "report['phases']) == "
                                                                       "limits['node_count'],\\n                "
                                                                       "'complete original cold phase or "
                                                                       "node domain differs')\\n        "
                                                                       'location = '
                                                                       'self.inputs.compiler.parent.parent.parent\\n        '
                                                                       'phases, seen = [], set()\\n        '
                                                                       'for row in '
                                                                       "report['phases']:\\n            name "
                                                                       "= row['id']\\n            "
                                                                       'require(name in catalog and name not '
                                                                       "in seen, 'duplicate or unknown cold "
                                                                       "phase')\\n            "
                                                                       'seen.add(name)\\n            '
                                                                       'require(all(row[key] == '
                                                                       'catalog[name][key]\\n                        '
                                                                       "for key in ('kind', 'family', "
                                                                       "'label', 'plan_sha256', "
                                                                       "'node_count'))\\n                    "
                                                                       "and row['returncode'] == 0 and "
                                                                       "row['nodes_retained'] == "
                                                                       "row['node_count']\\n                    "
                                                                       "and row['sealed'] is True and "
                                                                       "row['cleanup_complete'] is "
                                                                       'True,\\n                    '
                                                                       "'original complete cold phase "
                                                                       "admission differs: ' + "
                                                                       'name)\\n            archive = '
                                                                       "location / 'qualification' / (name + "
                                                                       "'.hiaqar')\\n            journal = "
                                                                       "location / 'qualification' / name / "
                                                                       "'evidence.hiaqj'\\n            "
                                                                       'archive_pin, journal_pin = '
                                                                       'retained_evidence_pin(archive), '
                                                                       'retained_evidence_pin(journal)\\n            '
                                                                       "require(archive_pin['sha256'] == "
                                                                       "row['archive_sha256']\\n                    "
                                                                       "and journal_pin['sha256'] == "
                                                                       "row['journal_sha256'],\\n                    "
                                                                       "'complete physical cold archive or "
                                                                       "journal differs: ' + "
                                                                       'name)\\n            '
                                                                       "phases.append({'id': name, "
                                                                       "'archive': {'path': str(archive), "
                                                                       '**archive_pin},\\n                           '
                                                                       "'journal': {'path': str(journal), "
                                                                       '**journal_pin}})\\n        '
                                                                       'require(seen == set(catalog), '
                                                                       "'complete cold phase coverage "
                                                                       "differs')\\n        self.compiler = "
                                                                       'self.inputs.compiler\\n        '
                                                                       'self.compiler_sha256 = '
                                                                       "self.profile['compiler']['sha256']\\n        "
                                                                       'require(identity(read_regular(self.compiler)) '
                                                                       '== '
                                                                       "self.profile['compiler'],\\n                "
                                                                       "'current cold compiler image "
                                                                       "differs')\\n        "
                                                                       'self.inputs.unchanged()\\n        '
                                                                       "self.authority = {'schema': "
                                                                       "'hepta.runtime.current-service-compiler-admission.v1',\\n            "
                                                                       "'source_identity': "
                                                                       'self.source_identity, '
                                                                       "'source_inputs': "
                                                                       'self.sources,\\n            '
                                                                       "'profile': "
                                                                       'identity(self.profile_raw), '
                                                                       "'cold_receipt': "
                                                                       'identity(read_regular(self.cold)),\\n            '
                                                                       "'compiler': "
                                                                       "self.profile['compiler'], "
                                                                       "'original_complete_admission_executed': "
                                                                       'True,\\n            '
                                                                       "'original_physical_phase_readback': "
                                                                       "phases, 'cold_limits': "
                                                                       'limits,\\n            '
                                                                       "'loaded_compiler_sources': "
                                                                       'self.loaded_sources(),\\n            '
                                                                       "'source_bytes_executed_directly': "
                                                                       'True,\\n            '
                                                                       "'legacy_runtime_compiler_changed': "
                                                                       'False, '
                                                                       "'whole_public_runtime_qualified': "
                                                                       'False}\\n        '
                                                                       'write_json(self.area / '
                                                                       "'COMPILER_ADMISSION.json', "
                                                                       'self.authority)\\n        '
                                                                       "self.identity = {'commit': "
                                                                       "self.profile['source_commit'], "
                                                                       "'tree': "
                                                                       "self.profile['source_tree'],\\n            "
                                                                       "'admission': "
                                                                       'identity(read_regular(self.area / '
                                                                       "'COMPILER_ADMISSION.json')),\\n            "
                                                                       "'native_cold_source_count': "
                                                                       "limits['source_count']}\\n        "
                                                                       'self.root.mkdir(mode=0o700)\\n\\n    '
                                                                       'def git(self, *arguments):\\n        '
                                                                       'return '
                                                                       "subprocess.check_output(['/usr/bin/git', "
                                                                       "'--no-replace-objects', '-C', "
                                                                       'str(self.hepta),\\n            '
                                                                       '*arguments], env=dict(os.environ, '
                                                                       "GIT_NO_LAZY_FETCH='1', "
                                                                       "GIT_OPTIONAL_LOCKS='0'), "
                                                                       'timeout=30)\\n\\n    def '
                                                                       'git_identity(self):\\n        result '
                                                                       "= {'commit': self.git('rev-parse', "
                                                                       "'HEAD').strip().decode(),\\n                  "
                                                                       "'tree': self.git('rev-parse', "
                                                                       "'HEAD^{tree}').strip().decode(),\\n                  "
                                                                       "'tracked_status': self.git('status', "
                                                                       "'--porcelain=v1', "
                                                                       "'--untracked-files=no').strip().decode()}\\n        "
                                                                       "require(result == {'commit': "
                                                                       "self.profile['source_commit'], "
                                                                       "'tree': "
                                                                       "self.profile['source_tree'],\\n                           "
                                                                       "'tracked_status': ''}, 'current "
                                                                       'compiler checkout identity '
                                                                       "differs')\\n        return "
                                                                       'result\\n\\n    def '
                                                                       'read_source_tree(self):\\n        '
                                                                       'contract_path = '
                                                                       "'docs/HIA_SELFHOST_CORE_SUPPORT.json'\\n        "
                                                                       'contract = '
                                                                       'json.loads(read_regular(self.hepta / '
                                                                       'contract_path), '
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       'closure = '
                                                                       "contract['source_identity']['files']\\n        "
                                                                       'require(isinstance(closure, dict) '
                                                                       'and all(isinstance(name, '
                                                                       'str)\\n                and not '
                                                                       "Path(name).is_absolute() and '..' "
                                                                       'not in Path(name).parts for name in '
                                                                       "closure),\\n                'invalid "
                                                                       'complete compiler source '
                                                                       "closure')\\n        tree = "
                                                                       "self.git('ls-tree', '-rz', 'HEAD', "
                                                                       "'--', 'hepta', 'tools', "
                                                                       "'examples/hia_bootstrap',\\n                        "
                                                                       'contract_path, '
                                                                       "'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',\\n                        "
                                                                       "*(':(literal)' + name for name in "
                                                                       'closure))\\n        result = '
                                                                       '{}\\n        for name, member in '
                                                                       'self.read_source_rows(tree, '
                                                                       "'compiler source tree kind "
                                                                       "differs',\\n                "
                                                                       "'compiler physical source or mode "
                                                                       "differs from Git: '):\\n            "
                                                                       'result[name] = member\\n        '
                                                                       'require(result and '
                                                                       'all(result.get(name, '
                                                                       "{}).get('sha256') == "
                                                                       'expected\\n                               '
                                                                       'for name, expected in '
                                                                       'closure.items()),\\n                '
                                                                       "'complete current compiler contract "
                                                                       "source closure differs')\\n        "
                                                                       'return result\\n\\n    def '
                                                                       'read_source_rows(self, tree, '
                                                                       'kind_reason, '
                                                                       'source_reason):\\n        rows = '
                                                                       'tuple(row for row in '
                                                                       "tree.split(b'\\\\0') if "
                                                                       'row)\\n        if hasattr(self, '
                                                                       "'_source_read_pool'):\\n            "
                                                                       'require(self._source_read_pool is '
                                                                       'self._source_read_pool_bound,\\n                    '
                                                                       "'compiler source read owner "
                                                                       "changed')\\n            return "
                                                                       'self._source_read_pool.read_sources(self.hepta, '
                                                                       'rows, kind_reason, '
                                                                       'source_reason)\\n        return '
                                                                       'tuple(read_source_member(self.hepta, '
                                                                       'row, kind_reason, source_reason) for '
                                                                       'row in rows)\\n\\n    def '
                                                                       'loaded_sources(self):\\n        '
                                                                       'result = {}\\n        for name, '
                                                                       'module in '
                                                                       'sorted(sys.modules.items()):\\n            '
                                                                       "if name == 'hepta' or "
                                                                       "name.startswith('hepta.') or name == "
                                                                       "'tools' or "
                                                                       "name.startswith('tools.'):\\n                "
                                                                       'filename = getattr(module, '
                                                                       "'__file__', None)\\n                "
                                                                       'if not '
                                                                       'filename:\\n                    '
                                                                       'continue\\n                path = '
                                                                       'Path(filename).resolve(strict=True)\\n                '
                                                                       'require(path.is_relative_to(self.hepta), '
                                                                       "'loaded compiler module escaped its "
                                                                       "source root')\\n                "
                                                                       'relative = '
                                                                       'str(path.relative_to(self.hepta))\\n                '
                                                                       'require(self.source_loader.executed.get(name) '
                                                                       '== (relative, '
                                                                       'module),\\n                        '
                                                                       "'compiler package did not execute "
                                                                       'its admitted source '
                                                                       "bytes')\\n                raw = "
                                                                       'read_regular(path)\\n                '
                                                                       'require(relative in self.sources and '
                                                                       'identity(raw) '
                                                                       '==\\n                        {key: '
                                                                       'self.sources[relative][key] for key '
                                                                       "in ('bytes', "
                                                                       "'sha256')},\\n                        "
                                                                       "'loaded compiler module differs from "
                                                                       'complete admitted '
                                                                       "source')\\n                "
                                                                       'result[relative] = '
                                                                       'self.sources[relative]\\n        '
                                                                       'return result\\n\\n    def '
                                                                       'bootstrap(self):\\n        '
                                                                       'require(identity(read_regular(self.compiler)) '
                                                                       '== '
                                                                       "self.profile['compiler'],\\n                "
                                                                       "'admitted compiler "
                                                                       "changed')\\n        return "
                                                                       'self.compiler\\n\\n    def '
                                                                       '_recheck(self):\\n        '
                                                                       'self.inputs.unchanged()\\n        '
                                                                       'require(self.git_identity() == '
                                                                       'self.source_identity and '
                                                                       'self.read_source_tree() == '
                                                                       'self.sources\\n                and '
                                                                       'read_regular(self.profile_path) == '
                                                                       'self.profile_raw,\\n                '
                                                                       "'complete current compiler source "
                                                                       'changed during '
                                                                       "construction')\\n        "
                                                                       'self.bootstrap()\\n        '
                                                                       'self.loaded_sources()\\n\\n    def '
                                                                       'compile(self, name, source_path, '
                                                                       'standalone=None, '
                                                                       "buffer_profile='history.v1'):\\n        "
                                                                       'require(type(name) is str and '
                                                                       "re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,63}', "
                                                                       'name)\\n                and '
                                                                       'standalone is None and '
                                                                       'buffer_profile == '
                                                                       "'history.v1',\\n                "
                                                                       "'unsupported current service "
                                                                       "compiler invocation')\\n        path "
                                                                       '= '
                                                                       'Path(source_path).resolve(strict=True)\\n        '
                                                                       'source = '
                                                                       'read_regular(path)\\n        '
                                                                       "require(path.suffix == '.hepta' and "
                                                                       '0 < len(source) <= '
                                                                       "self.profile['source_capacity'],\\n                "
                                                                       "'source exceeds original native "
                                                                       "compiler capacity')\\n        "
                                                                       'document = '
                                                                       'self.assemble_program(source).as_dict()\\n        '
                                                                       'entry = '
                                                                       "document['functions'][0]\\n        "
                                                                       "require([p['type'] for p in "
                                                                       "entry['params']] == ['readbuf', "
                                                                       "'mutbuf', "
                                                                       "'mutbuf']\\n                and "
                                                                       "entry['returns'] == ['u32'] and not "
                                                                       "document.get('exports'),\\n                "
                                                                       "'complete service component entry "
                                                                       "ABI differs')\\n        folder = "
                                                                       'self.root / name\\n        '
                                                                       'folder.mkdir(mode=0o700)\\n        '
                                                                       '(folder / (name + '
                                                                       "'.hepta')).write_bytes(source)\\n        "
                                                                       'compiler_raw = '
                                                                       'read_regular(self.bootstrap())\\n        '
                                                                       'image, receipt = '
                                                                       "self.compile_stage(folder, 'module', "
                                                                       'self.compiler, source)\\n        raw '
                                                                       '= read_regular(image)\\n        '
                                                                       'require(0 < len(raw) <= '
                                                                       "self.profile['output_capacity'] and "
                                                                       'not '
                                                                       "raw.startswith(b'\\\\x7fELF')\\n                "
                                                                       'and read_regular(path) == source and '
                                                                       'read_regular(self.compiler) == '
                                                                       'compiler_raw,\\n                '
                                                                       "'complete native compiler result or "
                                                                       "input custody differs')\\n        "
                                                                       "manifest = {'schema': "
                                                                       "'hepta.runtime.native-module.v1', "
                                                                       "'name': name,\\n            'abi': "
                                                                       "'hepta.runtime.borrowed-bytes.linux-x86_64.v1', "
                                                                       "'target': "
                                                                       "'linux-x86_64',\\n            "
                                                                       "'compiler_commit': "
                                                                       "self.profile['source_commit'], "
                                                                       "'compiler_sha256': "
                                                                       'self.compiler_sha256,\\n            '
                                                                       "'source': name + '.hepta', "
                                                                       "'source_sha256': "
                                                                       "identity(source)['sha256'],\\n            "
                                                                       "'image': image.name, 'image_sha256': "
                                                                       "identity(raw)['sha256'],\\n            "
                                                                       "'input_capacity': 128 << 20, "
                                                                       "'output_capacity': 128 << 20, "
                                                                       "'workspace_capacity': 256 << "
                                                                       "20,\\n            'buffer_profile': "
                                                                       "'history.v1', 'qualification': "
                                                                       "'original_native_cold_admission', "
                                                                       "'standalone': None}\\n        "
                                                                       "write_json(folder / 'build.json', "
                                                                       "{'compile_receipt': "
                                                                       'receipt,\\n                   '
                                                                       "'compiler_dependency': "
                                                                       'self.identity, '
                                                                       "'whole_runtime_replaced': "
                                                                       'False})\\n        write_json(folder '
                                                                       "/ 'manifest.json', "
                                                                       'manifest)\\n        return folder / '
                                                                       "'manifest.json'\\n\\n\\ndef "
                                                                       'current_g3_module(runtime):\\n    '
                                                                       '\\"\\"\\"Load the explicit service '
                                                                       'adapter without changing the legacy '
                                                                       'constructor.\\"\\"\\"\\n    return '
                                                                       "load_module('hia_complete_current_service_g3', "
                                                                       'Path(runtime).absolute() / '
                                                                       "'scripts/public_hia_service_g3.py')\\n\\n\\ndef "
                                                                       'compiler_api():\\n    return '
                                                                       'types.SimpleNamespace(CurrentServiceCompiler=CurrentServiceCompiler,\\n        '
                                                                       'SourceBoundCompilerModules=SourceBoundCompilerModules, '
                                                                       'PROFILE=PROFILE,\\n        '
                                                                       'selected_profile_path=selected_profile_path, '
                                                                       'read_regular=read_regular, '
                                                                       'write_json=write_json,\\n        '
                                                                       'read_source_member=read_source_member, '
                                                                       'source_reader_binding=source_reader_binding)\\n\\n\\ndef '
                                                                       'author_profile(runtime, source, '
                                                                       'cold, output, *, expected_commit, '
                                                                       'expected_tree,\\n                   '
                                                                       'g3_baseline=None, '
                                                                       'g3_generations=None):\\n    '
                                                                       '\\"\\"\\"Derive the service profile '
                                                                       'only after the complete original '
                                                                       'cold gate.\\"\\"\\"\\n    '
                                                                       'require((g3_baseline is None) == '
                                                                       "(g3_generations is None), 'both "
                                                                       'complete G3 lineage directories are '
                                                                       "required')\\n    if g3_baseline is "
                                                                       'not None:\\n        return '
                                                                       'current_g3_module(runtime).author_profile(compiler_api(), '
                                                                       'runtime, source, cold, '
                                                                       'output,\\n            '
                                                                       'expected_commit=expected_commit, '
                                                                       'expected_tree=expected_tree,\\n            '
                                                                       'g3_baseline=g3_baseline, '
                                                                       'g3_generations=g3_generations)\\n    '
                                                                       'runtime, source, cold, output = '
                                                                       '(Path(value).absolute()\\n                                    '
                                                                       'for value in (runtime, source, cold, '
                                                                       'output))\\n    '
                                                                       'require(source.resolve(strict=True) '
                                                                       '== source\\n            and '
                                                                       'runtime.resolve(strict=True) == '
                                                                       'runtime\\n            and '
                                                                       'output.parent.resolve(strict=True) '
                                                                       '== output.parent\\n            and '
                                                                       "not output.exists(), 'fresh "
                                                                       'canonical profile authoring inputs '
                                                                       "required')\\n    require(not "
                                                                       'output.is_relative_to(runtime) and '
                                                                       'not '
                                                                       'output.is_relative_to(source),\\n            '
                                                                       "'profile authoring output must be "
                                                                       "outside both source trees')\\n    "
                                                                       "require(re.fullmatch(r'[0-9a-f]{40}', "
                                                                       'expected_commit) is not '
                                                                       'None\\n            and '
                                                                       "re.fullmatch(r'[0-9a-f]{40}', "
                                                                       'expected_tree) is not '
                                                                       "None,\\n            'profile author "
                                                                       'requires an explicitly locked source '
                                                                       "commit/tree')\\n    "
                                                                       'output.mkdir(mode=0o700)\\n    '
                                                                       'author_path = runtime / SELF\\n    '
                                                                       'author_raw = '
                                                                       'read_regular(author_path)\\n    '
                                                                       'cold_raw = read_regular(cold)\\n    '
                                                                       'index_path = '
                                                                       "cold.with_suffix('.generations.json')\\n    "
                                                                       'index_raw = '
                                                                       'read_regular(index_path)\\n    '
                                                                       'contract_path = source / '
                                                                       "'docs/HIA_SELFHOST_CORE_SUPPORT.json'\\n    "
                                                                       'contract_raw = '
                                                                       'read_regular(contract_path)\\n    '
                                                                       'contract = json.loads(contract_raw, '
                                                                       'object_pairs_hook=unique)\\n    '
                                                                       'expected_sources = '
                                                                       "dict(contract['source_identity']['files'])\\n    "
                                                                       "require('docs/HIA_SELFHOST_CORE_SUPPORT.json' "
                                                                       'not in '
                                                                       "expected_sources,\\n            'the "
                                                                       'source contract cannot contain its '
                                                                       "own recursive digest')\\n    "
                                                                       "expected_sources['docs/HIA_SELFHOST_CORE_SUPPORT.json'] "
                                                                       '= '
                                                                       "identity(contract_raw)['sha256']\\n    "
                                                                       'index = json.loads(index_raw, '
                                                                       'object_pairs_hook=unique)\\n    '
                                                                       "outcome = {'schema': "
                                                                       "'hepta.runtime.current-service-compiler-profile-author.v1',\\n        "
                                                                       "'status': 'INCOMPLETE', "
                                                                       "'profile_author': "
                                                                       'identity(author_raw),\\n        '
                                                                       "'cold_receipt': identity(cold_raw), "
                                                                       "'generation_index': "
                                                                       'identity(index_raw),\\n        '
                                                                       "'source_contract': "
                                                                       'identity(contract_raw),\\n        '
                                                                       "'whole_public_runtime_qualified': "
                                                                       "False, 'production_activated': "
                                                                       'False}\\n    try:\\n        '
                                                                       "require(index.get('schema') == "
                                                                       "'hepta.hia.native-cold-generation-index.v1'\\n                "
                                                                       "and index.get('source_head') == "
                                                                       'expected_commit\\n                '
                                                                       "and len(index.get('generations', "
                                                                       '[])) == 3,\\n                '
                                                                       "'original native generation location "
                                                                       'index required for profile '
                                                                       "authoring')\\n        # This "
                                                                       'candidate grants no admission. The '
                                                                       'original reader below must\\n        '
                                                                       '# validate all generations, all '
                                                                       'sources, every phase and both '
                                                                       'journals.\\n        image = '
                                                                       "Path(index['generations'][-1]['produced_image'])\\n        "
                                                                       'require(image.is_absolute(), '
                                                                       "'original cold compiler path must be "
                                                                       "absolute')\\n        native = "
                                                                       "contract['native_cold_qualification']\\n        "
                                                                       'catalog = '
                                                                       "native['phase_plan_catalog']\\n        "
                                                                       'require(type(catalog) is list and '
                                                                       "catalog, 'complete original cold "
                                                                       "phase catalog required')\\n        "
                                                                       "profile = {'schema': "
                                                                       "'hepta.runtime.public-hia-service-compiler.v1',\\n            "
                                                                       "'source_commit': expected_commit, "
                                                                       "'source_tree': "
                                                                       'expected_tree,\\n            '
                                                                       "'compiler': "
                                                                       'identity(read_regular(image)),\\n            '
                                                                       "'native_cold': {\\n                "
                                                                       "'source_count': "
                                                                       'len(expected_sources),\\n                '
                                                                       "'phase_count': "
                                                                       'len(catalog),\\n                '
                                                                       "'node_count': sum(row['node_count'] "
                                                                       'for row in '
                                                                       'catalog),\\n                '
                                                                       "'qualification_wall_limit_seconds': "
                                                                       "native['qualification_wall_limit_seconds'],\\n                "
                                                                       "'cleanup_wall_limit_seconds': "
                                                                       "native['cleanup_wall_limit_seconds']},\\n            "
                                                                       "'compile_entry': "
                                                                       "'tools.qualify_hia_selfhost.compile_stage',\\n            "
                                                                       "'source_capacity': 1 << 20, "
                                                                       "'output_capacity': 1 << "
                                                                       '20,\\n            '
                                                                       "'workspace_capacity': 1 << 20, "
                                                                       "'legacy_runtime_compiler_changed': "
                                                                       'False,\\n            '
                                                                       "'service_runtime_python_required': "
                                                                       'False}\\n        private = output / '
                                                                       "'candidate-runtime'\\n        "
                                                                       '(private / '
                                                                       "'native').mkdir(mode=0o700, "
                                                                       'parents=True)\\n        '
                                                                       'write_json(private / PROFILE, '
                                                                       'profile)\\n        area = output / '
                                                                       "'complete-cold-admission'\\n        "
                                                                       'area.mkdir(mode=0o700)\\n        '
                                                                       'admitted = '
                                                                       'CurrentServiceCompiler(private, '
                                                                       'source, cold, area)\\n        '
                                                                       'admitted._recheck()\\n        '
                                                                       'require(admitted.inputs.sources == '
                                                                       'expected_sources,\\n                '
                                                                       "'complete native exported source map "
                                                                       'differs from contract plus contract '
                                                                       "document')\\n        "
                                                                       'require(read_regular(author_path) == '
                                                                       'author_raw and read_regular(cold) == '
                                                                       'cold_raw\\n                and '
                                                                       'read_regular(index_path) == '
                                                                       'index_raw and '
                                                                       'read_regular(contract_path) == '
                                                                       'contract_raw,\\n                '
                                                                       "'profile authoring inputs changed "
                                                                       'during complete cold '
                                                                       "admission')\\n        target = "
                                                                       'output / '
                                                                       "'public_hia_service_compiler.json'\\n        "
                                                                       'write_json(target, '
                                                                       'profile)\\n        '
                                                                       "outcome.update(status='COMPLETE_ORIGINAL_COLD_PROFILE_ADMITTED',\\n            "
                                                                       'source_identity=admitted.source_identity, '
                                                                       'profile=identity(read_regular(target)),\\n            '
                                                                       'profile_path=str(target), '
                                                                       "compiler=profile['compiler'],\\n            "
                                                                       "native_cold=profile['native_cold'],\\n            "
                                                                       'complete_original_cold_admission_executed=True,\\n            '
                                                                       "complete_physical_phase_readback=admitted.authority['original_physical_phase_readback'],\\n            "
                                                                       'admission=identity(read_regular(area '
                                                                       '/ '
                                                                       "'COMPILER_ADMISSION.json')),\\n            "
                                                                       'source_bytes_executed_directly=True)\\n        '
                                                                       'return outcome\\n    except '
                                                                       'BaseException:\\n        '
                                                                       "outcome['error'] = "
                                                                       'traceback.format_exc()\\n        '
                                                                       'raise\\n    finally:\\n        '
                                                                       'write_json(output / '
                                                                       "'PROFILE_AUTHOR.json', "
                                                                       'outcome)\\n\\n\\ndef '
                                                                       'construct(runtime, source, cold, '
                                                                       'output, *, '
                                                                       'compiler_profile=PROFILE,\\n              '
                                                                       "external_sources='native/public_hia_service_external_sources.json',\\n              "
                                                                       'g3_baseline=None, '
                                                                       'g3_generations=None):\\n    output = '
                                                                       'Path(output).absolute()\\n    '
                                                                       'require(output.parent.resolve(strict=True) '
                                                                       '== output.parent and not '
                                                                       'output.exists(),\\n            '
                                                                       "'fresh canonical current compiler "
                                                                       'construction directory '
                                                                       "required')\\n    "
                                                                       'output.mkdir(mode=0o700)\\n    '
                                                                       'started = time.monotonic_ns()\\n    '
                                                                       "outcome = {'schema': "
                                                                       "'hepta.runtime.current-service-construction.v1', "
                                                                       "'status': "
                                                                       "'INCOMPLETE',\\n               "
                                                                       "'legacy_runtime_compiler_changed': "
                                                                       'False, '
                                                                       "'whole_public_runtime_qualified': "
                                                                       'False}\\n    compiler = None\\n    '
                                                                       'try:\\n        builder_name = '
                                                                       'selected_service_builder(Path(runtime).absolute(), '
                                                                       'external_sources)\\n        '
                                                                       'builder_path = '
                                                                       'Path(runtime).absolute() / '
                                                                       'builder_name\\n        builder_raw = '
                                                                       'read_regular(builder_path)\\n        '
                                                                       'selected = '
                                                                       'json.loads(read_regular(selected_profile_path(Path(runtime).absolute(), '
                                                                       'compiler_profile)),\\n                              '
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       "if selected['schema'] == "
                                                                       "'hepta.runtime.public-hia-service-compiler.v2':\\n            "
                                                                       'require(g3_baseline is not None and '
                                                                       'g3_generations is not '
                                                                       'None,\\n                    '
                                                                       "'explicit current G3 profile "
                                                                       'requires its complete baseline and '
                                                                       "generations')\\n            compiler "
                                                                       '= '
                                                                       'current_g3_module(runtime).compiler_type(compiler_api())(\\n                '
                                                                       'runtime, source, cold, output, '
                                                                       'compiler_profile=compiler_profile,\\n                '
                                                                       'g3_baseline=g3_baseline, '
                                                                       'g3_generations=g3_generations)\\n        '
                                                                       'else:\\n            '
                                                                       'require(g3_baseline is None and '
                                                                       'g3_generations is '
                                                                       "None,\\n                    'legacy "
                                                                       'single-compiler profile cannot '
                                                                       "consume G3 lineage')\\n            "
                                                                       'compiler = '
                                                                       'CurrentServiceCompiler(\\n                '
                                                                       'runtime, source, cold, output, '
                                                                       'compiler_profile=compiler_profile)\\n        '
                                                                       'require(compiler.runtime / '
                                                                       'builder_name == builder_path, '
                                                                       "'selected service builder root "
                                                                       "differs')\\n        builder = "
                                                                       "load_module('hia_current_complete_service_builder', "
                                                                       'builder_path)\\n        '
                                                                       'require(read_regular(builder_path) '
                                                                       "== builder_raw, 'selected service "
                                                                       'builder changed during '
                                                                       "loading')\\n        target, report = "
                                                                       'builder.build_service(compiler.runtime, '
                                                                       'compiler, '
                                                                       'output,\\n                                              '
                                                                       'external_sources=external_sources)\\n        '
                                                                       'require(read_regular(builder_path) '
                                                                       "== builder_raw, 'selected service "
                                                                       'builder changed during '
                                                                       "construction')\\n        "
                                                                       'compiler._recheck()\\n        '
                                                                       'write_json(output / '
                                                                       "'LOADED_COMPILER_SOURCES.json', "
                                                                       'compiler.loaded_sources())\\n        '
                                                                       "outcome.update(status='ACTUAL_COMPLETE_SOURCE_NATIVE_PASS', "
                                                                       'executable=str(target),\\n            '
                                                                       'executable_pin=identity(read_regular(target)), '
                                                                       'compiler=(compiler.bootstrap()\\n                '
                                                                       "if selected['schema'] == "
                                                                       "'hepta.runtime.public-hia-service-compiler.v2' "
                                                                       'else '
                                                                       "compiler.profile['compiler']),\\n            "
                                                                       'compiler_dependency=compiler.identity, '
                                                                       "fresh_compile_count=report['fresh_compile_count'],\\n            "
                                                                       "fresh_role_count=report['fresh_role_count'], "
                                                                       "runtime_hia_image_instances=report['runtime_hia_image_instances'],\\n            "
                                                                       "service_report='public-hia-service-fresh/build.json',\\n            "
                                                                       'service_report_pin=identity(read_regular(output '
                                                                       '/ '
                                                                       "'public-hia-service-fresh/build.json')))\\n        "
                                                                       'return outcome\\n    except '
                                                                       'BaseException:\\n        '
                                                                       "outcome['error'] = "
                                                                       'traceback.format_exc()\\n        '
                                                                       'raise\\n    finally:\\n        if '
                                                                       'compiler is not None and '
                                                                       "selected['schema'] == "
                                                                       "'hepta.runtime.public-hia-service-compiler.v2':\\n            "
                                                                       'compiler.close_session()\\n        '
                                                                       "outcome['elapsed_ns'] = "
                                                                       'time.monotonic_ns() - '
                                                                       'started\\n        write_json(output '
                                                                       "/ 'RESULT.json', "
                                                                       'outcome)\\n\\n\\ndef '
                                                                       'build_fresh_service(root, '
                                                                       'current_hepta, cold_receipt, folder, '
                                                                       '*, '
                                                                       'compiler_profile=PROFILE,\\n                        '
                                                                       "external_sources='native/public_hia_service_external_sources.json',\\n                        "
                                                                       'g3_baseline=None, '
                                                                       'g3_generations=None):\\n    '
                                                                       '\\"\\"\\"Isolate current compiler '
                                                                       "modules from the public graph's old "
                                                                       'compiler.\\"\\"\\"\\n    root, '
                                                                       'source, cold = '
                                                                       '(Path(value).absolute() for value in '
                                                                       '(root, current_hepta, '
                                                                       'cold_receipt))\\n    '
                                                                       'selected_profile_path(root, '
                                                                       'compiler_profile)\\n    '
                                                                       'selected_profile_path(root, '
                                                                       'external_sources)\\n    '
                                                                       'require((g3_baseline is None) == '
                                                                       "(g3_generations is None), 'both "
                                                                       'complete G3 lineage directories are '
                                                                       "required')\\n    area = "
                                                                       'Path(folder).absolute() / '
                                                                       "'public-hia-current-compiler'\\n    "
                                                                       'require(area.parent.resolve(strict=True) '
                                                                       '== area.parent and not '
                                                                       "area.exists(),\\n            'fresh "
                                                                       'current service compiler dependency '
                                                                       "output required')\\n    "
                                                                       'area.mkdir(mode=0o700)\\n    names = '
                                                                       '(SELF, BUILDER, '
                                                                       'compiler_profile)\\n    builder_name '
                                                                       '= selected_service_builder(root, '
                                                                       'external_sources)\\n    if '
                                                                       'builder_name != BUILDER:\\n        '
                                                                       'names += (builder_name,)\\n    if '
                                                                       'external_sources != '
                                                                       "'native/public_hia_service_external_sources.json':\\n        "
                                                                       'names += (external_sources,)\\n    '
                                                                       'if g3_baseline is not '
                                                                       'None:\\n        names += '
                                                                       "('scripts/public_hia_service_g3.py',\\n            "
                                                                       "'scripts/service_current_g3/current_consumer_admission.py',\\n            "
                                                                       "'scripts/service_current_g3/run_current_consumer.py',\\n            "
                                                                       "'scripts/service_current_g3/run_current_source_slot_bridge.py',\\n            "
                                                                       "'scripts/service_current_g3/test_current_consumer_bindings.py',\\n            "
                                                                       "'scripts/service_word64/project_word64_workspace.py',\\n            "
                                                                       "'scripts/service_word64/project_word64_v1.py',\\n            "
                                                                       "'scripts/service_bulk/project_buffer_fill_range.py')\\n    "
                                                                       'source_inputs = {name: '
                                                                       'identity(read_regular(root / name)) '
                                                                       'for name in names}\\n    command = '
                                                                       "[sys.executable, '-I', '-B', "
                                                                       "str(root / SELF), '--runtime', "
                                                                       'str(root),\\n               '
                                                                       "'--hepta', str(source), '--cold', "
                                                                       "str(cold), '--output', str(area / "
                                                                       "'construction')]\\n    if "
                                                                       'compiler_profile != '
                                                                       'PROFILE:\\n        command += '
                                                                       "['--compiler-profile', "
                                                                       'compiler_profile]\\n    if '
                                                                       'external_sources != '
                                                                       "'native/public_hia_service_external_sources.json':\\n        "
                                                                       "command += ['--external-sources', "
                                                                       'external_sources]\\n    if '
                                                                       'g3_baseline is not None:\\n        '
                                                                       "command += ['--g3-baseline', "
                                                                       'str(Path(g3_baseline).absolute()),\\n                    '
                                                                       "'--g3-generations', "
                                                                       'str(Path(g3_generations).absolute())]\\n    '
                                                                       "process = {'command': command, "
                                                                       "'status': 'RUNNING', "
                                                                       "'isolated_compiler_interpreter': "
                                                                       'True,\\n               '
                                                                       "'parent_compiler_package_reused': "
                                                                       "False, 'source_inputs': "
                                                                       'source_inputs}\\n    started = '
                                                                       'time.monotonic_ns()\\n    '
                                                                       'try:\\n        # Preserve original '
                                                                       'compiler/observer ownership and '
                                                                       'per-call deadlines.\\n        # The '
                                                                       'enclosing public build retains its '
                                                                       'own original CI job '
                                                                       'deadline.\\n        with (area / '
                                                                       "'construction.stdout').open('xb') as "
                                                                       'stdout, (area / '
                                                                       "'construction.stderr').open('xb') as "
                                                                       'stderr:\\n            result = '
                                                                       'subprocess.run(command, cwd=root, '
                                                                       'stdin=subprocess.DEVNULL,\\n                                    '
                                                                       'stdout=stdout, stderr=stderr, '
                                                                       'check=False)\\n        '
                                                                       'process.update(returncode=result.returncode, '
                                                                       "status='PASS' if result.returncode "
                                                                       "== 0 else 'FAIL')\\n        "
                                                                       'require(result.returncode == 0, '
                                                                       "'current native service construction "
                                                                       'failed; see complete '
                                                                       "receipt')\\n        "
                                                                       'require(all(identity(read_regular(root '
                                                                       '/ name)) == expected for name, '
                                                                       'expected in '
                                                                       'source_inputs.items()),\\n                '
                                                                       "'current compiler adapter sources "
                                                                       'changed during '
                                                                       "construction')\\n        outcome = "
                                                                       'json.loads(read_regular(area / '
                                                                       "'construction/RESULT.json'), "
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       "require(outcome['status'] == "
                                                                       "'ACTUAL_COMPLETE_SOURCE_NATIVE_PASS'\\n                "
                                                                       "and outcome['fresh_compile_count'] "
                                                                       '== 64 and '
                                                                       "outcome['fresh_role_count'] == "
                                                                       '24\\n                and '
                                                                       "outcome['runtime_hia_image_instances'] "
                                                                       "== 61,\\n                'complete "
                                                                       'service construction domain '
                                                                       "differs')\\n        target = "
                                                                       "Path(outcome['executable'])\\n        "
                                                                       'require(target.is_relative_to(area / '
                                                                       "'construction') and "
                                                                       'identity(read_regular(target)) == '
                                                                       "outcome['executable_pin'],\\n                "
                                                                       "'complete current service executable "
                                                                       "differs')\\n        report_path = "
                                                                       "area / 'construction' / "
                                                                       "outcome['service_report']\\n        "
                                                                       'raw = '
                                                                       'read_regular(report_path)\\n        '
                                                                       'require(identity(raw) == '
                                                                       "outcome['service_report_pin'], "
                                                                       "'current service report "
                                                                       "differs')\\n        report = "
                                                                       'json.loads(raw, '
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       "require(report['executable'] == "
                                                                       "outcome['executable_pin'], 'current "
                                                                       'service output binding '
                                                                       "differs')\\n        "
                                                                       "report['current_compiler_construction'] "
                                                                       '= outcome\\n        return target, '
                                                                       'report\\n    except '
                                                                       'BaseException:\\n        '
                                                                       "process['error'] = "
                                                                       'traceback.format_exc()\\n        '
                                                                       'raise\\n    finally:\\n        '
                                                                       "process['elapsed_ns'] = "
                                                                       'time.monotonic_ns() - '
                                                                       'started\\n        for name in '
                                                                       "('stdout', 'stderr'):\\n            "
                                                                       "path = area / ('construction.' + "
                                                                       'name)\\n            if '
                                                                       'path.exists():\\n                '
                                                                       'process[name] = '
                                                                       'identity(read_regular(path))\\n        '
                                                                       "write_json(area / 'PROCESS.json', "
                                                                       'process)\\n\\n\\nif __name__ == '
                                                                       "'__main__':\\n    parser = "
                                                                       'argparse.ArgumentParser(description=__doc__)\\n    '
                                                                       "for name in ('runtime', 'hepta', "
                                                                       "'cold', 'output'):\\n        "
                                                                       "parser.add_argument('--' + name, "
                                                                       'type=Path, required=True)\\n    '
                                                                       "parser.add_argument('--author-profile', "
                                                                       "action='store_true')\\n    "
                                                                       "parser.add_argument('--expected-hepta-commit')\\n    "
                                                                       "parser.add_argument('--expected-hepta-tree')\\n    "
                                                                       "parser.add_argument('--compiler-profile', "
                                                                       'default=PROFILE,\\n                        '
                                                                       "help='explicit named profile under "
                                                                       "Runtime native/')\\n    "
                                                                       "parser.add_argument('--external-sources', "
                                                                       "default='native/public_hia_service_external_sources.json',\\n                        "
                                                                       "help='explicit same-compiler service "
                                                                       'source manifest under Runtime '
                                                                       "native/')\\n    "
                                                                       "parser.add_argument('--g3-baseline', "
                                                                       'type=Path)\\n    '
                                                                       "parser.add_argument('--g3-generations', "
                                                                       'type=Path)\\n    args = '
                                                                       'parser.parse_args()\\n    if '
                                                                       'args.author_profile:\\n        if '
                                                                       '(args.compiler_profile != '
                                                                       'PROFILE\\n                or '
                                                                       'args.external_sources != '
                                                                       "'native/public_hia_service_external_sources.json'):\\n            "
                                                                       "parser.error('profile authoring "
                                                                       'derives a new profile from the '
                                                                       "complete cold receipt')\\n        if "
                                                                       'args.expected_hepta_commit is None '
                                                                       'or args.expected_hepta_tree is '
                                                                       'None:\\n            '
                                                                       "parser.error('profile authoring "
                                                                       'requires an explicit current Hepta '
                                                                       "commit and tree')\\n        result = "
                                                                       'author_profile(args.runtime, '
                                                                       'args.hepta, args.cold, '
                                                                       'args.output,\\n            '
                                                                       'expected_commit=args.expected_hepta_commit, '
                                                                       'expected_tree=args.expected_hepta_tree,\\n            '
                                                                       'g3_baseline=args.g3_baseline, '
                                                                       'g3_generations=args.g3_generations)\\n    '
                                                                       'else:\\n        result = '
                                                                       'construct(args.runtime, args.hepta, '
                                                                       'args.cold, '
                                                                       'args.output,\\n            '
                                                                       'compiler_profile=args.compiler_profile, '
                                                                       'external_sources=args.external_sources,\\n            '
                                                                       'g3_baseline=args.g3_baseline, '
                                                                       'g3_generations=args.g3_generations)\\n    '
                                                                       'print(json.dumps(result, '
                                                                       'sort_keys=True), flush=True)\\n"\n'
                                                                       '      ]\n'
                                                                       '    ],\n'
                                                                       '    "current": {\n'
                                                                       '      "bytes": 36864,\n'
                                                                       '      "git_blob": '
                                                                       '"eedc53b12e26b7347d55937b7eaf3b096fd6351a",\n'
                                                                       '      "mode": 420,\n'
                                                                       '      "sha256": '
                                                                       '"ff582dd9706cd901c57ee7694a82bf9684d29b8ee1a85a9005c05df35348f8e0"\n'
                                                                       '    },\n'
                                                                       '    "current_path": '
                                                                       '"scripts/public_hia_service_compiler.py",\n'
                                                                       '    '
                                                                       '"native_failure_fallback_allowed": '
                                                                       'false,\n'
                                                                       '    "original": {\n',
                                                                       '      ],\n'
                                                                       '      [\n'
                                                                       '        "# Copyright 2026 '
                                                                       'TrillionniumFoundation; '
                                                                       'SPDX-License-Identifier: '
                                                                       'Apache-2.0\\n\\"\\"\\"Compile the '
                                                                       'complete v9 HIA service with its '
                                                                       'admitted current native '
                                                                       'compiler.\\n\\nThe public graph '
                                                                       'keeps its separate, unchanged d3e '
                                                                       'compiler contract. '
                                                                       'This\\nconstructor admits the '
                                                                       'current compiler through the '
                                                                       'original complete cold\\nreader and '
                                                                       'every physical phase '
                                                                       'archive/journal. An isolated '
                                                                       'interpreter then\\ninvokes its '
                                                                       'original native compile_stage for '
                                                                       'all 64 service images. Neither\\nan '
                                                                       'old service ELF nor a schema '
                                                                       'substitution can supply a '
                                                                       'component.\\n\\"\\"\\"\\nfrom '
                                                                       '__future__ import '
                                                                       'annotations\\n\\nimport '
                                                                       'argparse\\nimport hashlib\\nimport '
                                                                       'json\\nimport os\\nfrom pathlib '
                                                                       'import Path\\nimport re\\nimport '
                                                                       'stat\\nimport subprocess\\nimport '
                                                                       'sys\\nimport time\\nimport '
                                                                       'traceback\\nimport '
                                                                       'types\\n\\nPROFILE = '
                                                                       "'native/public_hia_service_compiler.json'\\nBUILDER "
                                                                       '= '
                                                                       "'scripts/public_hia_service_external.py'\\nSELF "
                                                                       '= '
                                                                       "'scripts/public_hia_service_compiler.py'\\nCURRENT_1419_EXTERNAL "
                                                                       '= '
                                                                       "'native/public_hia_service_current_1419_sources.json'\\nCURRENT_1419_BUILDER "
                                                                       '= '
                                                                       "'scripts/public_hia_service_external_1419.py'\\nCURRENT_1419_SOURCE "
                                                                       "= {\\n    'reviewed_source': "
                                                                       "'1419c7764ec2dbcb469ed55aa0055104289b3b2a',\\n    "
                                                                       "'reviewed_source_tree': "
                                                                       "'85021805cc3e41da710240f8bab73e0318441852',\\n    "
                                                                       "'retained_prefix': "
                                                                       "'authoring/public_hia_service_current_1419',\\n    "
                                                                       "'schema': "
                                                                       "'hepta.runtime.public-hia-service-external-sources.v2',\\n    "
                                                                       "'profile': "
                                                                       "'current-core-twelve-tool-v1',\\n}\\n\\n\\ndef "
                                                                       'require(value, reason):\\n    if not '
                                                                       'value:\\n        raise '
                                                                       'ValueError(reason)\\n\\n\\ndef '
                                                                       'unique(pairs):\\n    result = '
                                                                       '{}\\n    for name, value in '
                                                                       'pairs:\\n        require(name not in '
                                                                       "result, 'duplicate JSON key: ' + "
                                                                       'name)\\n        result[name] = '
                                                                       'value\\n    return '
                                                                       'result\\n\\n\\ndef '
                                                                       'identity(raw):\\n    return '
                                                                       "{'bytes': len(raw), 'sha256': "
                                                                       'hashlib.sha256(raw).hexdigest()}\\n\\n\\ndef '
                                                                       'read_regular(path):\\n    path = '
                                                                       'Path(path)\\n    before = '
                                                                       'path.lstat()\\n    '
                                                                       'require(path.resolve(strict=True) == '
                                                                       'path and '
                                                                       'stat.S_ISREG(before.st_mode)\\n            '
                                                                       "and before.st_nlink == 1, 'ordinary "
                                                                       "single-link input required: ' + "
                                                                       "str(path))\\n    fields = ('st_dev', "
                                                                       "'st_ino', 'st_mode', 'st_nlink', "
                                                                       "'st_size', 'st_mtime_ns', "
                                                                       "'st_ctime_ns')\\n    stamp = lambda "
                                                                       'info: tuple(getattr(info, name) for '
                                                                       'name in fields)\\n    # The checked '
                                                                       'path may be replaced before open. '
                                                                       'Pin the descriptor and\\n    # '
                                                                       'refuse a replacement FIFO without '
                                                                       'waiting for a writer.\\n    '
                                                                       'descriptor = os.open(path, '
                                                                       'os.O_RDONLY | os.O_CLOEXEC | '
                                                                       'os.O_NOFOLLOW | os.O_NONBLOCK)\\n    '
                                                                       'try:\\n        '
                                                                       'require(stamp(os.fstat(descriptor)) '
                                                                       '== stamp(before),\\n                '
                                                                       "'input changed before read: ' + "
                                                                       'str(path))\\n        remaining, '
                                                                       'chunks = before.st_size + 1, '
                                                                       '[]\\n        while '
                                                                       'remaining:\\n            chunk = '
                                                                       'os.read(descriptor, min(remaining, '
                                                                       '1024 * 1024))\\n            if not '
                                                                       'chunk:\\n                '
                                                                       'break\\n            '
                                                                       'chunks.append(chunk)\\n            '
                                                                       'remaining -= len(chunk)\\n        '
                                                                       "raw = b''.join(chunks)\\n        "
                                                                       'require(len(raw) == '
                                                                       'before.st_size\\n                and '
                                                                       'stamp(os.fstat(descriptor)) == '
                                                                       'stamp(before)\\n                and '
                                                                       'stamp(path.lstat()) == '
                                                                       'stamp(before),\\n                '
                                                                       "'input changed during read: ' + "
                                                                       'str(path))\\n        return '
                                                                       'raw\\n    finally:\\n        '
                                                                       'os.close(descriptor)\\n\\n\\ndef '
                                                                       'write_json(path, value):\\n    with '
                                                                       "path.open('x') as stream:\\n        "
                                                                       'json.dump(value, stream, '
                                                                       'sort_keys=True, indent=2, '
                                                                       'allow_nan=False)\\n        '
                                                                       "stream.write('\\\\n')\\n\\n\\ndef "
                                                                       'load_module(name, path):\\n    raw = '
                                                                       'read_regular(path)\\n    module = '
                                                                       'types.ModuleType(name)\\n    '
                                                                       'module.__file__ = str(path)\\n    '
                                                                       "exec(compile(raw, str(path), 'exec', "
                                                                       'dont_inherit=True), '
                                                                       'module.__dict__)\\n    return '
                                                                       'module\\n\\n\\nclass '
                                                                       'SourceBoundCompilerModules:\\n    '
                                                                       '\\"\\"\\"Execute admitted compiler '
                                                                       'modules directly from their bound '
                                                                       'source bytes.\\"\\"\\"\\n\\n    def '
                                                                       '__init__(self, root, '
                                                                       'sources):\\n        self.root, '
                                                                       'self.sources = root, '
                                                                       'sources\\n        self.module_paths, '
                                                                       'self.executed = {}, {}\\n\\n    '
                                                                       '@staticmethod\\n    def '
                                                                       'owns(name):\\n        return name in '
                                                                       "('hepta', 'tools') or "
                                                                       "name.startswith(('hepta.', "
                                                                       "'tools.'))\\n\\n    def "
                                                                       'find_spec(self, fullname, path=None, '
                                                                       'target=None):\\n        if not '
                                                                       'self.owns(fullname):\\n            '
                                                                       'return None\\n        from '
                                                                       'importlib.util import '
                                                                       'spec_from_loader\\n        relative '
                                                                       "= fullname.replace('.', "
                                                                       "'/')\\n        package = relative + "
                                                                       "'/__init__.py'\\n        if package "
                                                                       'in self.sources:\\n            '
                                                                       'relative, is_package = package, '
                                                                       "True\\n        elif relative + '.py' "
                                                                       'in self.sources:\\n            '
                                                                       'relative, is_package = relative + '
                                                                       "'.py', False\\n        elif fullname "
                                                                       "== 'tools':\\n            spec = "
                                                                       'spec_from_loader(fullname, '
                                                                       'loader=None, '
                                                                       'is_package=True)\\n            '
                                                                       'spec.submodule_search_locations = '
                                                                       '[str(self.root / '
                                                                       "'tools')]\\n            return "
                                                                       'spec\\n        else:\\n            '
                                                                       "raise ModuleNotFoundError('unbound "
                                                                       "current compiler import: ' + "
                                                                       'fullname)\\n        require(target '
                                                                       "is None, 'current compiler module "
                                                                       "reload is not admitted')\\n        "
                                                                       'self.module_paths[fullname] = '
                                                                       'relative\\n        return '
                                                                       'spec_from_loader(fullname, self, '
                                                                       'origin=str(self.root / '
                                                                       'relative),\\n                                '
                                                                       'is_package=is_package)\\n\\n    def '
                                                                       'create_module(self, spec):\\n        '
                                                                       'return None\\n\\n    def '
                                                                       'exec_module(self, module):\\n        '
                                                                       'relative = '
                                                                       'self.module_paths[module.__name__]\\n        '
                                                                       'path = self.root / '
                                                                       'relative\\n        raw = '
                                                                       'read_regular(path)\\n        '
                                                                       'require(identity(raw) == {key: '
                                                                       'self.sources[relative][key]\\n                                  '
                                                                       "for key in ('bytes', "
                                                                       "'sha256')},\\n                "
                                                                       "'compiler module changed before "
                                                                       "source execution: ' + "
                                                                       'relative)\\n        module.__file__ '
                                                                       '= str(path)\\n        '
                                                                       'self.executed[module.__name__] = '
                                                                       '(relative, module)\\n        '
                                                                       "exec(compile(raw, str(path), 'exec', "
                                                                       'dont_inherit=True), '
                                                                       'module.__dict__)\\n\\n    def '
                                                                       'install(self):\\n        require(not '
                                                                       'any(self.owns(name) for name in '
                                                                       'sys.modules),\\n                '
                                                                       "'current compiler package was loaded "
                                                                       "before source admission')\\n        "
                                                                       'sys.meta_path.insert(0, '
                                                                       'self)\\n\\n\\ndef '
                                                                       'selected_profile_path(runtime, '
                                                                       'name):\\n    \\"\\"\\"Select one '
                                                                       'explicit named profile inside the '
                                                                       'Runtime source tree.\\"\\"\\"\\n    '
                                                                       'require(type(name) is '
                                                                       'str\\n            and '
                                                                       "re.fullmatch(r'native/[a-z][a-z0-9_]{0,127}\\\\.json', "
                                                                       'name) is not None,\\n            '
                                                                       "'compiler profile must be a named "
                                                                       "native source file')\\n    return "
                                                                       'Path(runtime) / name\\n\\n\\ndef '
                                                                       'selected_service_builder(runtime, '
                                                                       'external_sources):\\n    '
                                                                       '\\"\\"\\"Select the separately named '
                                                                       '1419 domain before any native '
                                                                       'construction.\\"\\"\\"\\n    '
                                                                       'selected_profile_path(runtime, '
                                                                       'external_sources)\\n    if '
                                                                       'external_sources != '
                                                                       'CURRENT_1419_EXTERNAL:\\n        '
                                                                       'return BUILDER\\n    path = '
                                                                       'selected_profile_path(runtime, '
                                                                       'external_sources)\\n    raw = '
                                                                       'read_regular(path)\\n    manifest = '
                                                                       'json.loads(raw, '
                                                                       'object_pairs_hook=unique)\\n    '
                                                                       'require(type(manifest) is '
                                                                       'dict\\n            and '
                                                                       'all(manifest.get(key) == value for '
                                                                       'key, value in '
                                                                       'CURRENT_1419_SOURCE.items()),\\n            '
                                                                       "'explicit 1419 service source domain "
                                                                       "differs')\\n    "
                                                                       'require(read_regular(path) == raw, '
                                                                       "'selected service source changed "
                                                                       "during selection')\\n    return "
                                                                       'CURRENT_1419_BUILDER\\n\\n\\nclass '
                                                                       'CurrentServiceCompiler:\\n    '
                                                                       '\\"\\"\\"A source-bound cold '
                                                                       'compiler adapter, separate from '
                                                                       'legacy '
                                                                       'NativeBuild.\\"\\"\\"\\n\\n    def '
                                                                       '__init__(self, runtime, source, '
                                                                       'cold, area, *, '
                                                                       'compiler_profile=PROFILE):\\n        '
                                                                       'self.runtime = '
                                                                       'Path(runtime).absolute()\\n        '
                                                                       'self.hepta = '
                                                                       'Path(source).absolute()\\n        '
                                                                       'self.cold = '
                                                                       'Path(cold).absolute()\\n        '
                                                                       'self.area = '
                                                                       'Path(area).absolute()\\n        '
                                                                       'self.root = self.area / '
                                                                       "'modules-build'\\n        "
                                                                       'require(self.runtime.resolve(strict=True) '
                                                                       '== self.runtime\\n                '
                                                                       'and self.hepta.resolve(strict=True) '
                                                                       '== self.hepta,\\n                '
                                                                       "'canonical runtime and compiler "
                                                                       'source directories '
                                                                       "required')\\n        "
                                                                       'self.profile_path = '
                                                                       'selected_profile_path(self.runtime, '
                                                                       'compiler_profile)\\n        '
                                                                       'self.profile_raw = '
                                                                       'read_regular(self.profile_path)\\n        '
                                                                       'self.profile = '
                                                                       'json.loads(self.profile_raw, '
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       "require(self.profile['schema'] == "
                                                                       "'hepta.runtime.public-hia-service-compiler.v1'\\n                "
                                                                       "and self.profile['compile_entry'] == "
                                                                       "'tools.qualify_hia_selfhost.compile_stage'\\n                "
                                                                       'and [self.profile[k] for k in '
                                                                       "('source_capacity', "
                                                                       "'output_capacity', "
                                                                       "'workspace_capacity')]\\n                    "
                                                                       '== [1 << 20] * 3,\\n                '
                                                                       "'current compiler source or original "
                                                                       "capacity profile differs')\\n        "
                                                                       'self.source_identity = '
                                                                       'self.git_identity()\\n        '
                                                                       'self.sources = '
                                                                       'self.read_source_tree()\\n        '
                                                                       'self.source_loader = '
                                                                       'SourceBoundCompilerModules(self.hepta, '
                                                                       'self.sources)\\n        '
                                                                       'self.source_loader.install()\\n        '
                                                                       'sys.dont_write_bytecode = '
                                                                       'True\\n        from '
                                                                       'tools.hia_cold_compiler import '
                                                                       'read_cold_build_inputs\\n        '
                                                                       'from tools.hia_native_cold_chain '
                                                                       'import '
                                                                       'retained_evidence_pin\\n        from '
                                                                       'tools.qualify_hia_selfhost import '
                                                                       'compile_stage\\n        from '
                                                                       'hepta.hia_agent_assembly import '
                                                                       'assemble_program\\n        '
                                                                       'self.compile_stage = '
                                                                       'compile_stage\\n        '
                                                                       'self.assemble_program = '
                                                                       'assemble_program\\n        '
                                                                       'self.inputs = '
                                                                       'read_cold_build_inputs(self.cold)\\n        '
                                                                       'limits = '
                                                                       "self.profile['native_cold']\\n        "
                                                                       'require(self.inputs.native and '
                                                                       'self.inputs.source_head == '
                                                                       "self.profile['source_commit']\\n                "
                                                                       'and len(self.inputs.sources) == '
                                                                       "limits['source_count'],\\n                "
                                                                       "'complete original native cold "
                                                                       "source admission differs')\\n        "
                                                                       'contract = '
                                                                       'json.loads(read_regular(self.hepta / '
                                                                       "'docs/HIA_SELFHOST_CORE_SUPPORT.json'),\\n                              "
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       'cold_contract = '
                                                                       "contract['native_cold_qualification']\\n        "
                                                                       'report = '
                                                                       'self.inputs.report\\n        '
                                                                       'require(all(cold_contract[key] == '
                                                                       'report[key] == '
                                                                       'limits[key]\\n                    '
                                                                       'for key in '
                                                                       "('qualification_wall_limit_seconds', "
                                                                       "'cleanup_wall_limit_seconds')),\\n                "
                                                                       "'original cold deadline or cleanup "
                                                                       "bound differs')\\n        catalog = "
                                                                       "{row['id']: row for row in "
                                                                       "cold_contract['phase_plan_catalog']}\\n        "
                                                                       'require(len(catalog) == '
                                                                       "len(report['phases']) == "
                                                                       "limits['phase_count']\\n                "
                                                                       "and sum(row['node_count'] for row in "
                                                                       "report['phases']) == "
                                                                       "limits['node_count'],\\n                "
                                                                       "'complete original cold phase or "
                                                                       "node domain differs')\\n        "
                                                                       'location = '
                                                                       'self.inputs.compiler.parent.parent.parent\\n        '
                                                                       'phases, seen = [], set()\\n        '
                                                                       'for row in '
                                                                       "report['phases']:\\n            name "
                                                                       "= row['id']\\n            "
                                                                       'require(name in catalog and name not '
                                                                       "in seen, 'duplicate or unknown cold "
                                                                       "phase')\\n            "
                                                                       'seen.add(name)\\n            '
                                                                       'require(all(row[key] == '
                                                                       'catalog[name][key]\\n                        '
                                                                       "for key in ('kind', 'family', "
                                                                       "'label', 'plan_sha256', "
                                                                       "'node_count'))\\n                    "
                                                                       "and row['returncode'] == 0 and "
                                                                       "row['nodes_retained'] == "
                                                                       "row['node_count']\\n                    "
                                                                       "and row['sealed'] is True and "
                                                                       "row['cleanup_complete'] is "
                                                                       'True,\\n                    '
                                                                       "'original complete cold phase "
                                                                       "admission differs: ' + "
                                                                       'name)\\n            archive = '
                                                                       "location / 'qualification' / (name + "
                                                                       "'.hiaqar')\\n            journal = "
                                                                       "location / 'qualification' / name / "
                                                                       "'evidence.hiaqj'\\n            "
                                                                       'archive_pin, journal_pin = '
                                                                       'retained_evidence_pin(archive), '
                                                                       'retained_evidence_pin(journal)\\n            '
                                                                       "require(archive_pin['sha256'] == "
                                                                       "row['archive_sha256']\\n                    "
                                                                       "and journal_pin['sha256'] == "
                                                                       "row['journal_sha256'],\\n                    "
                                                                       "'complete physical cold archive or "
                                                                       "journal differs: ' + "
                                                                       'name)\\n            '
                                                                       "phases.append({'id': name, "
                                                                       "'archive': {'path': str(archive), "
                                                                       '**archive_pin},\\n                           '
                                                                       "'journal': {'path': str(journal), "
                                                                       '**journal_pin}})\\n        '
                                                                       'require(seen == set(catalog), '
                                                                       "'complete cold phase coverage "
                                                                       "differs')\\n        self.compiler = "
                                                                       'self.inputs.compiler\\n        '
                                                                       'self.compiler_sha256 = '
                                                                       "self.profile['compiler']['sha256']\\n        "
                                                                       'require(identity(read_regular(self.compiler)) '
                                                                       '== '
                                                                       "self.profile['compiler'],\\n                "
                                                                       "'current cold compiler image "
                                                                       "differs')\\n        "
                                                                       'self.inputs.unchanged()\\n        '
                                                                       "self.authority = {'schema': "
                                                                       "'hepta.runtime.current-service-compiler-admission.v1',\\n            "
                                                                       "'source_identity': "
                                                                       'self.source_identity, '
                                                                       "'source_inputs': "
                                                                       'self.sources,\\n            '
                                                                       "'profile': "
                                                                       'identity(self.profile_raw), '
                                                                       "'cold_receipt': "
                                                                       'identity(read_regular(self.cold)),\\n            '
                                                                       "'compiler': "
                                                                       "self.profile['compiler'], "
                                                                       "'original_complete_admission_executed': "
                                                                       'True,\\n            '
                                                                       "'original_physical_phase_readback': "
                                                                       "phases, 'cold_limits': "
                                                                       'limits,\\n            '
                                                                       "'loaded_compiler_sources': "
                                                                       'self.loaded_sources(),\\n            '
                                                                       "'source_bytes_executed_directly': "
                                                                       'True,\\n            '
                                                                       "'legacy_runtime_compiler_changed': "
                                                                       'False, '
                                                                       "'whole_public_runtime_qualified': "
                                                                       'False}\\n        '
                                                                       'write_json(self.area / '
                                                                       "'COMPILER_ADMISSION.json', "
                                                                       'self.authority)\\n        '
                                                                       "self.identity = {'commit': "
                                                                       "self.profile['source_commit'], "
                                                                       "'tree': "
                                                                       "self.profile['source_tree'],\\n            "
                                                                       "'admission': "
                                                                       'identity(read_regular(self.area / '
                                                                       "'COMPILER_ADMISSION.json')),\\n            "
                                                                       "'native_cold_source_count': "
                                                                       "limits['source_count']}\\n        "
                                                                       'self.root.mkdir(mode=0o700)\\n\\n    '
                                                                       'def git(self, *arguments):\\n        '
                                                                       'return '
                                                                       "subprocess.check_output(['/usr/bin/git', "
                                                                       "'--no-replace-objects', '-C', "
                                                                       'str(self.hepta),\\n            '
                                                                       '*arguments], env=dict(os.environ, '
                                                                       "GIT_NO_LAZY_FETCH='1', "
                                                                       "GIT_OPTIONAL_LOCKS='0'), "
                                                                       'timeout=30)\\n\\n    def '
                                                                       'git_identity(self):\\n        result '
                                                                       "= {'commit': self.git('rev-parse', "
                                                                       "'HEAD').strip().decode(),\\n                  "
                                                                       "'tree': self.git('rev-parse', "
                                                                       "'HEAD^{tree}').strip().decode(),\\n                  "
                                                                       "'tracked_status': self.git('status', "
                                                                       "'--porcelain=v1', "
                                                                       "'--untracked-files=no').strip().decode()}\\n        "
                                                                       "require(result == {'commit': "
                                                                       "self.profile['source_commit'], "
                                                                       "'tree': "
                                                                       "self.profile['source_tree'],\\n                           "
                                                                       "'tracked_status': ''}, 'current "
                                                                       'compiler checkout identity '
                                                                       "differs')\\n        return "
                                                                       'result\\n\\n    def '
                                                                       'read_source_tree(self):\\n        '
                                                                       'contract_path = '
                                                                       "'docs/HIA_SELFHOST_CORE_SUPPORT.json'\\n        "
                                                                       'contract = '
                                                                       'json.loads(read_regular(self.hepta / '
                                                                       'contract_path), '
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       'closure = '
                                                                       "contract['source_identity']['files']\\n        "
                                                                       'require(isinstance(closure, dict) '
                                                                       'and all(isinstance(name, '
                                                                       'str)\\n                and not '
                                                                       "Path(name).is_absolute() and '..' "
                                                                       'not in Path(name).parts for name in '
                                                                       "closure),\\n                'invalid "
                                                                       'complete compiler source '
                                                                       "closure')\\n        tree = "
                                                                       "self.git('ls-tree', '-rz', 'HEAD', "
                                                                       "'--', 'hepta', 'tools', "
                                                                       "'examples/hia_bootstrap',\\n                        "
                                                                       'contract_path, '
                                                                       "'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',\\n                        "
                                                                       "*(':(literal)' + name for name in "
                                                                       'closure))\\n        result = '
                                                                       '{}\\n        for row in '
                                                                       "tree.split(b'\\\\0'):\\n            "
                                                                       'if not row:\\n                '
                                                                       'continue\\n            metadata, '
                                                                       "raw_name = row.split(b'\\\\t', "
                                                                       '1)\\n            mode, kind, blob = '
                                                                       'metadata.split()\\n            '
                                                                       "require(kind == b'blob' and mode in "
                                                                       "(b'100644', b'100755'), 'compiler "
                                                                       'source tree kind '
                                                                       "differs')\\n            name = "
                                                                       "raw_name.decode('utf-8')\\n            "
                                                                       'raw = read_regular(self.hepta / '
                                                                       'name)\\n            '
                                                                       "require(hashlib.sha1(b'blob ' + "
                                                                       "str(len(raw)).encode() + b'\\\\0' + "
                                                                       'raw).hexdigest() == '
                                                                       'blob.decode()\\n                    '
                                                                       'and bool((self.hepta / '
                                                                       'name).stat().st_mode & 0o111) == '
                                                                       '(mode == '
                                                                       "b'100755'),\\n                    "
                                                                       "'compiler physical source or mode "
                                                                       "differs from Git: ' + "
                                                                       'name)\\n            result[name] = '
                                                                       "{**identity(raw), 'mode': "
                                                                       "mode.decode(), 'git_blob': "
                                                                       'blob.decode()}\\n        '
                                                                       'require(result and '
                                                                       'all(result.get(name, '
                                                                       "{}).get('sha256') == "
                                                                       'expected\\n                               '
                                                                       'for name, expected in '
                                                                       'closure.items()),\\n                '
                                                                       "'complete current compiler contract "
                                                                       "source closure differs')\\n        "
                                                                       'return result\\n\\n    def '
                                                                       'loaded_sources(self):\\n        '
                                                                       'result = {}\\n        for name, '
                                                                       'module in '
                                                                       'sorted(sys.modules.items()):\\n            '
                                                                       "if name == 'hepta' or "
                                                                       "name.startswith('hepta.') or name == "
                                                                       "'tools' or "
                                                                       "name.startswith('tools.'):\\n                "
                                                                       'filename = getattr(module, '
                                                                       "'__file__', None)\\n                "
                                                                       'if not '
                                                                       'filename:\\n                    '
                                                                       'continue\\n                path = '
                                                                       'Path(filename).resolve(strict=True)\\n                '
                                                                       'require(path.is_relative_to(self.hepta), '
                                                                       "'loaded compiler module escaped its "
                                                                       "source root')\\n                "
                                                                       'relative = '
                                                                       'str(path.relative_to(self.hepta))\\n                '
                                                                       'require(self.source_loader.executed.get(name) '
                                                                       '== (relative, '
                                                                       'module),\\n                        '
                                                                       "'compiler package did not execute "
                                                                       'its admitted source '
                                                                       "bytes')\\n                raw = "
                                                                       'read_regular(path)\\n                '
                                                                       'require(relative in self.sources and '
                                                                       'identity(raw) '
                                                                       '==\\n                        {key: '
                                                                       'self.sources[relative][key] for key '
                                                                       "in ('bytes', "
                                                                       "'sha256')},\\n                        "
                                                                       "'loaded compiler module differs from "
                                                                       'complete admitted '
                                                                       "source')\\n                "
                                                                       'result[relative] = '
                                                                       'self.sources[relative]\\n        '
                                                                       'return result\\n\\n    def '
                                                                       'bootstrap(self):\\n        '
                                                                       'require(identity(read_regular(self.compiler)) '
                                                                       '== '
                                                                       "self.profile['compiler'],\\n                "
                                                                       "'admitted compiler "
                                                                       "changed')\\n        return "
                                                                       'self.compiler\\n\\n    def '
                                                                       '_recheck(self):\\n        '
                                                                       'self.inputs.unchanged()\\n        '
                                                                       'require(self.git_identity() == '
                                                                       'self.source_identity and '
                                                                       'self.read_source_tree() == '
                                                                       'self.sources\\n                and '
                                                                       'read_regular(self.profile_path) == '
                                                                       'self.profile_raw,\\n                '
                                                                       "'complete current compiler source "
                                                                       'changed during '
                                                                       "construction')\\n        "
                                                                       'self.bootstrap()\\n        '
                                                                       'self.loaded_sources()\\n\\n    def '
                                                                       'compile(self, name, source_path, '
                                                                       'standalone=None, '
                                                                       "buffer_profile='history.v1'):\\n        "
                                                                       'require(type(name) is str and '
                                                                       "re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,63}', "
                                                                       'name)\\n                and '
                                                                       'standalone is None and '
                                                                       'buffer_profile == '
                                                                       "'history.v1',\\n                "
                                                                       "'unsupported current service "
                                                                       "compiler invocation')\\n        path "
                                                                       '= '
                                                                       'Path(source_path).resolve(strict=True)\\n        '
                                                                       'source = '
                                                                       'read_regular(path)\\n        '
                                                                       "require(path.suffix == '.hepta' and "
                                                                       '0 < len(source) <= '
                                                                       "self.profile['source_capacity'],\\n                "
                                                                       "'source exceeds original native "
                                                                       "compiler capacity')\\n        "
                                                                       'document = '
                                                                       'self.assemble_program(source).as_dict()\\n        '
                                                                       'entry = '
                                                                       "document['functions'][0]\\n        "
                                                                       "require([p['type'] for p in "
                                                                       "entry['params']] == ['readbuf', "
                                                                       "'mutbuf', "
                                                                       "'mutbuf']\\n                and "
                                                                       "entry['returns'] == ['u32'] and not "
                                                                       "document.get('exports'),\\n                "
                                                                       "'complete service component entry "
                                                                       "ABI differs')\\n        folder = "
                                                                       'self.root / name\\n        '
                                                                       'folder.mkdir(mode=0o700)\\n        '
                                                                       '(folder / (name + '
                                                                       "'.hepta')).write_bytes(source)\\n        "
                                                                       'compiler_raw = '
                                                                       'read_regular(self.bootstrap())\\n        '
                                                                       'image, receipt = '
                                                                       "self.compile_stage(folder, 'module', "
                                                                       'self.compiler, source)\\n        raw '
                                                                       '= read_regular(image)\\n        '
                                                                       'require(0 < len(raw) <= '
                                                                       "self.profile['output_capacity'] and "
                                                                       'not '
                                                                       "raw.startswith(b'\\\\x7fELF')\\n                "
                                                                       'and read_regular(path) == source and '
                                                                       'read_regular(self.compiler) == '
                                                                       'compiler_raw,\\n                '
                                                                       "'complete native compiler result or "
                                                                       "input custody differs')\\n        "
                                                                       "manifest = {'schema': "
                                                                       "'hepta.runtime.native-module.v1', "
                                                                       "'name': name,\\n            'abi': "
                                                                       "'hepta.runtime.borrowed-bytes.linux-x86_64.v1', "
                                                                       "'target': "
                                                                       "'linux-x86_64',\\n            "
                                                                       "'compiler_commit': "
                                                                       "self.profile['source_commit'], "
                                                                       "'compiler_sha256': "
                                                                       'self.compiler_sha256,\\n            '
                                                                       "'source': name + '.hepta', "
                                                                       "'source_sha256': "
                                                                       "identity(source)['sha256'],\\n            "
                                                                       "'image': image.name, 'image_sha256': "
                                                                       "identity(raw)['sha256'],\\n            "
                                                                       "'input_capacity': 128 << 20, "
                                                                       "'output_capacity': 128 << 20, "
                                                                       "'workspace_capacity': 256 << "
                                                                       "20,\\n            'buffer_profile': "
                                                                       "'history.v1', 'qualification': "
                                                                       "'original_native_cold_admission', "
                                                                       "'standalone': None}\\n        "
                                                                       "write_json(folder / 'build.json', "
                                                                       "{'compile_receipt': "
                                                                       'receipt,\\n                   '
                                                                       "'compiler_dependency': "
                                                                       'self.identity, '
                                                                       "'whole_runtime_replaced': "
                                                                       'False})\\n        write_json(folder '
                                                                       "/ 'manifest.json', "
                                                                       'manifest)\\n        return folder / '
                                                                       "'manifest.json'\\n\\n\\ndef "
                                                                       'current_g3_module(runtime):\\n    '
                                                                       '\\"\\"\\"Load the explicit service '
                                                                       'adapter without changing the legacy '
                                                                       'constructor.\\"\\"\\"\\n    return '
                                                                       "load_module('hia_complete_current_service_g3', "
                                                                       'Path(runtime).absolute() / '
                                                                       "'scripts/public_hia_service_g3.py')\\n\\n\\ndef "
                                                                       'compiler_api():\\n    return '
                                                                       'types.SimpleNamespace(CurrentServiceCompiler=CurrentServiceCompiler,\\n        '
                                                                       'SourceBoundCompilerModules=SourceBoundCompilerModules, '
                                                                       'PROFILE=PROFILE,\\n        '
                                                                       'selected_profile_path=selected_profile_path, '
                                                                       'read_regular=read_regular, '
                                                                       'write_json=write_json)\\n\\n\\ndef '
                                                                       'author_profile(runtime, source, '
                                                                       'cold, output, *, expected_commit, '
                                                                       'expected_tree,\\n                   '
                                                                       'g3_baseline=None, '
                                                                       'g3_generations=None):\\n    '
                                                                       '\\"\\"\\"Derive the service profile '
                                                                       'only after the complete original '
                                                                       'cold gate.\\"\\"\\"\\n    '
                                                                       'require((g3_baseline is None) == '
                                                                       "(g3_generations is None), 'both "
                                                                       'complete G3 lineage directories are '
                                                                       "required')\\n    if g3_baseline is "
                                                                       'not None:\\n        return '
                                                                       'current_g3_module(runtime).author_profile(compiler_api(), '
                                                                       'runtime, source, cold, '
                                                                       'output,\\n            '
                                                                       'expected_commit=expected_commit, '
                                                                       'expected_tree=expected_tree,\\n            '
                                                                       'g3_baseline=g3_baseline, '
                                                                       'g3_generations=g3_generations)\\n    '
                                                                       'runtime, source, cold, output = '
                                                                       '(Path(value).absolute()\\n                                    '
                                                                       'for value in (runtime, source, cold, '
                                                                       'output))\\n    '
                                                                       'require(source.resolve(strict=True) '
                                                                       '== source\\n            and '
                                                                       'runtime.resolve(strict=True) == '
                                                                       'runtime\\n            and '
                                                                       'output.parent.resolve(strict=True) '
                                                                       '== output.parent\\n            and '
                                                                       "not output.exists(), 'fresh "
                                                                       'canonical profile authoring inputs '
                                                                       "required')\\n    require(not "
                                                                       'output.is_relative_to(runtime) and '
                                                                       'not '
                                                                       'output.is_relative_to(source),\\n            '
                                                                       "'profile authoring output must be "
                                                                       "outside both source trees')\\n    "
                                                                       "require(re.fullmatch(r'[0-9a-f]{40}', "
                                                                       'expected_commit) is not '
                                                                       'None\\n            and '
                                                                       "re.fullmatch(r'[0-9a-f]{40}', "
                                                                       'expected_tree) is not '
                                                                       "None,\\n            'profile author "
                                                                       'requires an explicitly locked source '
                                                                       "commit/tree')\\n    "
                                                                       'output.mkdir(mode=0o700)\\n    '
                                                                       'author_path = runtime / SELF\\n    '
                                                                       'author_raw = '
                                                                       'read_regular(author_path)\\n    '
                                                                       'cold_raw = read_regular(cold)\\n    '
                                                                       'index_path = '
                                                                       "cold.with_suffix('.generations.json')\\n    "
                                                                       'index_raw = '
                                                                       'read_regular(index_path)\\n    '
                                                                       'contract_path = source / '
                                                                       "'docs/HIA_SELFHOST_CORE_SUPPORT.json'\\n    "
                                                                       'contract_raw = '
                                                                       'read_regular(contract_path)\\n    '
                                                                       'contract = json.loads(contract_raw, '
                                                                       'object_pairs_hook=unique)\\n    '
                                                                       'expected_sources = '
                                                                       "dict(contract['source_identity']['files'])\\n    "
                                                                       "require('docs/HIA_SELFHOST_CORE_SUPPORT.json' "
                                                                       'not in '
                                                                       "expected_sources,\\n            'the "
                                                                       'source contract cannot contain its '
                                                                       "own recursive digest')\\n    "
                                                                       "expected_sources['docs/HIA_SELFHOST_CORE_SUPPORT.json'] "
                                                                       '= '
                                                                       "identity(contract_raw)['sha256']\\n    "
                                                                       'index = json.loads(index_raw, '
                                                                       'object_pairs_hook=unique)\\n    '
                                                                       "outcome = {'schema': "
                                                                       "'hepta.runtime.current-service-compiler-profile-author.v1',\\n        "
                                                                       "'status': 'INCOMPLETE', "
                                                                       "'profile_author': "
                                                                       'identity(author_raw),\\n        '
                                                                       "'cold_receipt': identity(cold_raw), "
                                                                       "'generation_index': "
                                                                       'identity(index_raw),\\n        '
                                                                       "'source_contract': "
                                                                       'identity(contract_raw),\\n        '
                                                                       "'whole_public_runtime_qualified': "
                                                                       "False, 'production_activated': "
                                                                       'False}\\n    try:\\n        '
                                                                       "require(index.get('schema') == "
                                                                       "'hepta.hia.native-cold-generation-index.v1'\\n                "
                                                                       "and index.get('source_head') == "
                                                                       'expected_commit\\n                '
                                                                       "and len(index.get('generations', "
                                                                       '[])) == 3,\\n                '
                                                                       "'original native generation location "
                                                                       'index required for profile '
                                                                       "authoring')\\n        # This "
                                                                       'candidate grants no admission. The '
                                                                       'original reader below must\\n        '
                                                                       '# validate all generations, all '
                                                                       'sources, every phase and both '
                                                                       'journals.\\n        image = '
                                                                       "Path(index['generations'][-1]['produced_image'])\\n        "
                                                                       'require(image.is_absolute(), '
                                                                       "'original cold compiler path must be "
                                                                       "absolute')\\n        native = "
                                                                       "contract['native_cold_qualification']\\n        "
                                                                       'catalog = '
                                                                       "native['phase_plan_catalog']\\n        "
                                                                       'require(type(catalog) is list and '
                                                                       "catalog, 'complete original cold "
                                                                       "phase catalog required')\\n        "
                                                                       "profile = {'schema': "
                                                                       "'hepta.runtime.public-hia-service-compiler.v1',\\n            "
                                                                       "'source_commit': expected_commit, "
                                                                       "'source_tree': "
                                                                       'expected_tree,\\n            '
                                                                       "'compiler': "
                                                                       'identity(read_regular(image)),\\n            '
                                                                       "'native_cold': {\\n                "
                                                                       "'source_count': "
                                                                       'len(expected_sources),\\n                '
                                                                       "'phase_count': "
                                                                       'len(catalog),\\n                '
                                                                       "'node_count': sum(row['node_count'] "
                                                                       'for row in '
                                                                       'catalog),\\n                '
                                                                       "'qualification_wall_limit_seconds': "
                                                                       "native['qualification_wall_limit_seconds'],\\n                "
                                                                       "'cleanup_wall_limit_seconds': "
                                                                       "native['cleanup_wall_limit_seconds']},\\n            "
                                                                       "'compile_entry': "
                                                                       "'tools.qualify_hia_selfhost.compile_stage',\\n            "
                                                                       "'source_capacity': 1 << 20, "
                                                                       "'output_capacity': 1 << "
                                                                       '20,\\n            '
                                                                       "'workspace_capacity': 1 << 20, "
                                                                       "'legacy_runtime_compiler_changed': "
                                                                       'False,\\n            '
                                                                       "'service_runtime_python_required': "
                                                                       'False}\\n        private = output / '
                                                                       "'candidate-runtime'\\n        "
                                                                       '(private / '
                                                                       "'native').mkdir(mode=0o700, "
                                                                       'parents=True)\\n        '
                                                                       'write_json(private / PROFILE, '
                                                                       'profile)\\n        area = output / '
                                                                       "'complete-cold-admission'\\n        "
                                                                       'area.mkdir(mode=0o700)\\n        '
                                                                       'admitted = '
                                                                       'CurrentServiceCompiler(private, '
                                                                       'source, cold, area)\\n        '
                                                                       'admitted._recheck()\\n        '
                                                                       'require(admitted.inputs.sources == '
                                                                       'expected_sources,\\n                '
                                                                       "'complete native exported source map "
                                                                       'differs from contract plus contract '
                                                                       "document')\\n        "
                                                                       'require(read_regular(author_path) == '
                                                                       'author_raw and read_regular(cold) == '
                                                                       'cold_raw\\n                and '
                                                                       'read_regular(index_path) == '
                                                                       'index_raw and '
                                                                       'read_regular(contract_path) == '
                                                                       'contract_raw,\\n                '
                                                                       "'profile authoring inputs changed "
                                                                       'during complete cold '
                                                                       "admission')\\n        target = "
                                                                       'output / '
                                                                       "'public_hia_service_compiler.json'\\n        "
                                                                       'write_json(target, '
                                                                       'profile)\\n        '
                                                                       "outcome.update(status='COMPLETE_ORIGINAL_COLD_PROFILE_ADMITTED',\\n            "
                                                                       'source_identity=admitted.source_identity, '
                                                                       'profile=identity(read_regular(target)),\\n            '
                                                                       'profile_path=str(target), '
                                                                       "compiler=profile['compiler'],\\n            "
                                                                       "native_cold=profile['native_cold'],\\n            "
                                                                       'complete_original_cold_admission_executed=True,\\n            '
                                                                       "complete_physical_phase_readback=admitted.authority['original_physical_phase_readback'],\\n            "
                                                                       'admission=identity(read_regular(area '
                                                                       '/ '
                                                                       "'COMPILER_ADMISSION.json')),\\n            "
                                                                       'source_bytes_executed_directly=True)\\n        '
                                                                       'return outcome\\n    except '
                                                                       'BaseException:\\n        '
                                                                       "outcome['error'] = "
                                                                       'traceback.format_exc()\\n        '
                                                                       'raise\\n    finally:\\n        '
                                                                       'write_json(output / '
                                                                       "'PROFILE_AUTHOR.json', "
                                                                       'outcome)\\n\\n\\ndef '
                                                                       'construct(runtime, source, cold, '
                                                                       'output, *, '
                                                                       'compiler_profile=PROFILE,\\n              '
                                                                       "external_sources='native/public_hia_service_external_sources.json',\\n              "
                                                                       'g3_baseline=None, '
                                                                       'g3_generations=None):\\n    output = '
                                                                       'Path(output).absolute()\\n    '
                                                                       'require(output.parent.resolve(strict=True) '
                                                                       '== output.parent and not '
                                                                       'output.exists(),\\n            '
                                                                       "'fresh canonical current compiler "
                                                                       'construction directory '
                                                                       "required')\\n    "
                                                                       'output.mkdir(mode=0o700)\\n    '
                                                                       'started = time.monotonic_ns()\\n    '
                                                                       "outcome = {'schema': "
                                                                       "'hepta.runtime.current-service-construction.v1', "
                                                                       "'status': "
                                                                       "'INCOMPLETE',\\n               "
                                                                       "'legacy_runtime_compiler_changed': "
                                                                       'False, '
                                                                       "'whole_public_runtime_qualified': "
                                                                       'False}\\n    compiler = None\\n    '
                                                                       'try:\\n        builder_name = '
                                                                       'selected_service_builder(Path(runtime).absolute(), '
                                                                       'external_sources)\\n        '
                                                                       'builder_path = '
                                                                       'Path(runtime).absolute() / '
                                                                       'builder_name\\n        builder_raw = '
                                                                       'read_regular(builder_path)\\n        '
                                                                       'selected = '
                                                                       'json.loads(read_regular(selected_profile_path(Path(runtime).absolute(), '
                                                                       'compiler_profile)),\\n                              '
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       "if selected['schema'] == "
                                                                       "'hepta.runtime.public-hia-service-compiler.v2':\\n            "
                                                                       'require(g3_baseline is not None and '
                                                                       'g3_generations is not '
                                                                       'None,\\n                    '
                                                                       "'explicit current G3 profile "
                                                                       'requires its complete baseline and '
                                                                       "generations')\\n            compiler "
                                                                       '= '
                                                                       'current_g3_module(runtime).compiler_type(compiler_api())(\\n                '
                                                                       'runtime, source, cold, output, '
                                                                       'compiler_profile=compiler_profile,\\n                '
                                                                       'g3_baseline=g3_baseline, '
                                                                       'g3_generations=g3_generations)\\n        '
                                                                       'else:\\n            '
                                                                       'require(g3_baseline is None and '
                                                                       'g3_generations is '
                                                                       "None,\\n                    'legacy "
                                                                       'single-compiler profile cannot '
                                                                       "consume G3 lineage')\\n            "
                                                                       'compiler = '
                                                                       'CurrentServiceCompiler(\\n                '
                                                                       'runtime, source, cold, output, '
                                                                       'compiler_profile=compiler_profile)\\n        '
                                                                       'require(compiler.runtime / '
                                                                       'builder_name == builder_path, '
                                                                       "'selected service builder root "
                                                                       "differs')\\n        builder = "
                                                                       "load_module('hia_current_complete_service_builder', "
                                                                       'builder_path)\\n        '
                                                                       'require(read_regular(builder_path) '
                                                                       "== builder_raw, 'selected service "
                                                                       'builder changed during '
                                                                       "loading')\\n        target, report = "
                                                                       'builder.build_service(compiler.runtime, '
                                                                       'compiler, '
                                                                       'output,\\n                                              '
                                                                       'external_sources=external_sources)\\n        '
                                                                       'require(read_regular(builder_path) '
                                                                       "== builder_raw, 'selected service "
                                                                       'builder changed during '
                                                                       "construction')\\n        "
                                                                       'compiler._recheck()\\n        '
                                                                       'write_json(output / '
                                                                       "'LOADED_COMPILER_SOURCES.json', "
                                                                       'compiler.loaded_sources())\\n        '
                                                                       "outcome.update(status='ACTUAL_COMPLETE_SOURCE_NATIVE_PASS', "
                                                                       'executable=str(target),\\n            '
                                                                       'executable_pin=identity(read_regular(target)), '
                                                                       'compiler=(compiler.bootstrap()\\n                '
                                                                       "if selected['schema'] == "
                                                                       "'hepta.runtime.public-hia-service-compiler.v2' "
                                                                       'else '
                                                                       "compiler.profile['compiler']),\\n            "
                                                                       'compiler_dependency=compiler.identity, '
                                                                       "fresh_compile_count=report['fresh_compile_count'],\\n            "
                                                                       "fresh_role_count=report['fresh_role_count'], "
                                                                       "runtime_hia_image_instances=report['runtime_hia_image_instances'],\\n            "
                                                                       "service_report='public-hia-service-fresh/build.json',\\n            "
                                                                       'service_report_pin=identity(read_regular(output '
                                                                       '/ '
                                                                       "'public-hia-service-fresh/build.json')))\\n        "
                                                                       'return outcome\\n    except '
                                                                       'BaseException:\\n        '
                                                                       "outcome['error'] = "
                                                                       'traceback.format_exc()\\n        '
                                                                       'raise\\n    finally:\\n        if '
                                                                       'compiler is not None and '
                                                                       "selected['schema'] == "
                                                                       "'hepta.runtime.public-hia-service-compiler.v2':\\n            "
                                                                       'compiler.close_session()\\n        '
                                                                       "outcome['elapsed_ns'] = "
                                                                       'time.monotonic_ns() - '
                                                                       'started\\n        write_json(output '
                                                                       "/ 'RESULT.json', "
                                                                       'outcome)\\n\\n\\ndef '
                                                                       'build_fresh_service(root, '
                                                                       'current_hepta, cold_receipt, folder, '
                                                                       '*, '
                                                                       'compiler_profile=PROFILE,\\n                        '
                                                                       "external_sources='native/public_hia_service_external_sources.json',\\n                        "
                                                                       'g3_baseline=None, '
                                                                       'g3_generations=None):\\n    '
                                                                       '\\"\\"\\"Isolate current compiler '
                                                                       "modules from the public graph's old "
                                                                       'compiler.\\"\\"\\"\\n    root, '
                                                                       'source, cold = '
                                                                       '(Path(value).absolute() for value in '
                                                                       '(root, current_hepta, '
                                                                       'cold_receipt))\\n    '
                                                                       'selected_profile_path(root, '
                                                                       'compiler_profile)\\n    '
                                                                       'selected_profile_path(root, '
                                                                       'external_sources)\\n    '
                                                                       'require((g3_baseline is None) == '
                                                                       "(g3_generations is None), 'both "
                                                                       'complete G3 lineage directories are '
                                                                       "required')\\n    area = "
                                                                       'Path(folder).absolute() / '
                                                                       "'public-hia-current-compiler'\\n    "
                                                                       'require(area.parent.resolve(strict=True) '
                                                                       '== area.parent and not '
                                                                       "area.exists(),\\n            'fresh "
                                                                       'current service compiler dependency '
                                                                       "output required')\\n    "
                                                                       'area.mkdir(mode=0o700)\\n    names = '
                                                                       '(SELF, BUILDER, '
                                                                       'compiler_profile)\\n    builder_name '
                                                                       '= selected_service_builder(root, '
                                                                       'external_sources)\\n    if '
                                                                       'builder_name != BUILDER:\\n        '
                                                                       'names += (builder_name,)\\n    if '
                                                                       'external_sources != '
                                                                       "'native/public_hia_service_external_sources.json':\\n        "
                                                                       'names += (external_sources,)\\n    '
                                                                       'if g3_baseline is not '
                                                                       'None:\\n        names += '
                                                                       "('scripts/public_hia_service_g3.py',\\n            "
                                                                       "'scripts/service_current_g3/current_consumer_admission.py',\\n            "
                                                                       "'scripts/service_current_g3/run_current_consumer.py',\\n            "
                                                                       "'scripts/service_current_g3/run_current_source_slot_bridge.py',\\n            "
                                                                       "'scripts/service_current_g3/test_current_consumer_bindings.py',\\n            "
                                                                       "'scripts/service_word64/project_word64_workspace.py',\\n            "
                                                                       "'scripts/service_word64/project_word64_v1.py',\\n            "
                                                                       "'scripts/service_bulk/project_buffer_fill_range.py')\\n    "
                                                                       'source_inputs = {name: '
                                                                       'identity(read_regular(root / name)) '
                                                                       'for name in names}\\n    command = '
                                                                       "[sys.executable, '-I', '-B', "
                                                                       "str(root / SELF), '--runtime', "
                                                                       'str(root),\\n               '
                                                                       "'--hepta', str(source), '--cold', "
                                                                       "str(cold), '--output', str(area / "
                                                                       "'construction')]\\n    if "
                                                                       'compiler_profile != '
                                                                       'PROFILE:\\n        command += '
                                                                       "['--compiler-profile', "
                                                                       'compiler_profile]\\n    if '
                                                                       'external_sources != '
                                                                       "'native/public_hia_service_external_sources.json':\\n        "
                                                                       "command += ['--external-sources', "
                                                                       'external_sources]\\n    if '
                                                                       'g3_baseline is not None:\\n        '
                                                                       "command += ['--g3-baseline', "
                                                                       'str(Path(g3_baseline).absolute()),\\n                    '
                                                                       "'--g3-generations', "
                                                                       'str(Path(g3_generations).absolute())]\\n    '
                                                                       "process = {'command': command, "
                                                                       "'status': 'RUNNING', "
                                                                       "'isolated_compiler_interpreter': "
                                                                       'True,\\n               '
                                                                       "'parent_compiler_package_reused': "
                                                                       "False, 'source_inputs': "
                                                                       'source_inputs}\\n    started = '
                                                                       'time.monotonic_ns()\\n    '
                                                                       'try:\\n        # Preserve original '
                                                                       'compiler/observer ownership and '
                                                                       'per-call deadlines.\\n        # The '
                                                                       'enclosing public build retains its '
                                                                       'own original CI job '
                                                                       'deadline.\\n        with (area / '
                                                                       "'construction.stdout').open('xb') as "
                                                                       'stdout, (area / '
                                                                       "'construction.stderr').open('xb') as "
                                                                       'stderr:\\n            result = '
                                                                       'subprocess.run(command, cwd=root, '
                                                                       'stdin=subprocess.DEVNULL,\\n                                    '
                                                                       'stdout=stdout, stderr=stderr, '
                                                                       'check=False)\\n        '
                                                                       'process.update(returncode=result.returncode, '
                                                                       "status='PASS' if result.returncode "
                                                                       "== 0 else 'FAIL')\\n        "
                                                                       'require(result.returncode == 0, '
                                                                       "'current native service construction "
                                                                       'failed; see complete '
                                                                       "receipt')\\n        "
                                                                       'require(all(identity(read_regular(root '
                                                                       '/ name)) == expected for name, '
                                                                       'expected in '
                                                                       'source_inputs.items()),\\n                '
                                                                       "'current compiler adapter sources "
                                                                       'changed during '
                                                                       "construction')\\n        outcome = "
                                                                       'json.loads(read_regular(area / '
                                                                       "'construction/RESULT.json'), "
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       "require(outcome['status'] == "
                                                                       "'ACTUAL_COMPLETE_SOURCE_NATIVE_PASS'\\n                "
                                                                       "and outcome['fresh_compile_count'] "
                                                                       '== 64 and '
                                                                       "outcome['fresh_role_count'] == "
                                                                       '24\\n                and '
                                                                       "outcome['runtime_hia_image_instances'] "
                                                                       "== 61,\\n                'complete "
                                                                       'service construction domain '
                                                                       "differs')\\n        target = "
                                                                       "Path(outcome['executable'])\\n        "
                                                                       'require(target.is_relative_to(area / '
                                                                       "'construction') and "
                                                                       'identity(read_regular(target)) == '
                                                                       "outcome['executable_pin'],\\n                "
                                                                       "'complete current service executable "
                                                                       "differs')\\n        report_path = "
                                                                       "area / 'construction' / "
                                                                       "outcome['service_report']\\n        "
                                                                       'raw = '
                                                                       'read_regular(report_path)\\n        '
                                                                       'require(identity(raw) == '
                                                                       "outcome['service_report_pin'], "
                                                                       "'current service report "
                                                                       "differs')\\n        report = "
                                                                       'json.loads(raw, '
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       "require(report['executable'] == "
                                                                       "outcome['executable_pin'], 'current "
                                                                       'service output binding '
                                                                       "differs')\\n        "
                                                                       "report['current_compiler_construction'] "
                                                                       '= outcome\\n        return target, '
                                                                       'report\\n    except '
                                                                       'BaseException:\\n        '
                                                                       "process['error'] = "
                                                                       'traceback.format_exc()\\n        '
                                                                       'raise\\n    finally:\\n        '
                                                                       "process['elapsed_ns'] = "
                                                                       'time.monotonic_ns() - '
                                                                       'started\\n        for name in '
                                                                       "('stdout', 'stderr'):\\n            "
                                                                       "path = area / ('construction.' + "
                                                                       'name)\\n            if '
                                                                       'path.exists():\\n                '
                                                                       'process[name] = '
                                                                       'identity(read_regular(path))\\n        '
                                                                       "write_json(area / 'PROCESS.json', "
                                                                       'process)\\n\\n\\nif __name__ == '
                                                                       "'__main__':\\n    parser = "
                                                                       'argparse.ArgumentParser(description=__doc__)\\n    '
                                                                       "for name in ('runtime', 'hepta', "
                                                                       "'cold', 'output'):\\n        "
                                                                       "parser.add_argument('--' + name, "
                                                                       'type=Path, required=True)\\n    '
                                                                       "parser.add_argument('--author-profile', "
                                                                       "action='store_true')\\n    "
                                                                       "parser.add_argument('--expected-hepta-commit')\\n    "
                                                                       "parser.add_argument('--expected-hepta-tree')\\n    "
                                                                       "parser.add_argument('--compiler-profile', "
                                                                       'default=PROFILE,\\n                        '
                                                                       "help='explicit named profile under "
                                                                       "Runtime native/')\\n    "
                                                                       "parser.add_argument('--external-sources', "
                                                                       "default='native/public_hia_service_external_sources.json',\\n                        "
                                                                       "help='explicit same-compiler service "
                                                                       'source manifest under Runtime '
                                                                       "native/')\\n    "
                                                                       "parser.add_argument('--g3-baseline', "
                                                                       'type=Path)\\n    '
                                                                       "parser.add_argument('--g3-generations', "
                                                                       'type=Path)\\n    args = '
                                                                       'parser.parse_args()\\n    if '
                                                                       'args.author_profile:\\n        if '
                                                                       '(args.compiler_profile != '
                                                                       'PROFILE\\n                or '
                                                                       'args.external_sources != '
                                                                       "'native/public_hia_service_external_sources.json'):\\n            "
                                                                       "parser.error('profile authoring "
                                                                       'derives a new profile from the '
                                                                       "complete cold receipt')\\n        if "
                                                                       'args.expected_hepta_commit is None '
                                                                       'or args.expected_hepta_tree is '
                                                                       'None:\\n            '
                                                                       "parser.error('profile authoring "
                                                                       'requires an explicit current Hepta '
                                                                       "commit and tree')\\n        result = "
                                                                       'author_profile(args.runtime, '
                                                                       'args.hepta, args.cold, '
                                                                       'args.output,\\n            '
                                                                       'expected_commit=args.expected_hepta_commit, '
                                                                       'expected_tree=args.expected_hepta_tree,\\n            '
                                                                       'g3_baseline=args.g3_baseline, '
                                                                       'g3_generations=args.g3_generations)\\n    '
                                                                       'else:\\n        result = '
                                                                       'construct(args.runtime, args.hepta, '
                                                                       'args.cold, '
                                                                       'args.output,\\n            '
                                                                       'compiler_profile=args.compiler_profile, '
                                                                       'external_sources=args.external_sources,\\n            '
                                                                       'g3_baseline=args.g3_baseline, '
                                                                       'g3_generations=args.g3_generations)\\n    '
                                                                       'print(json.dumps(result, '
                                                                       'sort_keys=True), flush=True)\\n",\n'
                                                                       '        "# Copyright 2026 '
                                                                       'TrillionniumFoundation; '
                                                                       'SPDX-License-Identifier: '
                                                                       'Apache-2.0\\n\\"\\"\\"Compile the '
                                                                       'complete v9 HIA service with its '
                                                                       'admitted current native '
                                                                       'compiler.\\n\\nThe public graph '
                                                                       'keeps its separate, unchanged d3e '
                                                                       'compiler contract. '
                                                                       'This\\nconstructor admits the '
                                                                       'current compiler through the '
                                                                       'original complete cold\\nreader and '
                                                                       'every physical phase '
                                                                       'archive/journal. An isolated '
                                                                       'interpreter then\\ninvokes its '
                                                                       'original native compile_stage for '
                                                                       'all 64 service images. Neither\\nan '
                                                                       'old service ELF nor a schema '
                                                                       'substitution can supply a '
                                                                       'component.\\n\\"\\"\\"\\nfrom '
                                                                       '__future__ import '
                                                                       'annotations\\n\\nimport '
                                                                       'argparse\\nimport hashlib\\nimport '
                                                                       'json\\nimport os\\nfrom pathlib '
                                                                       'import Path\\nimport re\\nimport '
                                                                       'stat\\nimport subprocess\\nimport '
                                                                       'sys\\nimport time\\nimport '
                                                                       'traceback\\nimport '
                                                                       'types\\n\\nPROFILE = '
                                                                       "'native/public_hia_service_compiler.json'\\nBUILDER "
                                                                       '= '
                                                                       "'scripts/public_hia_service_external.py'\\nSELF "
                                                                       '= '
                                                                       "'scripts/public_hia_service_compiler.py'\\nCURRENT_1419_EXTERNAL "
                                                                       '= '
                                                                       "'native/public_hia_service_current_1419_sources.json'\\nCURRENT_1419_BUILDER "
                                                                       '= '
                                                                       "'scripts/public_hia_service_external_1419.py'\\nCURRENT_1419_SOURCE "
                                                                       "= {\\n    'reviewed_source': "
                                                                       "'1419c7764ec2dbcb469ed55aa0055104289b3b2a',\\n    "
                                                                       "'reviewed_source_tree': "
                                                                       "'85021805cc3e41da710240f8bab73e0318441852',\\n    "
                                                                       "'retained_prefix': "
                                                                       "'authoring/public_hia_service_current_1419',\\n    "
                                                                       "'schema': "
                                                                       "'hepta.runtime.public-hia-service-external-sources.v2',\\n    "
                                                                       "'profile': "
                                                                       "'current-core-twelve-tool-v1',\\n}\\n\\n\\ndef "
                                                                       'require(value, reason):\\n    if not '
                                                                       'value:\\n        raise '
                                                                       'ValueError(reason)\\n\\n\\ndef '
                                                                       'unique(pairs):\\n    result = '
                                                                       '{}\\n    for name, value in '
                                                                       'pairs:\\n        require(name not in '
                                                                       "result, 'duplicate JSON key: ' + "
                                                                       'name)\\n        result[name] = '
                                                                       'value\\n    return '
                                                                       'result\\n\\n\\ndef '
                                                                       'identity(raw):\\n    return '
                                                                       "{'bytes': len(raw), 'sha256': "
                                                                       'hashlib.sha256(raw).hexdigest()}\\n\\n\\ndef '
                                                                       'read_regular(path):\\n    path = '
                                                                       'Path(path)\\n    before = '
                                                                       'path.lstat()\\n    '
                                                                       'require(path.resolve(strict=True) == '
                                                                       'path and '
                                                                       'stat.S_ISREG(before.st_mode)\\n            '
                                                                       "and before.st_nlink == 1, 'ordinary "
                                                                       "single-link input required: ' + "
                                                                       "str(path))\\n    fields = ('st_dev', "
                                                                       "'st_ino', 'st_mode', 'st_nlink', "
                                                                       "'st_size', 'st_mtime_ns', "
                                                                       "'st_ctime_ns')\\n    stamp = lambda "
                                                                       'info: tuple(getattr(info, name) for '
                                                                       'name in fields)\\n    # The checked '
                                                                       'path may be replaced before open. '
                                                                       'Pin the descriptor and\\n    # '
                                                                       'refuse a replacement FIFO without '
                                                                       'waiting for a writer.\\n    '
                                                                       'descriptor = os.open(path, '
                                                                       'os.O_RDONLY | os.O_CLOEXEC | '
                                                                       'os.O_NOFOLLOW | os.O_NONBLOCK)\\n    '
                                                                       'try:\\n        '
                                                                       'require(stamp(os.fstat(descriptor)) '
                                                                       '== stamp(before),\\n                '
                                                                       "'input changed before read: ' + "
                                                                       'str(path))\\n        remaining, '
                                                                       'chunks = before.st_size + 1, '
                                                                       '[]\\n        while '
                                                                       'remaining:\\n            chunk = '
                                                                       'os.read(descriptor, min(remaining, '
                                                                       '1024 * 1024))\\n            if not '
                                                                       'chunk:\\n                '
                                                                       'break\\n            '
                                                                       'chunks.append(chunk)\\n            '
                                                                       'remaining -= len(chunk)\\n        '
                                                                       "raw = b''.join(chunks)\\n        "
                                                                       'require(len(raw) == '
                                                                       'before.st_size\\n                and '
                                                                       'stamp(os.fstat(descriptor)) == '
                                                                       'stamp(before)\\n                and '
                                                                       'stamp(path.lstat()) == '
                                                                       'stamp(before),\\n                '
                                                                       "'input changed during read: ' + "
                                                                       'str(path))\\n        return '
                                                                       'raw\\n    finally:\\n        '
                                                                       'os.close(descriptor)\\n\\n\\ndef '
                                                                       'read_source_member(root, row, '
                                                                       'kind_reason, source_reason):\\n    '
                                                                       'metadata, raw_name = '
                                                                       "row.split(b'\\\\t', 1)\\n    mode, "
                                                                       'kind, blob = metadata.split()\\n    '
                                                                       "require(kind == b'blob' and mode in "
                                                                       "(b'100644', b'100755'), "
                                                                       'kind_reason)\\n    name = '
                                                                       "raw_name.decode('utf-8')\\n    raw = "
                                                                       'read_regular(root / name)\\n    '
                                                                       "require(hashlib.sha1(b'blob ' + "
                                                                       "str(len(raw)).encode() + b'\\\\0' + "
                                                                       'raw).hexdigest() == '
                                                                       'blob.decode()\\n            and '
                                                                       'bool((root / name).stat().st_mode & '
                                                                       '0o111) == (mode == '
                                                                       "b'100755'),\\n            "
                                                                       'source_reason + name)\\n    return '
                                                                       "name, {**identity(raw), 'mode': "
                                                                       "mode.decode(), 'git_blob': "
                                                                       'blob.decode()}\\n\\n\\ndef '
                                                                       'source_reader_binding():\\n    '
                                                                       'return tuple((name, globals()[name], '
                                                                       'globals()[name].__code__)\\n                 '
                                                                       "for name in ('read_source_member', "
                                                                       "'read_regular', 'require', "
                                                                       "'identity'))\\n\\n\\ndef "
                                                                       'write_json(path, value):\\n    with '
                                                                       "path.open('x') as stream:\\n        "
                                                                       'json.dump(value, stream, '
                                                                       'sort_keys=True, indent=2, '
                                                                       'allow_nan=False)\\n        '
                                                                       "stream.write('\\\\n')\\n\\n\\ndef "
                                                                       'load_module(name, path):\\n    raw = '
                                                                       'read_regular(path)\\n    module = '
                                                                       'types.ModuleType(name)\\n    '
                                                                       'module.__file__ = str(path)\\n    '
                                                                       "exec(compile(raw, str(path), 'exec', "
                                                                       'dont_inherit=True), '
                                                                       'module.__dict__)\\n    return '
                                                                       'module\\n\\n\\nclass '
                                                                       'SourceBoundCompilerModules:\\n    '
                                                                       '\\"\\"\\"Execute admitted compiler '
                                                                       'modules directly from their bound '
                                                                       'source bytes.\\"\\"\\"\\n\\n    def '
                                                                       '__init__(self, root, '
                                                                       'sources):\\n        self.root, '
                                                                       'self.sources = root, '
                                                                       'sources\\n        self.module_paths, '
                                                                       'self.executed = {}, {}\\n\\n    '
                                                                       '@staticmethod\\n    def '
                                                                       'owns(name):\\n        return name in '
                                                                       "('hepta', 'tools') or "
                                                                       "name.startswith(('hepta.', "
                                                                       "'tools.'))\\n\\n    def "
                                                                       'find_spec(self, fullname, path=None, '
                                                                       'target=None):\\n        if not '
                                                                       'self.owns(fullname):\\n            '
                                                                       'return None\\n        from '
                                                                       'importlib.util import '
                                                                       'spec_from_loader\\n        relative '
                                                                       "= fullname.replace('.', "
                                                                       "'/')\\n        package = relative + "
                                                                       "'/__init__.py'\\n        if package "
                                                                       'in self.sources:\\n            '
                                                                       'relative, is_package = package, '
                                                                       "True\\n        elif relative + '.py' "
                                                                       'in self.sources:\\n            '
                                                                       'relative, is_package = relative + '
                                                                       "'.py', False\\n        elif fullname "
                                                                       "== 'tools':\\n            spec = "
                                                                       'spec_from_loader(fullname, '
                                                                       'loader=None, '
                                                                       'is_package=True)\\n            '
                                                                       'spec.submodule_search_locations = '
                                                                       '[str(self.root / '
                                                                       "'tools')]\\n            return "
                                                                       'spec\\n        else:\\n            '
                                                                       "raise ModuleNotFoundError('unbound "
                                                                       "current compiler import: ' + "
                                                                       'fullname)\\n        require(target '
                                                                       "is None, 'current compiler module "
                                                                       "reload is not admitted')\\n        "
                                                                       'self.module_paths[fullname] = '
                                                                       'relative\\n        return '
                                                                       'spec_from_loader(fullname, self, '
                                                                       'origin=str(self.root / '
                                                                       'relative),\\n                                '
                                                                       'is_package=is_package)\\n\\n    def '
                                                                       'create_module(self, spec):\\n        '
                                                                       'return None\\n\\n    def '
                                                                       'exec_module(self, module):\\n        '
                                                                       'relative = '
                                                                       'self.module_paths[module.__name__]\\n        '
                                                                       'path = self.root / '
                                                                       'relative\\n        raw = '
                                                                       'read_regular(path)\\n        '
                                                                       'require(identity(raw) == {key: '
                                                                       'self.sources[relative][key]\\n                                  '
                                                                       "for key in ('bytes', "
                                                                       "'sha256')},\\n                "
                                                                       "'compiler module changed before "
                                                                       "source execution: ' + "
                                                                       'relative)\\n        module.__file__ '
                                                                       '= str(path)\\n        '
                                                                       'self.executed[module.__name__] = '
                                                                       '(relative, module)\\n        '
                                                                       "exec(compile(raw, str(path), 'exec', "
                                                                       'dont_inherit=True), '
                                                                       'module.__dict__)\\n\\n    def '
                                                                       'install(self):\\n        require(not '
                                                                       'any(self.owns(name) for name in '
                                                                       'sys.modules),\\n                '
                                                                       "'current compiler package was loaded "
                                                                       "before source admission')\\n        "
                                                                       'sys.meta_path.insert(0, '
                                                                       'self)\\n\\n\\ndef '
                                                                       'selected_profile_path(runtime, '
                                                                       'name):\\n    \\"\\"\\"Select one '
                                                                       'explicit named profile inside the '
                                                                       'Runtime source tree.\\"\\"\\"\\n    '
                                                                       'require(type(name) is '
                                                                       'str\\n            and '
                                                                       "re.fullmatch(r'native/[a-z][a-z0-9_]{0,127}\\\\.json', "
                                                                       'name) is not None,\\n            '
                                                                       "'compiler profile must be a named "
                                                                       "native source file')\\n    return "
                                                                       'Path(runtime) / name\\n\\n\\ndef '
                                                                       'selected_service_builder(runtime, '
                                                                       'external_sources):\\n    '
                                                                       '\\"\\"\\"Select the separately named '
                                                                       '1419 domain before any native '
                                                                       'construction.\\"\\"\\"\\n    '
                                                                       'selected_profile_path(runtime, '
                                                                       'external_sources)\\n    if '
                                                                       'external_sources != '
                                                                       'CURRENT_1419_EXTERNAL:\\n        '
                                                                       'return BUILDER\\n    path = '
                                                                       'selected_profile_path(runtime, '
                                                                       'external_sources)\\n    raw = '
                                                                       'read_regular(path)\\n    manifest = '
                                                                       'json.loads(raw, '
                                                                       'object_pairs_hook=unique)\\n    '
                                                                       'require(type(manifest) is '
                                                                       'dict\\n            and '
                                                                       'all(manifest.get(key) == value for '
                                                                       'key, value in '
                                                                       'CURRENT_1419_SOURCE.items()),\\n            '
                                                                       "'explicit 1419 service source domain "
                                                                       "differs')\\n    "
                                                                       'require(read_regular(path) == raw, '
                                                                       "'selected service source changed "
                                                                       "during selection')\\n    return "
                                                                       'CURRENT_1419_BUILDER\\n\\n\\nclass '
                                                                       'CurrentServiceCompiler:\\n    '
                                                                       '\\"\\"\\"A source-bound cold '
                                                                       'compiler adapter, separate from '
                                                                       'legacy '
                                                                       'NativeBuild.\\"\\"\\"\\n\\n    def '
                                                                       '__init__(self, runtime, source, '
                                                                       'cold, area, *, '
                                                                       'compiler_profile=PROFILE):\\n        '
                                                                       'self.runtime = '
                                                                       'Path(runtime).absolute()\\n        '
                                                                       'self.hepta = '
                                                                       'Path(source).absolute()\\n        '
                                                                       'self.cold = '
                                                                       'Path(cold).absolute()\\n        '
                                                                       'self.area = '
                                                                       'Path(area).absolute()\\n        '
                                                                       'self.root = self.area / '
                                                                       "'modules-build'\\n        "
                                                                       'require(self.runtime.resolve(strict=True) '
                                                                       '== self.runtime\\n                '
                                                                       'and self.hepta.resolve(strict=True) '
                                                                       '== self.hepta,\\n                '
                                                                       "'canonical runtime and compiler "
                                                                       'source directories '
                                                                       "required')\\n        "
                                                                       'self.profile_path = '
                                                                       'selected_profile_path(self.runtime, '
                                                                       'compiler_profile)\\n        '
                                                                       'self.profile_raw = '
                                                                       'read_regular(self.profile_path)\\n        '
                                                                       'self.profile = '
                                                                       'json.loads(self.profile_raw, '
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       "require(self.profile['schema'] == "
                                                                       "'hepta.runtime.public-hia-service-compiler.v1'\\n                "
                                                                       "and self.profile['compile_entry'] == "
                                                                       "'tools.qualify_hia_selfhost.compile_stage'\\n                "
                                                                       'and [self.profile[k] for k in '
                                                                       "('source_capacity', "
                                                                       "'output_capacity', "
                                                                       "'workspace_capacity')]\\n                    "
                                                                       '== [1 << 20] * 3,\\n                '
                                                                       "'current compiler source or original "
                                                                       "capacity profile differs')\\n        "
                                                                       'self.source_identity = '
                                                                       'self.git_identity()\\n        '
                                                                       'self.sources = '
                                                                       'self.read_source_tree()\\n        '
                                                                       'self.source_loader = '
                                                                       'SourceBoundCompilerModules(self.hepta, '
                                                                       'self.sources)\\n        '
                                                                       'self.source_loader.install()\\n        '
                                                                       'sys.dont_write_bytecode = '
                                                                       'True\\n        from '
                                                                       'tools.hia_cold_compiler import '
                                                                       'read_cold_build_inputs\\n        '
                                                                       'from tools.hia_native_cold_chain '
                                                                       'import '
                                                                       'retained_evidence_pin\\n        from '
                                                                       'tools.qualify_hia_selfhost import '
                                                                       'compile_stage\\n        from '
                                                                       'hepta.hia_agent_assembly import '
                                                                       'assemble_program\\n        '
                                                                       'self.compile_stage = '
                                                                       'compile_stage\\n        '
                                                                       'self.assemble_program = '
                                                                       'assemble_program\\n        '
                                                                       'self.inputs = '
                                                                       'read_cold_build_inputs(self.cold)\\n        '
                                                                       'limits = '
                                                                       "self.profile['native_cold']\\n        "
                                                                       'require(self.inputs.native and '
                                                                       'self.inputs.source_head == '
                                                                       "self.profile['source_commit']\\n                "
                                                                       'and len(self.inputs.sources) == '
                                                                       "limits['source_count'],\\n                "
                                                                       "'complete original native cold "
                                                                       "source admission differs')\\n        "
                                                                       'contract = '
                                                                       'json.loads(read_regular(self.hepta / '
                                                                       "'docs/HIA_SELFHOST_CORE_SUPPORT.json'),\\n                              "
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       'cold_contract = '
                                                                       "contract['native_cold_qualification']\\n        "
                                                                       'report = '
                                                                       'self.inputs.report\\n        '
                                                                       'require(all(cold_contract[key] == '
                                                                       'report[key] == '
                                                                       'limits[key]\\n                    '
                                                                       'for key in '
                                                                       "('qualification_wall_limit_seconds', "
                                                                       "'cleanup_wall_limit_seconds')),\\n                "
                                                                       "'original cold deadline or cleanup "
                                                                       "bound differs')\\n        catalog = "
                                                                       "{row['id']: row for row in "
                                                                       "cold_contract['phase_plan_catalog']}\\n        "
                                                                       'require(len(catalog) == '
                                                                       "len(report['phases']) == "
                                                                       "limits['phase_count']\\n                "
                                                                       "and sum(row['node_count'] for row in "
                                                                       "report['phases']) == "
                                                                       "limits['node_count'],\\n                "
                                                                       "'complete original cold phase or "
                                                                       "node domain differs')\\n        "
                                                                       'location = '
                                                                       'self.inputs.compiler.parent.parent.parent\\n        '
                                                                       'phases, seen = [], set()\\n        '
                                                                       'for row in '
                                                                       "report['phases']:\\n            name "
                                                                       "= row['id']\\n            "
                                                                       'require(name in catalog and name not '
                                                                       "in seen, 'duplicate or unknown cold "
                                                                       "phase')\\n            "
                                                                       'seen.add(name)\\n            '
                                                                       'require(all(row[key] == '
                                                                       'catalog[name][key]\\n                        '
                                                                       "for key in ('kind', 'family', "
                                                                       "'label', 'plan_sha256', "
                                                                       "'node_count'))\\n                    "
                                                                       "and row['returncode'] == 0 and "
                                                                       "row['nodes_retained'] == "
                                                                       "row['node_count']\\n                    "
                                                                       "and row['sealed'] is True and "
                                                                       "row['cleanup_complete'] is "
                                                                       'True,\\n                    '
                                                                       "'original complete cold phase "
                                                                       "admission differs: ' + "
                                                                       'name)\\n            archive = '
                                                                       "location / 'qualification' / (name + "
                                                                       "'.hiaqar')\\n            journal = "
                                                                       "location / 'qualification' / name / "
                                                                       "'evidence.hiaqj'\\n            "
                                                                       'archive_pin, journal_pin = '
                                                                       'retained_evidence_pin(archive), '
                                                                       'retained_evidence_pin(journal)\\n            '
                                                                       "require(archive_pin['sha256'] == "
                                                                       "row['archive_sha256']\\n                    "
                                                                       "and journal_pin['sha256'] == "
                                                                       "row['journal_sha256'],\\n                    "
                                                                       "'complete physical cold archive or "
                                                                       "journal differs: ' + "
                                                                       'name)\\n            '
                                                                       "phases.append({'id': name, "
                                                                       "'archive': {'path': str(archive), "
                                                                       '**archive_pin},\\n                           '
                                                                       "'journal': {'path': str(journal), "
                                                                       '**journal_pin}})\\n        '
                                                                       'require(seen == set(catalog), '
                                                                       "'complete cold phase coverage "
                                                                       "differs')\\n        self.compiler = "
                                                                       'self.inputs.compiler\\n        '
                                                                       'self.compiler_sha256 = '
                                                                       "self.profile['compiler']['sha256']\\n        "
                                                                       'require(identity(read_regular(self.compiler)) '
                                                                       '== '
                                                                       "self.profile['compiler'],\\n                "
                                                                       "'current cold compiler image "
                                                                       "differs')\\n        "
                                                                       'self.inputs.unchanged()\\n        '
                                                                       "self.authority = {'schema': "
                                                                       "'hepta.runtime.current-service-compiler-admission.v1',\\n            "
                                                                       "'source_identity': "
                                                                       'self.source_identity, '
                                                                       "'source_inputs': "
                                                                       'self.sources,\\n            '
                                                                       "'profile': "
                                                                       'identity(self.profile_raw), '
                                                                       "'cold_receipt': "
                                                                       'identity(read_regular(self.cold)),\\n            '
                                                                       "'compiler': "
                                                                       "self.profile['compiler'], "
                                                                       "'original_complete_admission_executed': "
                                                                       'True,\\n            '
                                                                       "'original_physical_phase_readback': "
                                                                       "phases, 'cold_limits': "
                                                                       'limits,\\n            '
                                                                       "'loaded_compiler_sources': "
                                                                       'self.loaded_sources(),\\n            '
                                                                       "'source_bytes_executed_directly': "
                                                                       'True,\\n            '
                                                                       "'legacy_runtime_compiler_changed': "
                                                                       'False, '
                                                                       "'whole_public_runtime_qualified': "
                                                                       'False}\\n        '
                                                                       'write_json(self.area / '
                                                                       "'COMPILER_ADMISSION.json', "
                                                                       'self.authority)\\n        '
                                                                       "self.identity = {'commit': "
                                                                       "self.profile['source_commit'], "
                                                                       "'tree': "
                                                                       "self.profile['source_tree'],\\n            "
                                                                       "'admission': "
                                                                       'identity(read_regular(self.area / '
                                                                       "'COMPILER_ADMISSION.json')),\\n            "
                                                                       "'native_cold_source_count': "
                                                                       "limits['source_count']}\\n        "
                                                                       'self.root.mkdir(mode=0o700)\\n\\n    '
                                                                       'def git(self, *arguments):\\n        '
                                                                       'return '
                                                                       "subprocess.check_output(['/usr/bin/git', "
                                                                       "'--no-replace-objects', '-C', "
                                                                       'str(self.hepta),\\n            '
                                                                       '*arguments], env=dict(os.environ, '
                                                                       "GIT_NO_LAZY_FETCH='1', "
                                                                       "GIT_OPTIONAL_LOCKS='0'), "
                                                                       'timeout=30)\\n\\n    def '
                                                                       'git_identity(self):\\n        result '
                                                                       "= {'commit': self.git('rev-parse', "
                                                                       "'HEAD').strip().decode(),\\n                  "
                                                                       "'tree': self.git('rev-parse', "
                                                                       "'HEAD^{tree}').strip().decode(),\\n                  "
                                                                       "'tracked_status': self.git('status', "
                                                                       "'--porcelain=v1', "
                                                                       "'--untracked-files=no').strip().decode()}\\n        "
                                                                       "require(result == {'commit': "
                                                                       "self.profile['source_commit'], "
                                                                       "'tree': "
                                                                       "self.profile['source_tree'],\\n                           "
                                                                       "'tracked_status': ''}, 'current "
                                                                       'compiler checkout identity '
                                                                       "differs')\\n        return "
                                                                       'result\\n\\n    def '
                                                                       'read_source_tree(self):\\n        '
                                                                       'contract_path = '
                                                                       "'docs/HIA_SELFHOST_CORE_SUPPORT.json'\\n        "
                                                                       'contract = '
                                                                       'json.loads(read_regular(self.hepta / '
                                                                       'contract_path), '
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       'closure = '
                                                                       "contract['source_identity']['files']\\n        "
                                                                       'require(isinstance(closure, dict) '
                                                                       'and all(isinstance(name, '
                                                                       'str)\\n                and not '
                                                                       "Path(name).is_absolute() and '..' "
                                                                       'not in Path(name).parts for name in '
                                                                       "closure),\\n                'invalid "
                                                                       'complete compiler source '
                                                                       "closure')\\n        tree = "
                                                                       "self.git('ls-tree', '-rz', 'HEAD', "
                                                                       "'--', 'hepta', 'tools', "
                                                                       "'examples/hia_bootstrap',\\n                        "
                                                                       'contract_path, '
                                                                       "'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',\\n                        "
                                                                       "*(':(literal)' + name for name in "
                                                                       'closure))\\n        result = '
                                                                       '{}\\n        for name, member in '
                                                                       'self.read_source_rows(tree, '
                                                                       "'compiler source tree kind "
                                                                       "differs',\\n                "
                                                                       "'compiler physical source or mode "
                                                                       "differs from Git: '):\\n            "
                                                                       'result[name] = member\\n        '
                                                                       'require(result and '
                                                                       'all(result.get(name, '
                                                                       "{}).get('sha256') == "
                                                                       'expected\\n                               '
                                                                       'for name, expected in '
                                                                       'closure.items()),\\n                '
                                                                       "'complete current compiler contract "
                                                                       "source closure differs')\\n        "
                                                                       'return result\\n\\n    def '
                                                                       'read_source_rows(self, tree, '
                                                                       'kind_reason, '
                                                                       'source_reason):\\n        rows = '
                                                                       'tuple(row for row in '
                                                                       "tree.split(b'\\\\0') if "
                                                                       'row)\\n        if hasattr(self, '
                                                                       "'_source_read_pool'):\\n            "
                                                                       'require(self._source_read_pool is '
                                                                       'self._source_read_pool_bound,\\n                    '
                                                                       "'compiler source read owner "
                                                                       "changed')\\n            return "
                                                                       'self._source_read_pool.read_sources(self.hepta, '
                                                                       'rows, kind_reason, '
                                                                       'source_reason)\\n        return '
                                                                       'tuple(read_source_member(self.hepta, '
                                                                       'row, kind_reason, source_reason) for '
                                                                       'row in rows)\\n\\n    def '
                                                                       'loaded_sources(self):\\n        '
                                                                       'result = {}\\n        for name, '
                                                                       'module in '
                                                                       'sorted(sys.modules.items()):\\n            '
                                                                       "if name == 'hepta' or "
                                                                       "name.startswith('hepta.') or name == "
                                                                       "'tools' or "
                                                                       "name.startswith('tools.'):\\n                "
                                                                       'filename = getattr(module, '
                                                                       "'__file__', None)\\n                "
                                                                       'if not '
                                                                       'filename:\\n                    '
                                                                       'continue\\n                path = '
                                                                       'Path(filename).resolve(strict=True)\\n                '
                                                                       'require(path.is_relative_to(self.hepta), '
                                                                       "'loaded compiler module escaped its "
                                                                       "source root')\\n                "
                                                                       'relative = '
                                                                       'str(path.relative_to(self.hepta))\\n                '
                                                                       'require(self.source_loader.executed.get(name) '
                                                                       '== (relative, '
                                                                       'module),\\n                        '
                                                                       "'compiler package did not execute "
                                                                       'its admitted source '
                                                                       "bytes')\\n                raw = "
                                                                       'read_regular(path)\\n                '
                                                                       'require(relative in self.sources and '
                                                                       'identity(raw) '
                                                                       '==\\n                        {key: '
                                                                       'self.sources[relative][key] for key '
                                                                       "in ('bytes', "
                                                                       "'sha256')},\\n                        "
                                                                       "'loaded compiler module differs from "
                                                                       'complete admitted '
                                                                       "source')\\n                "
                                                                       'result[relative] = '
                                                                       'self.sources[relative]\\n        '
                                                                       'return result\\n\\n    def '
                                                                       'bootstrap(self):\\n        '
                                                                       'require(identity(read_regular(self.compiler)) '
                                                                       '== '
                                                                       "self.profile['compiler'],\\n                "
                                                                       "'admitted compiler "
                                                                       "changed')\\n        return "
                                                                       'self.compiler\\n\\n    def '
                                                                       '_recheck(self):\\n        '
                                                                       'self.inputs.unchanged()\\n        '
                                                                       'require(self.git_identity() == '
                                                                       'self.source_identity and '
                                                                       'self.read_source_tree() == '
                                                                       'self.sources\\n                and '
                                                                       'read_regular(self.profile_path) == '
                                                                       'self.profile_raw,\\n                '
                                                                       "'complete current compiler source "
                                                                       'changed during '
                                                                       "construction')\\n        "
                                                                       'self.bootstrap()\\n        '
                                                                       'self.loaded_sources()\\n\\n    def '
                                                                       'compile(self, name, source_path, '
                                                                       'standalone=None, '
                                                                       "buffer_profile='history.v1'):\\n        "
                                                                       'require(type(name) is str and '
                                                                       "re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,63}', "
                                                                       'name)\\n                and '
                                                                       'standalone is None and '
                                                                       'buffer_profile == '
                                                                       "'history.v1',\\n                "
                                                                       "'unsupported current service "
                                                                       "compiler invocation')\\n        path "
                                                                       '= '
                                                                       'Path(source_path).resolve(strict=True)\\n        '
                                                                       'source = '
                                                                       'read_regular(path)\\n        '
                                                                       "require(path.suffix == '.hepta' and "
                                                                       '0 < len(source) <= '
                                                                       "self.profile['source_capacity'],\\n                "
                                                                       "'source exceeds original native "
                                                                       "compiler capacity')\\n        "
                                                                       'document = '
                                                                       'self.assemble_program(source).as_dict()\\n        '
                                                                       'entry = '
                                                                       "document['functions'][0]\\n        "
                                                                       "require([p['type'] for p in "
                                                                       "entry['params']] == ['readbuf', "
                                                                       "'mutbuf', "
                                                                       "'mutbuf']\\n                and "
                                                                       "entry['returns'] == ['u32'] and not "
                                                                       "document.get('exports'),\\n                "
                                                                       "'complete service component entry "
                                                                       "ABI differs')\\n        folder = "
                                                                       'self.root / name\\n        '
                                                                       'folder.mkdir(mode=0o700)\\n        '
                                                                       '(folder / (name + '
                                                                       "'.hepta')).write_bytes(source)\\n        "
                                                                       'compiler_raw = '
                                                                       'read_regular(self.bootstrap())\\n        '
                                                                       'image, receipt = '
                                                                       "self.compile_stage(folder, 'module', "
                                                                       'self.compiler, source)\\n        raw '
                                                                       '= read_regular(image)\\n        '
                                                                       'require(0 < len(raw) <= '
                                                                       "self.profile['output_capacity'] and "
                                                                       'not '
                                                                       "raw.startswith(b'\\\\x7fELF')\\n                "
                                                                       'and read_regular(path) == source and '
                                                                       'read_regular(self.compiler) == '
                                                                       'compiler_raw,\\n                '
                                                                       "'complete native compiler result or "
                                                                       "input custody differs')\\n        "
                                                                       "manifest = {'schema': "
                                                                       "'hepta.runtime.native-module.v1', "
                                                                       "'name': name,\\n            'abi': "
                                                                       "'hepta.runtime.borrowed-bytes.linux-x86_64.v1', "
                                                                       "'target': "
                                                                       "'linux-x86_64',\\n            "
                                                                       "'compiler_commit': "
                                                                       "self.profile['source_commit'], "
                                                                       "'compiler_sha256': "
                                                                       'self.compiler_sha256,\\n            '
                                                                       "'source': name + '.hepta', "
                                                                       "'source_sha256': "
                                                                       "identity(source)['sha256'],\\n            "
                                                                       "'image': image.name, 'image_sha256': "
                                                                       "identity(raw)['sha256'],\\n            "
                                                                       "'input_capacity': 128 << 20, "
                                                                       "'output_capacity': 128 << 20, "
                                                                       "'workspace_capacity': 256 << "
                                                                       "20,\\n            'buffer_profile': "
                                                                       "'history.v1', 'qualification': "
                                                                       "'original_native_cold_admission', "
                                                                       "'standalone': None}\\n        "
                                                                       "write_json(folder / 'build.json', "
                                                                       "{'compile_receipt': "
                                                                       'receipt,\\n                   '
                                                                       "'compiler_dependency': "
                                                                       'self.identity, '
                                                                       "'whole_runtime_replaced': "
                                                                       'False})\\n        write_json(folder '
                                                                       "/ 'manifest.json', "
                                                                       'manifest)\\n        return folder / '
                                                                       "'manifest.json'\\n\\n\\ndef "
                                                                       'current_g3_module(runtime):\\n    '
                                                                       '\\"\\"\\"Load the explicit service '
                                                                       'adapter without changing the legacy '
                                                                       'constructor.\\"\\"\\"\\n    return '
                                                                       "load_module('hia_complete_current_service_g3', "
                                                                       'Path(runtime).absolute() / '
                                                                       "'scripts/public_hia_service_g3.py')\\n\\n\\ndef "
                                                                       'compiler_api():\\n    return '
                                                                       'types.SimpleNamespace(CurrentServiceCompiler=CurrentServiceCompiler,\\n        '
                                                                       'SourceBoundCompilerModules=SourceBoundCompilerModules, '
                                                                       'PROFILE=PROFILE,\\n        '
                                                                       'selected_profile_path=selected_profile_path, '
                                                                       'read_regular=read_regular, '
                                                                       'write_json=write_json,\\n        '
                                                                       'read_source_member=read_source_member, '
                                                                       'source_reader_binding=source_reader_binding)\\n\\n\\ndef '
                                                                       'author_profile(runtime, source, '
                                                                       'cold, output, *, expected_commit, '
                                                                       'expected_tree,\\n                   '
                                                                       'g3_baseline=None, '
                                                                       'g3_generations=None):\\n    '
                                                                       '\\"\\"\\"Derive the service profile '
                                                                       'only after the complete original '
                                                                       'cold gate.\\"\\"\\"\\n    '
                                                                       'require((g3_baseline is None) == '
                                                                       "(g3_generations is None), 'both "
                                                                       'complete G3 lineage directories are '
                                                                       "required')\\n    if g3_baseline is "
                                                                       'not None:\\n        return '
                                                                       'current_g3_module(runtime).author_profile(compiler_api(), '
                                                                       'runtime, source, cold, '
                                                                       'output,\\n            '
                                                                       'expected_commit=expected_commit, '
                                                                       'expected_tree=expected_tree,\\n            '
                                                                       'g3_baseline=g3_baseline, '
                                                                       'g3_generations=g3_generations)\\n    '
                                                                       'runtime, source, cold, output = '
                                                                       '(Path(value).absolute()\\n                                    '
                                                                       'for value in (runtime, source, cold, '
                                                                       'output))\\n    '
                                                                       'require(source.resolve(strict=True) '
                                                                       '== source\\n            and '
                                                                       'runtime.resolve(strict=True) == '
                                                                       'runtime\\n            and '
                                                                       'output.parent.resolve(strict=True) '
                                                                       '== output.parent\\n            and '
                                                                       "not output.exists(), 'fresh "
                                                                       'canonical profile authoring inputs '
                                                                       "required')\\n    require(not "
                                                                       'output.is_relative_to(runtime) and '
                                                                       'not '
                                                                       'output.is_relative_to(source),\\n            '
                                                                       "'profile authoring output must be "
                                                                       "outside both source trees')\\n    "
                                                                       "require(re.fullmatch(r'[0-9a-f]{40}', "
                                                                       'expected_commit) is not '
                                                                       'None\\n            and '
                                                                       "re.fullmatch(r'[0-9a-f]{40}', "
                                                                       'expected_tree) is not '
                                                                       "None,\\n            'profile author "
                                                                       'requires an explicitly locked source '
                                                                       "commit/tree')\\n    "
                                                                       'output.mkdir(mode=0o700)\\n    '
                                                                       'author_path = runtime / SELF\\n    '
                                                                       'author_raw = '
                                                                       'read_regular(author_path)\\n    '
                                                                       'cold_raw = read_regular(cold)\\n    '
                                                                       'index_path = '
                                                                       "cold.with_suffix('.generations.json')\\n    "
                                                                       'index_raw = '
                                                                       'read_regular(index_path)\\n    '
                                                                       'contract_path = source / '
                                                                       "'docs/HIA_SELFHOST_CORE_SUPPORT.json'\\n    "
                                                                       'contract_raw = '
                                                                       'read_regular(contract_path)\\n    '
                                                                       'contract = json.loads(contract_raw, '
                                                                       'object_pairs_hook=unique)\\n    '
                                                                       'expected_sources = '
                                                                       "dict(contract['source_identity']['files'])\\n    "
                                                                       "require('docs/HIA_SELFHOST_CORE_SUPPORT.json' "
                                                                       'not in '
                                                                       "expected_sources,\\n            'the "
                                                                       'source contract cannot contain its '
                                                                       "own recursive digest')\\n    "
                                                                       "expected_sources['docs/HIA_SELFHOST_CORE_SUPPORT.json'] "
                                                                       '= '
                                                                       "identity(contract_raw)['sha256']\\n    "
                                                                       'index = json.loads(index_raw, '
                                                                       'object_pairs_hook=unique)\\n    '
                                                                       "outcome = {'schema': "
                                                                       "'hepta.runtime.current-service-compiler-profile-author.v1',\\n        "
                                                                       "'status': 'INCOMPLETE', "
                                                                       "'profile_author': "
                                                                       'identity(author_raw),\\n        '
                                                                       "'cold_receipt': identity(cold_raw), "
                                                                       "'generation_index': "
                                                                       'identity(index_raw),\\n        '
                                                                       "'source_contract': "
                                                                       'identity(contract_raw),\\n        '
                                                                       "'whole_public_runtime_qualified': "
                                                                       "False, 'production_activated': "
                                                                       'False}\\n    try:\\n        '
                                                                       "require(index.get('schema') == "
                                                                       "'hepta.hia.native-cold-generation-index.v1'\\n                "
                                                                       "and index.get('source_head') == "
                                                                       'expected_commit\\n                '
                                                                       "and len(index.get('generations', "
                                                                       '[])) == 3,\\n                '
                                                                       "'original native generation location "
                                                                       'index required for profile '
                                                                       "authoring')\\n        # This "
                                                                       'candidate grants no admission. The '
                                                                       'original reader below must\\n        '
                                                                       '# validate all generations, all '
                                                                       'sources, every phase and both '
                                                                       'journals.\\n        image = '
                                                                       "Path(index['generations'][-1]['produced_image'])\\n        "
                                                                       'require(image.is_absolute(), '
                                                                       "'original cold compiler path must be "
                                                                       "absolute')\\n        native = "
                                                                       "contract['native_cold_qualification']\\n        "
                                                                       'catalog = '
                                                                       "native['phase_plan_catalog']\\n        "
                                                                       'require(type(catalog) is list and '
                                                                       "catalog, 'complete original cold "
                                                                       "phase catalog required')\\n        "
                                                                       "profile = {'schema': "
                                                                       "'hepta.runtime.public-hia-service-compiler.v1',\\n            "
                                                                       "'source_commit': expected_commit, "
                                                                       "'source_tree': "
                                                                       'expected_tree,\\n            '
                                                                       "'compiler': "
                                                                       'identity(read_regular(image)),\\n            '
                                                                       "'native_cold': {\\n                "
                                                                       "'source_count': "
                                                                       'len(expected_sources),\\n                '
                                                                       "'phase_count': "
                                                                       'len(catalog),\\n                '
                                                                       "'node_count': sum(row['node_count'] "
                                                                       'for row in '
                                                                       'catalog),\\n                '
                                                                       "'qualification_wall_limit_seconds': "
                                                                       "native['qualification_wall_limit_seconds'],\\n                "
                                                                       "'cleanup_wall_limit_seconds': "
                                                                       "native['cleanup_wall_limit_seconds']},\\n            "
                                                                       "'compile_entry': "
                                                                       "'tools.qualify_hia_selfhost.compile_stage',\\n            "
                                                                       "'source_capacity': 1 << 20, "
                                                                       "'output_capacity': 1 << "
                                                                       '20,\\n            '
                                                                       "'workspace_capacity': 1 << 20, "
                                                                       "'legacy_runtime_compiler_changed': "
                                                                       'False,\\n            '
                                                                       "'service_runtime_python_required': "
                                                                       'False}\\n        private = output / '
                                                                       "'candidate-runtime'\\n        "
                                                                       '(private / '
                                                                       "'native').mkdir(mode=0o700, "
                                                                       'parents=True)\\n        '
                                                                       'write_json(private / PROFILE, '
                                                                       'profile)\\n        area = output / '
                                                                       "'complete-cold-admission'\\n        "
                                                                       'area.mkdir(mode=0o700)\\n        '
                                                                       'admitted = '
                                                                       'CurrentServiceCompiler(private, '
                                                                       'source, cold, area)\\n        '
                                                                       'admitted._recheck()\\n        '
                                                                       'require(admitted.inputs.sources == '
                                                                       'expected_sources,\\n                '
                                                                       "'complete native exported source map "
                                                                       'differs from contract plus contract '
                                                                       "document')\\n        "
                                                                       'require(read_regular(author_path) == '
                                                                       'author_raw and read_regular(cold) == '
                                                                       'cold_raw\\n                and '
                                                                       'read_regular(index_path) == '
                                                                       'index_raw and '
                                                                       'read_regular(contract_path) == '
                                                                       'contract_raw,\\n                '
                                                                       "'profile authoring inputs changed "
                                                                       'during complete cold '
                                                                       "admission')\\n        target = "
                                                                       'output / '
                                                                       "'public_hia_service_compiler.json'\\n        "
                                                                       'write_json(target, '
                                                                       'profile)\\n        '
                                                                       "outcome.update(status='COMPLETE_ORIGINAL_COLD_PROFILE_ADMITTED',\\n            "
                                                                       'source_identity=admitted.source_identity, '
                                                                       'profile=identity(read_regular(target)),\\n            '
                                                                       'profile_path=str(target), '
                                                                       "compiler=profile['compiler'],\\n            "
                                                                       "native_cold=profile['native_cold'],\\n            "
                                                                       'complete_original_cold_admission_executed=True,\\n            '
                                                                       "complete_physical_phase_readback=admitted.authority['original_physical_phase_readback'],\\n            "
                                                                       'admission=identity(read_regular(area '
                                                                       '/ '
                                                                       "'COMPILER_ADMISSION.json')),\\n            "
                                                                       'source_bytes_executed_directly=True)\\n        '
                                                                       'return outcome\\n    except '
                                                                       'BaseException:\\n        '
                                                                       "outcome['error'] = "
                                                                       'traceback.format_exc()\\n        '
                                                                       'raise\\n    finally:\\n        '
                                                                       'write_json(output / '
                                                                       "'PROFILE_AUTHOR.json', "
                                                                       'outcome)\\n\\n\\ndef '
                                                                       'construct(runtime, source, cold, '
                                                                       'output, *, '
                                                                       'compiler_profile=PROFILE,\\n              '
                                                                       "external_sources='native/public_hia_service_external_sources.json',\\n              "
                                                                       'g3_baseline=None, '
                                                                       'g3_generations=None):\\n    output = '
                                                                       'Path(output).absolute()\\n    '
                                                                       'require(output.parent.resolve(strict=True) '
                                                                       '== output.parent and not '
                                                                       'output.exists(),\\n            '
                                                                       "'fresh canonical current compiler "
                                                                       'construction directory '
                                                                       "required')\\n    "
                                                                       'output.mkdir(mode=0o700)\\n    '
                                                                       'started = time.monotonic_ns()\\n    '
                                                                       "outcome = {'schema': "
                                                                       "'hepta.runtime.current-service-construction.v1', "
                                                                       "'status': "
                                                                       "'INCOMPLETE',\\n               "
                                                                       "'legacy_runtime_compiler_changed': "
                                                                       'False, '
                                                                       "'whole_public_runtime_qualified': "
                                                                       'False}\\n    compiler = None\\n    '
                                                                       'try:\\n        builder_name = '
                                                                       'selected_service_builder(Path(runtime).absolute(), '
                                                                       'external_sources)\\n        '
                                                                       'builder_path = '
                                                                       'Path(runtime).absolute() / '
                                                                       'builder_name\\n        builder_raw = '
                                                                       'read_regular(builder_path)\\n        '
                                                                       'selected = '
                                                                       'json.loads(read_regular(selected_profile_path(Path(runtime).absolute(), '
                                                                       'compiler_profile)),\\n                              '
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       "if selected['schema'] == "
                                                                       "'hepta.runtime.public-hia-service-compiler.v2':\\n            "
                                                                       'require(g3_baseline is not None and '
                                                                       'g3_generations is not '
                                                                       'None,\\n                    '
                                                                       "'explicit current G3 profile "
                                                                       'requires its complete baseline and '
                                                                       "generations')\\n            compiler "
                                                                       '= '
                                                                       'current_g3_module(runtime).compiler_type(compiler_api())(\\n                '
                                                                       'runtime, source, cold, output, '
                                                                       'compiler_profile=compiler_profile,\\n                '
                                                                       'g3_baseline=g3_baseline, '
                                                                       'g3_generations=g3_generations)\\n        '
                                                                       'else:\\n            '
                                                                       'require(g3_baseline is None and '
                                                                       'g3_generations is '
                                                                       "None,\\n                    'legacy "
                                                                       'single-compiler profile cannot '
                                                                       "consume G3 lineage')\\n            "
                                                                       'compiler = '
                                                                       'CurrentServiceCompiler(\\n                '
                                                                       'runtime, source, cold, output, '
                                                                       'compiler_profile=compiler_profile)\\n        '
                                                                       'require(compiler.runtime / '
                                                                       'builder_name == builder_path, '
                                                                       "'selected service builder root "
                                                                       "differs')\\n        builder = "
                                                                       "load_module('hia_current_complete_service_builder', "
                                                                       'builder_path)\\n        '
                                                                       'require(read_regular(builder_path) '
                                                                       "== builder_raw, 'selected service "
                                                                       'builder changed during '
                                                                       "loading')\\n        target, report = "
                                                                       'builder.build_service(compiler.runtime, '
                                                                       'compiler, '
                                                                       'output,\\n                                              '
                                                                       'external_sources=external_sources)\\n        '
                                                                       'require(read_regular(builder_path) '
                                                                       "== builder_raw, 'selected service "
                                                                       'builder changed during '
                                                                       "construction')\\n        "
                                                                       'compiler._recheck()\\n        '
                                                                       'write_json(output / '
                                                                       "'LOADED_COMPILER_SOURCES.json', "
                                                                       'compiler.loaded_sources())\\n        '
                                                                       "outcome.update(status='ACTUAL_COMPLETE_SOURCE_NATIVE_PASS', "
                                                                       'executable=str(target),\\n            '
                                                                       'executable_pin=identity(read_regular(target)), '
                                                                       'compiler=(compiler.bootstrap()\\n                '
                                                                       "if selected['schema'] == "
                                                                       "'hepta.runtime.public-hia-service-compiler.v2' "
                                                                       'else '
                                                                       "compiler.profile['compiler']),\\n            "
                                                                       'compiler_dependency=compiler.identity, '
                                                                       "fresh_compile_count=report['fresh_compile_count'],\\n            "
                                                                       "fresh_role_count=report['fresh_role_count'], "
                                                                       "runtime_hia_image_instances=report['runtime_hia_image_instances'],\\n            "
                                                                       "service_report='public-hia-service-fresh/build.json',\\n            "
                                                                       'service_report_pin=identity(read_regular(output '
                                                                       '/ '
                                                                       "'public-hia-service-fresh/build.json')))\\n        "
                                                                       'return outcome\\n    except '
                                                                       'BaseException:\\n        '
                                                                       "outcome['error'] = "
                                                                       'traceback.format_exc()\\n        '
                                                                       'raise\\n    finally:\\n        if '
                                                                       'compiler is not None and '
                                                                       "selected['schema'] == "
                                                                       "'hepta.runtime.public-hia-service-compiler.v2':\\n            "
                                                                       'compiler.close_session()\\n        '
                                                                       "outcome['elapsed_ns'] = "
                                                                       'time.monotonic_ns() - '
                                                                       'started\\n        write_json(output '
                                                                       "/ 'RESULT.json', "
                                                                       'outcome)\\n\\n\\ndef '
                                                                       'build_fresh_service(root, '
                                                                       'current_hepta, cold_receipt, folder, '
                                                                       '*, '
                                                                       'compiler_profile=PROFILE,\\n                        '
                                                                       "external_sources='native/public_hia_service_external_sources.json',\\n                        "
                                                                       'g3_baseline=None, '
                                                                       'g3_generations=None):\\n    '
                                                                       '\\"\\"\\"Isolate current compiler '
                                                                       "modules from the public graph's old "
                                                                       'compiler.\\"\\"\\"\\n    root, '
                                                                       'source, cold = '
                                                                       '(Path(value).absolute() for value in '
                                                                       '(root, current_hepta, '
                                                                       'cold_receipt))\\n    '
                                                                       'selected_profile_path(root, '
                                                                       'compiler_profile)\\n    '
                                                                       'selected_profile_path(root, '
                                                                       'external_sources)\\n    '
                                                                       'require((g3_baseline is None) == '
                                                                       "(g3_generations is None), 'both "
                                                                       'complete G3 lineage directories are '
                                                                       "required')\\n    area = "
                                                                       'Path(folder).absolute() / '
                                                                       "'public-hia-current-compiler'\\n    "
                                                                       'require(area.parent.resolve(strict=True) '
                                                                       '== area.parent and not '
                                                                       "area.exists(),\\n            'fresh "
                                                                       'current service compiler dependency '
                                                                       "output required')\\n    "
                                                                       'area.mkdir(mode=0o700)\\n    names = '
                                                                       '(SELF, BUILDER, '
                                                                       'compiler_profile)\\n    builder_name '
                                                                       '= selected_service_builder(root, '
                                                                       'external_sources)\\n    if '
                                                                       'builder_name != BUILDER:\\n        '
                                                                       'names += (builder_name,)\\n    if '
                                                                       'external_sources != '
                                                                       "'native/public_hia_service_external_sources.json':\\n        "
                                                                       'names += (external_sources,)\\n    '
                                                                       'if g3_baseline is not '
                                                                       'None:\\n        names += '
                                                                       "('scripts/public_hia_service_g3.py',\\n            "
                                                                       "'scripts/service_current_g3/current_consumer_admission.py',\\n            "
                                                                       "'scripts/service_current_g3/run_current_consumer.py',\\n            "
                                                                       "'scripts/service_current_g3/run_current_source_slot_bridge.py',\\n            "
                                                                       "'scripts/service_current_g3/test_current_consumer_bindings.py',\\n            "
                                                                       "'scripts/service_word64/project_word64_workspace.py',\\n            "
                                                                       "'scripts/service_word64/project_word64_v1.py',\\n            "
                                                                       "'scripts/service_bulk/project_buffer_fill_range.py')\\n    "
                                                                       'source_inputs = {name: '
                                                                       'identity(read_regular(root / name)) '
                                                                       'for name in names}\\n    command = '
                                                                       "[sys.executable, '-I', '-B', "
                                                                       "str(root / SELF), '--runtime', "
                                                                       'str(root),\\n               '
                                                                       "'--hepta', str(source), '--cold', "
                                                                       "str(cold), '--output', str(area / "
                                                                       "'construction')]\\n    if "
                                                                       'compiler_profile != '
                                                                       'PROFILE:\\n        command += '
                                                                       "['--compiler-profile', "
                                                                       'compiler_profile]\\n    if '
                                                                       'external_sources != '
                                                                       "'native/public_hia_service_external_sources.json':\\n        "
                                                                       "command += ['--external-sources', "
                                                                       'external_sources]\\n    if '
                                                                       'g3_baseline is not None:\\n        '
                                                                       "command += ['--g3-baseline', "
                                                                       'str(Path(g3_baseline).absolute()),\\n                    '
                                                                       "'--g3-generations', "
                                                                       'str(Path(g3_generations).absolute())]\\n    '
                                                                       "process = {'command': command, "
                                                                       "'status': 'RUNNING', "
                                                                       "'isolated_compiler_interpreter': "
                                                                       'True,\\n               '
                                                                       "'parent_compiler_package_reused': "
                                                                       "False, 'source_inputs': "
                                                                       'source_inputs}\\n    started = '
                                                                       'time.monotonic_ns()\\n    '
                                                                       'try:\\n        # Preserve original '
                                                                       'compiler/observer ownership and '
                                                                       'per-call deadlines.\\n        # The '
                                                                       'enclosing public build retains its '
                                                                       'own original CI job '
                                                                       'deadline.\\n        with (area / '
                                                                       "'construction.stdout').open('xb') as "
                                                                       'stdout, (area / '
                                                                       "'construction.stderr').open('xb') as "
                                                                       'stderr:\\n            result = '
                                                                       'subprocess.run(command, cwd=root, '
                                                                       'stdin=subprocess.DEVNULL,\\n                                    '
                                                                       'stdout=stdout, stderr=stderr, '
                                                                       'check=False)\\n        '
                                                                       'process.update(returncode=result.returncode, '
                                                                       "status='PASS' if result.returncode "
                                                                       "== 0 else 'FAIL')\\n        "
                                                                       'require(result.returncode == 0, '
                                                                       "'current native service construction "
                                                                       'failed; see complete '
                                                                       "receipt')\\n        "
                                                                       'require(all(identity(read_regular(root '
                                                                       '/ name)) == expected for name, '
                                                                       'expected in '
                                                                       'source_inputs.items()),\\n                '
                                                                       "'current compiler adapter sources "
                                                                       'changed during '
                                                                       "construction')\\n        outcome = "
                                                                       'json.loads(read_regular(area / '
                                                                       "'construction/RESULT.json'), "
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       "require(outcome['status'] == "
                                                                       "'ACTUAL_COMPLETE_SOURCE_NATIVE_PASS'\\n                "
                                                                       "and outcome['fresh_compile_count'] "
                                                                       '== 64 and '
                                                                       "outcome['fresh_role_count'] == "
                                                                       '24\\n                and '
                                                                       "outcome['runtime_hia_image_instances'] "
                                                                       "== 61,\\n                'complete "
                                                                       'service construction domain '
                                                                       "differs')\\n        target = "
                                                                       "Path(outcome['executable'])\\n        "
                                                                       'require(target.is_relative_to(area / '
                                                                       "'construction') and "
                                                                       'identity(read_regular(target)) == '
                                                                       "outcome['executable_pin'],\\n                "
                                                                       "'complete current service executable "
                                                                       "differs')\\n        report_path = "
                                                                       "area / 'construction' / "
                                                                       "outcome['service_report']\\n        "
                                                                       'raw = '
                                                                       'read_regular(report_path)\\n        '
                                                                       'require(identity(raw) == '
                                                                       "outcome['service_report_pin'], "
                                                                       "'current service report "
                                                                       "differs')\\n        report = "
                                                                       'json.loads(raw, '
                                                                       'object_pairs_hook=unique)\\n        '
                                                                       "require(report['executable'] == "
                                                                       "outcome['executable_pin'], 'current "
                                                                       'service output binding '
                                                                       "differs')\\n        "
                                                                       "report['current_compiler_construction'] "
                                                                       '= outcome\\n        return target, '
                                                                       'report\\n    except '
                                                                       'BaseException:\\n        '
                                                                       "process['error'] = "
                                                                       'traceback.format_exc()\\n        '
                                                                       'raise\\n    finally:\\n        '
                                                                       "process['elapsed_ns'] = "
                                                                       'time.monotonic_ns() - '
                                                                       'started\\n        for name in '
                                                                       "('stdout', 'stderr'):\\n            "
                                                                       "path = area / ('construction.' + "
                                                                       'name)\\n            if '
                                                                       'path.exists():\\n                '
                                                                       'process[name] = '
                                                                       'identity(read_regular(path))\\n        '
                                                                       "write_json(area / 'PROCESS.json', "
                                                                       'process)\\n\\n\\nif __name__ == '
                                                                       "'__main__':\\n    parser = "
                                                                       'argparse.ArgumentParser(description=__doc__)\\n    '
                                                                       "for name in ('runtime', 'hepta', "
                                                                       "'cold', 'output'):\\n        "
                                                                       "parser.add_argument('--' + name, "
                                                                       'type=Path, required=True)\\n    '
                                                                       "parser.add_argument('--author-profile', "
                                                                       "action='store_true')\\n    "
                                                                       "parser.add_argument('--expected-hepta-commit')\\n    "
                                                                       "parser.add_argument('--expected-hepta-tree')\\n    "
                                                                       "parser.add_argument('--compiler-profile', "
                                                                       'default=PROFILE,\\n                        '
                                                                       "help='explicit named profile under "
                                                                       "Runtime native/')\\n    "
                                                                       "parser.add_argument('--external-sources', "
                                                                       "default='native/public_hia_service_external_sources.json',\\n                        "
                                                                       "help='explicit same-compiler service "
                                                                       'source manifest under Runtime '
                                                                       "native/')\\n    "
                                                                       "parser.add_argument('--g3-baseline', "
                                                                       'type=Path)\\n    '
                                                                       "parser.add_argument('--g3-generations', "
                                                                       'type=Path)\\n    args = '
                                                                       'parser.parse_args()\\n    if '
                                                                       'args.author_profile:\\n        if '
                                                                       '(args.compiler_profile != '
                                                                       'PROFILE\\n                or '
                                                                       'args.external_sources != '
                                                                       "'native/public_hia_service_external_sources.json'):\\n            "
                                                                       "parser.error('profile authoring "
                                                                       'derives a new profile from the '
                                                                       "complete cold receipt')\\n        if "
                                                                       'args.expected_hepta_commit is None '
                                                                       'or args.expected_hepta_tree is '
                                                                       'None:\\n            '
                                                                       "parser.error('profile authoring "
                                                                       'requires an explicit current Hepta '
                                                                       "commit and tree')\\n        result = "
                                                                       'author_profile(args.runtime, '
                                                                       'args.hepta, args.cold, '
                                                                       'args.output,\\n            '
                                                                       'expected_commit=args.expected_hepta_commit, '
                                                                       'expected_tree=args.expected_hepta_tree,\\n            '
                                                                       'g3_baseline=args.g3_baseline, '
                                                                       'g3_generations=args.g3_generations)\\n    '
                                                                       'else:\\n        result = '
                                                                       'construct(args.runtime, args.hepta, '
                                                                       'args.cold, '
                                                                       'args.output,\\n            '
                                                                       'compiler_profile=args.compiler_profile, '
                                                                       'external_sources=args.external_sources,\\n            '
                                                                       'g3_baseline=args.g3_baseline, '
                                                                       'g3_generations=args.g3_generations)\\n    '
                                                                       'print(json.dumps(result, '
                                                                       'sort_keys=True), flush=True)\\n"\n'
                                                                       '      ],\n'
                                                                       '      [\n'
                                                                       '        "import sys\\nimport '
                                                                       'time\\nimport traceback\\nimport '
                                                                       'types\\n\\nPROFILE = '
                                                                       "'native/public_hia_service_compiler.json'\\nBUILDER "
                                                                       '= '
                                                                       "'scripts/public_hia_service_external.py'\\nSELF "
                                                                       '= '
                                                                       '\'scripts/public_hia_service_compiler.py\'\\n",\n'
                                                                       '        "import sys\\nimport '
                                                                       'time\\nimport traceback\\nimport '
                                                                       'types\\nimport weakref\\n\\nPROFILE '
                                                                       '= '
                                                                       "'native/public_hia_service_compiler.json'\\nBUILDER "
                                                                       '= '
                                                                       "'scripts/public_hia_service_external.py'\\nSELF "
                                                                       '= '
                                                                       '\'scripts/public_hia_service_compiler.py\'\\n"\n'
                                                                       '      ],\n'
                                                                       '      [\n'
                                                                       '        "def identity(raw):\\n    '
                                                                       "return {'bytes': len(raw), 'sha256': "
                                                                       'hashlib.sha256(raw).hexdigest()}\\n\\n\\ndef '
                                                                       'read_regular(path):\\n    path = '
                                                                       'Path(path)\\n    before = '
                                                                       'path.lstat()\\n    '
                                                                       'require(path.resolve(strict=True) == '
                                                                       'path and '
                                                                       'stat.S_ISREG(before.st_mode)\\n",\n'
                                                                       '        "def identity(raw):\\n    '
                                                                       "return {'bytes': len(raw), 'sha256': "
                                                                       'hashlib.sha256(raw).hexdigest()}\\n\\n\\nclass '
                                                                       'SourceByteWitness:\\n    '
                                                                       '\\"\\"\\"Opaque capability for bytes '
                                                                       "actually hashed by this reader's "
                                                                       'issuer.\\"\\"\\"\\n    __slots__ = '
                                                                       "('__weakref__',)\\n\\n    def "
                                                                       '__new__(cls, raw):\\n        '
                                                                       'require(cls is SourceByteWitness, '
                                                                       "'exact source byte witness type "
                                                                       "required')\\n        return "
                                                                       'source_byte_witness(raw)\\n\\n\\ndef '
                                                                       '_source_byte_witness_helpers():\\n    '
                                                                       'witness_type = '
                                                                       'SourceByteWitness\\n    issued = '
                                                                       'weakref.WeakKeyDictionary()\\n\\n    '
                                                                       'def '
                                                                       'source_byte_witness(raw):\\n        '
                                                                       'require(type(raw) is bytes, '
                                                                       "'immutable source bytes required for "
                                                                       "digest retention')\\n        record "
                                                                       '= (os.getpid(), raw,\\n            '
                                                                       "hashlib.sha1(b'blob ' + "
                                                                       "str(len(raw)).encode() + b'\\\\0' + "
                                                                       'raw).hexdigest(),\\n            '
                                                                       'hashlib.sha256(raw).hexdigest())\\n        '
                                                                       'item = '
                                                                       'object.__new__(witness_type)\\n        '
                                                                       'issued[item] = record\\n        '
                                                                       'return item\\n\\n    def '
                                                                       'source_byte_match(item, '
                                                                       'raw):\\n        require(type(item) '
                                                                       'is witness_type and type(raw) is '
                                                                       "bytes,\\n                'original "
                                                                       'process-owned immutable source byte '
                                                                       "witness changed')\\n        record = "
                                                                       'issued.get(item)\\n        '
                                                                       'require(record is not None and '
                                                                       'record[0] == '
                                                                       'os.getpid(),\\n                '
                                                                       "'original process-owned immutable "
                                                                       'source byte witness '
                                                                       "changed')\\n        return "
                                                                       'record[2:] if raw == record[1] else '
                                                                       'None\\n\\n    return '
                                                                       'source_byte_witness, '
                                                                       'source_byte_match\\n\\n\\nsource_byte_witness, '
                                                                       'source_byte_match = '
                                                                       '_source_byte_witness_helpers()\\n\\n\\ndef '
                                                                       'read_regular(path):\\n    path = '
                                                                       'Path(path)\\n    before = '
                                                                       'path.lstat()\\n    '
                                                                       'require(path.resolve(strict=True) == '
                                                                       'path and '
                                                                       'stat.S_ISREG(before.st_mode)\\n"\n'
                                                                       '      ],\n'
                                                                       '      [\n'
                                                                       '        "    finally:\\n        '
                                                                       'os.close(descriptor)\\n\\n\\ndef '
                                                                       'read_source_member(root, row, '
                                                                       'kind_reason, source_reason):\\n    '
                                                                       'metadata, raw_name = '
                                                                       "row.split(b'\\\\t', 1)\\n    mode, "
                                                                       'kind, blob = metadata.split()\\n    '
                                                                       "require(kind == b'blob' and mode in "
                                                                       "(b'100644', b'100755'), "
                                                                       'kind_reason)\\n    name = '
                                                                       "raw_name.decode('utf-8')\\n    raw = "
                                                                       'read_regular(root / name)\\n    '
                                                                       "require(hashlib.sha1(b'blob ' + "
                                                                       "str(len(raw)).encode() + b'\\\\0' + "
                                                                       'raw).hexdigest() == '
                                                                       'blob.decode()\\n            and '
                                                                       'bool((root / name).stat().st_mode & '
                                                                       '0o111) == (mode == '
                                                                       "b'100755'),\\n            "
                                                                       'source_reason + name)\\n    return '
                                                                       "name, {**identity(raw), 'mode': "
                                                                       "mode.decode(), 'git_blob': "
                                                                       'blob.decode()}\\n\\n\\ndef '
                                                                       'source_reader_binding():\\n    '
                                                                       'return tuple((name, globals()[name], '
                                                                       'globals()[name].__code__)\\n                 '
                                                                       "for name in ('read_source_member', "
                                                                       "'read_regular', 'require', "
                                                                       "'identity'))\\n\\n\\ndef "
                                                                       'write_json(path, value):\\n    with '
                                                                       'path.open(\'x\') as stream:\\n",\n'
                                                                       '        "    finally:\\n        '
                                                                       'os.close(descriptor)\\n\\n\\ndef '
                                                                       'read_source_member(root, row, '
                                                                       'kind_reason, source_reason, *, '
                                                                       '_byte_witness=None, '
                                                                       '_retain_raw=False):\\n    metadata, '
                                                                       "raw_name = row.split(b'\\\\t', "
                                                                       '1)\\n    mode, kind, blob = '
                                                                       'metadata.split()\\n    require(kind '
                                                                       "== b'blob' and mode in (b'100644', "
                                                                       "b'100755'), kind_reason)\\n    name "
                                                                       "= raw_name.decode('utf-8')\\n    raw "
                                                                       '= read_regular(root / name)\\n    '
                                                                       'digests = '
                                                                       'source_byte_match(_byte_witness, '
                                                                       'raw) if _byte_witness is not None '
                                                                       'else None\\n    actual_blob = '
                                                                       '(digests[0] if digests is not None '
                                                                       "else\\n        hashlib.sha1(b'blob ' "
                                                                       "+ str(len(raw)).encode() + b'\\\\0' "
                                                                       '+ raw).hexdigest())\\n    '
                                                                       'require(actual_blob == '
                                                                       'blob.decode()\\n            and '
                                                                       'bool((root / name).stat().st_mode & '
                                                                       '0o111) == (mode == '
                                                                       "b'100755'),\\n            "
                                                                       'source_reason + name)\\n    member = '
                                                                       "({'bytes': len(raw), 'sha256': "
                                                                       'digests[1]} if digests is not None '
                                                                       'else identity(raw))\\n    result = '
                                                                       "name, {**member, 'mode': "
                                                                       "mode.decode(), 'git_blob': "
                                                                       'blob.decode()}\\n    return '
                                                                       '(*result, raw) if _retain_raw else '
                                                                       'result\\n\\n\\ndef '
                                                                       'source_reader_binding():\\n    '
                                                                       'return tuple((name, globals()[name], '
                                                                       'globals()[name].__code__)\\n                 '
                                                                       "for name in ('read_source_member', "
                                                                       "'read_regular', 'require', "
                                                                       "'identity',\\n                              "
                                                                       "'source_byte_witness', "
                                                                       "'source_byte_match'))\\n\\n\\ndef "
                                                                       'write_json(path, value):\\n    with '
                                                                       'path.open(\'x\') as stream:\\n"\n'
                                                                       '      ]\n'
                                                                       '    ],\n'
                                                                       '    "current": {\n'
                                                                       '      "bytes": 38655,\n'
                                                                       '      "git_blob": '
                                                                       '"5181b8c2b85ba4af08acd3202afa4ef61fcdb725",\n'
                                                                       '      "mode": 420,\n'
                                                                       '      "sha256": '
                                                                       '"cc9ce5e2e00129f9a039d95f889274e38114cc361c4bba698c30bc16f7f15fb5"\n'
                                                                       '    },\n'
                                                                       '    "current_path": '
                                                                       '"scripts/public_hia_service_compiler.py",\n'
                                                                       '    '
                                                                       '"native_failure_fallback_allowed": '
                                                                       'false,\n'
                                                                       '    "original": {\n'],
                ['        "    finally:\\n        os.close(descriptor)\\n\\n\\ndef read_source_member(root, row, kind_reason, source_reason):\\n    metadata, raw_name = row.split(b\'\\\\t\', 1)\\n    mode, kind, blob = metadata.split()\\n    require(kind == b\'blob\' and mode in (b\'100644\', b\'100755\'), kind_reason)\\n    name = raw_name.decode(\'utf-8\')\\n    raw = read_regular(root / name)\\n    require(hashlib.sha1(b\'blob \' + str(len(raw)).encode() + b\'\\\\0\' + raw).hexdigest() == blob.decode()\\n            and bool((root / name).stat().st_mode & 0o111) == (mode == b\'100755\'),\\n            source_reason + name)\\n    return name, {**identity(raw), \'mode\': mode.decode(), \'git_blob\': blob.decode()}\\n\\n\\ndef source_reader_binding():\\n    return tuple((name, globals()[name], globals()[name].__code__)\\n                 for name in (\'read_source_member\', \'read_regular\', \'require\', \'identity\'))\\n\\n\\ndef write_json(path, value):\\n    with path.open(\'x\') as stream:\\n",\n        "    finally:\\n        os.close(descriptor)\\n\\n\\ndef read_source_member(root, row, kind_reason, source_reason, *, _byte_witness=None, _retain_raw=False):\\n    metadata, raw_name = row.split(b\'\\\\t\', 1)\\n    mode, kind, blob = metadata.split()\\n    require(kind == b\'blob\' and mode in (b\'100644\', b\'100755\'), kind_reason)\\n    name = raw_name.decode(\'utf-8\')\\n    raw = read_regular(root / name)\\n    digests = source_byte_match(_byte_witness, raw) if _byte_witness is not None else None\\n    actual_blob = (digests[0] if digests is not None else\\n        hashlib.sha1(b\'blob \' + str(len(raw)).encode() + b\'\\\\0\' + raw).hexdigest())\\n    require(actual_blob == blob.decode()\\n            and bool((root / name).stat().st_mode & 0o111) == (mode == b\'100755\'),\\n            source_reason + name)\\n    member = ({\'bytes\': len(raw), \'sha256\': digests[1]} if digests is not None else identity(raw))\\n    result = name, {**member, \'mode\': mode.decode(), \'git_blob\': blob.decode()}\\n    return (*result, raw) if _retain_raw else result\\n\\n\\ndef source_reader_binding():\\n    return tuple((name, globals()[name], globals()[name].__code__)\\n                 for name in (\'read_source_member\', \'read_regular\', \'require\', \'identity\',\\n                              \'source_byte_witness\', \'source_byte_match\'))\\n\\n\\ndef write_json(path, value):\\n    with path.open(\'x\') as stream:\\n"\n      ]\n    ],\n    "current": {\n      "bytes": 38655,\n      "git_blob": "5181b8c2b85ba4af08acd3202afa4ef61fcdb725",\n      "mode": 420,\n      "sha256": "cc9ce5e2e00129f9a039d95f889274e38114cc361c4bba698c30bc16f7f15fb5"\n    },\n    "current_path": "scripts/public_hia_service_compiler.py",\n', '        "    finally:\\n        os.close(descriptor)\\n\\n\\ndef read_source_member(root, row, kind_reason, source_reason):\\n    metadata, raw_name = row.split(b\'\\\\t\', 1)\\n    mode, kind, blob = metadata.split()\\n    require(kind == b\'blob\' and mode in (b\'100644\', b\'100755\'), kind_reason)\\n    name = raw_name.decode(\'utf-8\')\\n    raw = read_regular(root / name)\\n    require(hashlib.sha1(b\'blob \' + str(len(raw)).encode() + b\'\\\\0\' + raw).hexdigest() == blob.decode()\\n            and bool((root / name).stat().st_mode & 0o111) == (mode == b\'100755\'),\\n            source_reason + name)\\n    return name, {**identity(raw), \'mode\': mode.decode(), \'git_blob\': blob.decode()}\\n\\n\\ndef source_reader_binding():\\n    return tuple((name, globals()[name], globals()[name].__code__)\\n                 for name in (\'read_source_member\', \'read_regular\', \'require\', \'identity\'))\\n\\n\\ndef write_json(path, value):\\n    with path.open(\'x\') as stream:\\n",\n        "    finally:\\n        os.close(descriptor)\\n\\n\\ndef read_source_member(root, row, kind_reason, source_reason, *, _byte_witness=None, _retain_raw=False):\\n    metadata, raw_name = row.split(b\'\\\\t\', 1)\\n    mode, kind, blob = metadata.split()\\n    require(kind == b\'blob\' and mode in (b\'100644\', b\'100755\'), kind_reason)\\n    name = raw_name.decode(\'utf-8\')\\n    raw = read_regular(root / name)\\n    digests = source_byte_match(_byte_witness, raw) if _byte_witness is not None else None\\n    actual_blob = (digests[0] if digests is not None else\\n        hashlib.sha1(b\'blob \' + str(len(raw)).encode() + b\'\\\\0\' + raw).hexdigest())\\n    require(actual_blob == blob.decode()\\n            and bool((root / name).stat().st_mode & 0o111) == (mode == b\'100755\'),\\n            source_reason + name)\\n    member = ({\'bytes\': len(raw), \'sha256\': digests[1]} if digests is not None else identity(raw))\\n    result = name, {**member, \'mode\': mode.decode(), \'git_blob\': blob.decode()}\\n    return (*result, raw) if _retain_raw else result\\n\\n\\ndef source_reader_binding():\\n    return tuple((name, globals()[name], globals()[name].__code__)\\n                 for name in (\'read_source_member\', \'read_regular\', \'require\', \'identity\',\\n                              \'source_byte_witness\', \'source_byte_match\'))\\n\\n\\ndef write_json(path, value):\\n    with path.open(\'x\') as stream:\\n"\n      ],\n      [\n        "        read_source_member=read_source_member, source_reader_binding=source_reader_binding)\\n",\n        "        read_source_member=read_source_member, source_reader_binding=source_reader_binding,\\n        source_byte_witness=source_byte_witness, source_byte_match=source_byte_match)\\n"\n      ]\n    ],\n    "current": {\n      "bytes": 38741,\n      "git_blob": "5bc185cd7945fca9fbd80c6149640ef6e5881679",\n      "mode": 420,\n      "sha256": "31f9df0a2f16f471070617b909f91793653dfa7d3512c5b5508088f0b84e3971"\n    },\n    "current_path": "scripts/public_hia_service_compiler.py",\n']]}}


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def restore(name, raw):
    if type(name) is not str or type(raw) is not bytes:
        raise ValueError('exact immutable digest source required')
    records = PRODUCTION if name in PRODUCTION else CONTROLS if name in CONTROLS else METADATA
    if name not in records:
        raise ValueError('unknown digest source inverse')
    row = records[name]
    if identity(raw) != row['after']:
        raise ValueError('complete digest successor source differs')
    text = raw.decode('utf-8')
    for before, after in reversed(row['edits']):
        if text.count(after) != 1:
            raise ValueError('unique complete digest source edit required')
        text = text.replace(after, before, 1)
    original = text.encode('utf-8')
    if identity(original) != row['before']:
        raise ValueError('whole digest source predecessor differs')
    return original
