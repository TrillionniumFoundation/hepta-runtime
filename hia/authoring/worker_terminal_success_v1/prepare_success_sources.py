# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Make one explicit success source bundle from byte-pinned original transports.

The successful policy and manager route are independent modules. Original
failure sources and their accepted profile, schemas and outcomes stay intact.
The final source bundle needs actual new policy and START_CODE pins.
"""
from __future__ import annotations
import ast
import hashlib
from pathlib import Path
import re

from author_success import PROFILE, MANAGER_SCOPE, COMPILER_SHA, fixed_source, require

PINS = {
    "protocol_failure_v1.py": (18478,"20f18fe40a498df63e2581f737c7bbc37055d67c60bbbcc78bd8c4f2569db251"),
    "native_failure_v1.py": (12986,"4fb64b1c487c91d8e4082db9ce06f08f4a563703a2e09d60e0d495057de9511e"),
    "custody_failure_v1.py": (33004,"02c9924c3bf0f427d510a5347c7db7d0639e471f094b8f60397bd03a1e157f28"),
    "manager_failure_v1.py": (64979,"04313d660194e016b5185995c339ebd978af6093fd7c29529a6a201c7926eb13"),
    "manager_custody_failure_v1.py": (26941,"581de2acc2408bf773bdd5a08a9d0d1c3a593ca9b246fea79243105292e172b3"),
    "native_read_journal_extension_v2.py": (2380,"061a052e470ed0334d40fa9911b364f267d1603c616bf3a38620c6e67ce1d3f1"),
}


REPOSITORY_INPUTS = {'protocol_failure_v1.py': 'hia/authoring/worker_terminal_failure_v1/protocol.py', 'native_failure_v1.py': 'src/mcp/runtime/hia_worker_terminal_native.py', 'custody_failure_v1.py': 'src/mcp/runtime/hia_worker_terminal_custody.py', 'manager_failure_v1.py': 'src/mcp/runtime/hia_worker_system_manager.py', 'manager_custody_failure_v1.py': 'src/mcp/runtime/hia_worker_system_manager_custody.py', 'native_read_journal_extension_v2.py': 'src/mcp/runtime/hia_native_read_worker_terminal_custody.py'}

def once(source, before, after, count=1):
    require(source.count(before)==count, "fixed success derivation anchor differs: "+repr(before[:80]))
    result=source.replace(before,after)
    require(result.count(after)==count and result.replace(after,before)==source,
            "success derivation is not an exact inverse")
    return result


def assignments(source, changes):
    tree=ast.parse(source)
    positions=[]
    for name,value in changes.items():
        matches=[node for node in tree.body if isinstance(node,ast.Assign)
            and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and node.targets[0].id==name]
        require(len(matches)==1, "unique fixed assignment required: "+name)
        node=matches[0]
        positions.append((node.lineno-1,node.end_lineno,name+"="+repr(value)+"\n"))
    lines=source.splitlines(keepends=True)
    for start,end,replacement in sorted(positions,reverse=True):lines[start:end]=[replacement]
    return "".join(lines)


def functions(source):
    return {node.name:ast.dump(node,include_attributes=False) for node in ast.parse(source).body
        if isinstance(node,(ast.FunctionDef,ast.ClassDef))}


def read_originals(root):
    return {name:fixed_source(root/REPOSITORY_INPUTS[name],size,sha).decode()
            for name,(size,sha) in PINS.items()}


def protocol_source(original):
    result=assignments(original,{"REQUEST_MAGIC":b"HHTSRQ01","RESULT_MAGIC":b"HHTSRS01"})
    require(functions(result)==functions(original),"original capture/wire functions changed")
    return result


def native_source(original, source_sha256, image_sha256):
    for value in (source_sha256,image_sha256):
        require(type(value) is str and re.fullmatch("[0-9a-f]{64}",value),"actual policy pin required")
    require(source_sha256!="a39f539add17763fe3be21beab2402c70929ba93e47eeeaf9ccd07fe99960f08"
            and image_sha256!="65e07083bb99c4466ba8e939f1467345e1d8e66a54749ee6799d0c7be35fda8d",
            "old failure policy cannot select the success profile")
    result=assignments(original,{"COMPILER_SHA":COMPILER_SHA,"SOURCE_SHA":source_sha256,
        "IMAGE_SHA":image_sha256,"PROFILE":PROFILE,"COMPILER_PROFILES":{PROFILE:COMPILER_SHA}})
    result=once(result,'"hepta.hia.worker-terminal-native-manifest.v1"',
        '"hepta.hia.worker-terminal-success-native-manifest.v1"')
    # Normalize only the new manifest domain; every loader/seal/receipt guard is retained.
    normalized=result.replace('"hepta.hia.worker-terminal-success-native-manifest.v1"',
        '"hepta.hia.worker-terminal-native-manifest.v1"')
    require(functions(normalized)==functions(original),"original sealed policy loader changed")
    return result


def manager_source(original, start_sha256):
    require(type(start_sha256) is str and re.fullmatch("[0-9a-f]{64}",start_sha256),
            "exact canonical start source pin required")
    result=assignments(original,{"SUDO_PROFILE":PROFILE,"SUDO_SCOPE":MANAGER_SCOPE,
        "PROFILE_SCOPES":{PROFILE:MANAGER_SCOPE},"START_SHA256":start_sha256})
    require(functions(result)==functions(original),"original manager controls or held-FD cleanup changed")
    return result


def custody_source(original, journal, manager):
    base=original
    for before,after,count in (
        ('"hepta.hia.worker-terminal-custody-request.v1"','"hepta.hia.worker-terminal-success-custody-request.v1"',1),
        ('"hepta.hia.worker-terminal-custody-proof.v1"','"hepta.hia.worker-terminal-success-custody-proof.v1"',1),
        ('"hepta.hia.worker-terminal-custody-result.v1"','"hepta.hia.worker-terminal-success-custody-result.v1"',1),
        ('"worker-terminal-custody.json"','"worker-terminal-success-custody.json"',1),
        ('"worker-terminal-custody-proof.json"','"worker-terminal-success-custody-proof.json"',1),
        ('"worker-terminal-custody.lock"','"worker-terminal-success-custody.lock"',1),
        ('"worker-terminal-retain.bin"','"worker-terminal-success-retain.bin"',1),
        ('b"hepta.hia.worker-terminal-custody-binding.v1\\0"','b"hepta.hia.worker-terminal-success-custody-binding.v1\\0"',1),
        ('"hepta.hia.worker-terminal-original-keeper.v1"','"hepta.hia.worker-terminal-success-original-keeper.v1"',2),
        ('"hepta-terminal-"','"hepta-terminal-success-"',1),
        ('value["outcome"] in (1,2,3)','value["outcome"] == 4',1),
        ('b"R"','b"S"',2),
    ):
        base=once(base,before,after,count)
    tree=ast.parse(base)
    target=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=="retain_supervisor")
    lines=base.splitlines(keepends=True)
    fragment="".join(lines[target.lineno-1:target.end_lineno])
    fragment=once(fragment,'    b,_=query(q)\n',
        '    require(type(terminal) is dict and terminal.get("exit_code") == 0\n'
        '        and type(terminal.get("exit_code")) is int and child.returncode == 0\n'
        '        and type(child.returncode) is int and terminal.get("timed_out") is False\n'
        '        and terminal.get("cancelled") is False,\n'
        '        "success supervisor cannot retain a failed, timed-out or cancelled child")\n'
        '    b,_=query(q)\n')
    lines[target.lineno-1:target.end_lineno]=[fragment]
    base="".join(lines)
    v2=once(journal,'Custody request/result/proof remain v1 because their fields and HIA wire are\n'
        'unchanged. The ledger dependency closure and constructor are explicitly v2.',
        'This section retains the explicit v2 journal dependency closure; the\n'
        'surrounding success bundle supplies its independent custody wire.')
    require(functions(v2)==functions(journal),"original v2 Journal setup or constructor changed")
    extension=once(manager,
        '_MANAGER_PROFILE = "same-boot-system-manager-owned-parent-development-v1"\n'
        '_SUDO_MANAGER_PROFILE = "same-boot-system-manager-owned-parent-sudo-n-development-v1"\n'
        '_INSTALLED_MANAGER_PROFILE = "same-boot-system-manager-installed-gateway-development-v1"\n',
        '_SUCCESS_PROFILE = '+repr(PROFILE)+'\n')
    old='''    require(manager.PROFILE == _MANAGER_PROFILE and manager.SUDO_PROFILE == _SUDO_MANAGER_PROFILE
        and manager.INSTALLED_PROFILE == _INSTALLED_MANAGER_PROFILE,
        "fixed manager profiles differ")
    # Same exact HIA source/image and B2 compiler. Only transport selection
    # changes; no new HIA instruction, policy result or kernel fact is invented.
    native.COMPILER_PROFILES[_MANAGER_PROFILE] = native.COMPILER_PROFILES[
        "same-boot-native-terminal-development-v2"]
    native.COMPILER_PROFILES[_SUDO_MANAGER_PROFILE] = native.COMPILER_PROFILES[
        "same-boot-native-terminal-development-v2"]
    native.COMPILER_PROFILES[_INSTALLED_MANAGER_PROFILE] = native.COMPILER_PROFILES[
        "same-boot-native-terminal-development-v2"]
    native.PROFILE = _MANAGER_PROFILE
'''
    new='''    require(manager.SUDO_PROFILE == _SUCCESS_PROFILE
        and manager.PROFILE_SCOPES == {_SUCCESS_PROFILE: manager.SUDO_SCOPE}
        and manager.SUDO_SCOPE == '''+repr(MANAGER_SCOPE)+'''
        and native.PROFILE == _SUCCESS_PROFILE
        and native.COMPILER_PROFILES == {_SUCCESS_PROFILE: '''+repr(COMPILER_SHA)+'''}
        and p.REQUEST_MAGIC == b"HHTSRQ01" and p.RESULT_MAGIC == b"HHTSRS01",
        "explicit success policy, protocol and manager closure differ")
'''
    extension=once(extension,old,new)
    extension=once(extension,'selected in (_MANAGER_PROFILE, _SUDO_MANAGER_PROFILE, _INSTALLED_MANAGER_PROFILE)',
        'selected == _SUCCESS_PROFILE')
    extension=once(extension,'"worker-system-manager-observations.jsonl"',
        '"worker-success-system-manager-observations.jsonl"')
    startup_domain = (
        ('"hepta.hia.worker-terminal-original-keeper.v1"',
         '"hepta.hia.worker-terminal-success-original-keeper.v1"'),
        ('os.read(read_fd, 2) == b"R"', 'os.read(read_fd, 2) == b"S"'),
    )
    for before, after in startup_domain:
        extension = once(extension, before, after)
    normalized = extension
    for before, after in reversed(startup_domain):
        normalized = once(normalized, after, before)
    old_defs=functions(manager);new_defs=functions(normalized)
    require(set(old_defs)==set(new_defs),"manager keeper API changed")
    for name in old_defs:
        if name not in ("setup","query"):
            require(old_defs[name]==new_defs[name],"original held parent/RELEASE method changed: "+name)
    result=base+"\n"+v2+"\n"+extension
    ast.parse(result)
    return result


def prepare(root, *, source_sha256, image_sha256, start_sha256):
    originals=read_originals(root)
    rows={
        "hia_native_read_success_protocol.py":protocol_source(originals["protocol_failure_v1.py"]),
        "hia_native_read_success_policy.py":native_source(originals["native_failure_v1.py"],source_sha256,image_sha256),
        "hia_native_read_success_manager.py":manager_source(originals["manager_failure_v1.py"],start_sha256),
        "hia_native_read_success_custody.py":custody_source(originals["custody_failure_v1.py"],
            originals["native_read_journal_extension_v2.py"],originals["manager_custody_failure_v1.py"]),
    }
    for value in rows.values():ast.parse(value)
    require(read_originals(root)==originals,"original fixed sources changed while deriving new bundle")
    return {name:value.encode() for name,value in rows.items()}
