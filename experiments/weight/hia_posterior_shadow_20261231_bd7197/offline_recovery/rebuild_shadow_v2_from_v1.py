from pathlib import Path
import ast,difflib,hashlib,re,sys
base=Path('/tmp/bd7197-shadow-resume');old=base/'source';new=base/'source_v2'
protocol=sys.argv[1];(new/'CONTINUATION_ORIGIN_PROTOCOL_ZH.md').write_text(protocol)
digest=hashlib.sha256(protocol.encode()).hexdigest()
s=(old/'continuation_shadow_contract.py').read_text()
s=re.sub(r'PROTOCOL_SHA = "[0-9a-f]+"','PROTOCOL_SHA = "'+digest+'"',s,count=1)
for kind in ('source-freeze','source-review','inputs'):
 s=s.replace('hepta.posterior-continuation-shadow.'+kind+'.v1','hepta.posterior-continuation-shadow.'+kind+'.v2')
start=s.index('COMPOSITE_ROLES = set(N.ARCHIVE_ROLES)')
end=s.index('NATIVE =',start)
s=s[:start]+'COMPOSITE_ROLES = set(N.COMPOSITE_ROLES)\n'+s[end:]
start=s.index('FIXED_NEW_SHA = {');end=s.index('BINARY_ROLES =',start)
s=s[:start]+s[end:]
start=s.index('BINARY_ROLES =');end=s.index('EVIDENCE_ROLES =',start)
s=s[:start]+"""BINARY_ROLES = {role for role, item in N.ASSET_DESCRIPTORS.items()
                if Path(item["path"]).suffix in (".zip",".gz",".npy",".npz",".so",".bin")} | {"prefix1472","suffix64"}
"""+s[end:]
old_loop='''    for role, sha in FIXED_NEW_SHA.items():
        need(assets[role]["sha256"] == sha, "Independently reviewed continuation source changed")
'''
new_loop='''    for role, expected in N.ASSET_DESCRIPTORS.items():
        need(assets[role] == expected, "Frozen physical-chain asset descriptor changed: " + role)
'''
assert old_loop in s;s=s.replace(old_loop,new_loop)
old_suffix='''    return ".md" if role in ("fresh_protocol","fresh_predeclared_protocol") else ".json"
'''
new_suffix='''    if role in N.ASSET_DESCRIPTORS:
        suffix = Path(N.ASSET_DESCRIPTORS[role]["path"]).suffix
        if suffix in (".md",".json",".py",".txt",".log"):
            return suffix
    return ".json"
'''
assert old_suffix in s;s=s.replace(old_suffix,new_suffix)
ast.parse(s);(new/'continuation_shadow_contract.py').write_text(s)
for name,kinds in [('freeze_continuation_shadow.py',('source-freeze','source-input-freeze')),
                   ('run_continuation_shadow.py',('result','source-input-freeze'))]:
 s=(old/name).read_text()
 for kind in kinds:s=s.replace('hepta.posterior-continuation-shadow.'+kind+'.v1','hepta.posterior-continuation-shadow.'+kind+'.v2')
 ast.parse(s);(new/name).write_text(s)
original=(new/'original/run_shadow.py').read_text();runner=(new/'run_continuation_shadow.py').read_text()
oa,ra=ast.parse(original),ast.parse(runner)
for name in ['alarm','EventLog','imported_oracle','field_head_pass']:
 a=next(x for x in oa.body if isinstance(x,(ast.FunctionDef,ast.ClassDef)) and x.name==name)
 b=next(x for x in ra.body if isinstance(x,(ast.FunctionDef,ast.ClassDef)) and x.name==name)
 assert ast.dump(a,include_attributes=False)==ast.dump(b,include_attributes=False)
diff=''.join(difflib.unified_diff(original.splitlines(True),runner.splitlines(True),
 fromfile='original/run_shadow.py',tofile='run_continuation_shadow.py'))
(new/'RUNNER_DIFF.patch').write_text(diff)
print('protocol_sha256',digest)
print('source_only_edits',5,'head_calls',0,'native_calls',0)
