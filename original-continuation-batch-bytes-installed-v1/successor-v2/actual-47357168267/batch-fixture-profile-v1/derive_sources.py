"""Generate complete, reversible fixture and reader source successors; no execution."""
from pathlib import Path
import ast
import hashlib
import json

ROOT = Path(__file__).absolute().parent
BEFORE = ROOT / 'before'
AFTER = ROOT / 'selected-source'
KINDS = ('batch_edit_params', 'batch_diff')

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}

def source_edits(kind):
    test = 'tests/hia_native/test_'+kind+'_original_evidence.py'
    qualification = 'scripts/hia_native_'+kind+'_qualification.py'
    pipeline = 'scripts/hia_native_'+kind+'_pipeline.py'
    result = {test: [
        ('ROOT=Path(__file__).resolve().parents[2]',
         "if len(sys.argv)!=2 or not Path(sys.argv[1]).is_absolute():\n"
         "    raise ValueError('batch fixture requires its explicit original source root')\n"
         "ROOT=Path(sys.argv[1]).absolute()\n"
         "if ROOT.resolve(strict=True)!=ROOT or not ROOT.is_dir():\n"
         "    raise ValueError('batch fixture original source root is not canonical')", 1),
        ('            new.parent.mkdir(parents=True,exist_ok=True);os.link(old,new)',
         "            new.parent.mkdir(parents=True,exist_ok=True)\n"
         "            if namespace=='source':shutil.copyfile(old,new)\n"
         "            else:os.link(old,new)", 1),
    ], qualification: [], pipeline: []}
    if kind == 'batch_diff':
        result[test].append(('# All snapshots are private hard links. Never mutate a shared inode.',
                             '# Snapshots may contain private hard links. Never mutate a shared inode.', 1))
        result[qualification].extend([
            ("test_pin=e.source(source)['sha256'];reader_pin=e.source(reader)['sha256']",
             "original_test_pin=e.source(source)['sha256']\n"
             "    test_pin=_fixture.test_sha256('batch_diff', source, original_test_pin)\n"
             "    reader_pin=e.source(reader)['sha256']", 1),
            ("[execution['python'],'-I','-B',str(origin/source)]",
             "_fixture.command('batch_diff', execution['python'], origin)", 1),
            ("require(command[3]==str(old_root/source) and row.get('cwd')==str(old_root),'source/cwd origin differs')",
             "require(command[3]==_fixture.process_path(label, source, old_root, development_name)\n"
             "            and row.get('cwd')==str(old_root),'source/cwd origin differs')", 1),
        ])
    else:
        result[qualification].extend([
            ("test_pin=e.source(source)['sha256']",
             "original_test_pin=e.source(source)['sha256']\n"
             "    test_pin=_fixture.test_sha256('batch_edit_params', source, original_test_pin)", 1),
            ("source:test_pin},'control actual source closure'",
             "source:original_test_pin},'control actual source closure'", 1),
            ("[native_process['command'][0],'-I','-B',str(origin_source/source)]",
             "_fixture.command('batch_edit_params', native_process['command'][0], origin_source)", 1),
        ])
    result[pipeline].extend([
        ("[interpreter, '-I', '-B', str(origin_source / 'tests/hia_native' / CONTROLS_TEST)]",
         "_fixture.command('"+kind+"', interpreter, origin_source)", 1),
        ("[sys.executable, '-I', '-B', str(root / 'tests/hia_native' / CONTROLS_TEST)]",
         "_fixture.command('"+kind+"', sys.executable, root)", 2 if kind=='batch_edit_params' else 1),
    ])
    return result

def main():
    edits = {}; originals = {}; successors = {}; allowed = {}
    for kind in KINDS:
        edits.update(source_edits(kind))
        allowed['scripts/hia_native_'+kind+'_pipeline.py'] = ['execute_original','retained_original']
        allowed['scripts/hia_native_'+kind+'_qualification.py'] = ['qualification_evidence'] + (['_process'] if kind=='batch_diff' else [])
        allowed['tests/hia_native/test_'+kind+'_original_evidence.py'] = ['snapshot'] + (['replace'] if kind=='batch_diff' else [])
    for name, operations in edits.items():
        old=(BEFORE/name).read_bytes(); text=old.decode()
        originals[name]=pin(old)
        for before, after, count in operations:
            assert text.count(before)==count, (name, before, text.count(before))
            text=text.replace(before,after)
        raw=text.encode(); successors[name]=pin(raw)
        inverse=text
        for before, after, count in reversed(operations):
            assert inverse.count(after)==count
            inverse=inverse.replace(after,before)
        assert inverse.encode()==old
        before_ast=ast.parse(old);after_ast=ast.parse(raw)
        if name.endswith('test_batch_diff_original_evidence.py'):
            before_replace=next(n for n in before_ast.body if isinstance(n,ast.FunctionDef) and n.name=='replace')
            after_replace=next(n for n in after_ast.body if isinstance(n,ast.FunctionDef) and n.name=='replace')
            assert ast.dump(before_replace,include_attributes=False)==ast.dump(after_replace,include_attributes=False)
        for node in before_ast.body:
            if isinstance(node,(ast.FunctionDef,ast.ClassDef)) and node.name not in allowed[name]:
                found=[value for value in after_ast.body if isinstance(value,type(node)) and value.name==node.name]
                assert len(found)==1 and ast.get_source_segment(old.decode(),node)==ast.get_source_segment(text,found[0]),(name,node.name)
        target=AFTER/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
    document={'schema':'hepta.runtime.batch-fixture-copy-source-successor.v1',
              'original':originals,'selected':successors,'edits':edits,'selected_functions':allowed,
              'original_native_evidence_unchanged':True,'original_evidence_unchanged':True,
              'all_test_methods_and_worker_unchanged':True,'original_timeout_seconds':180}
    (ROOT/'source-successor.json').write_text(json.dumps(document,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'files':len(edits),'original_bytes':sum(x['bytes'] for x in originals.values()),
                      'selected_bytes':sum(x['bytes'] for x in successors.values()),'inverse_equal':True},sort_keys=True))

if __name__=='__main__':main()
