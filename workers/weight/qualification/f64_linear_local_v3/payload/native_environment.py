"""Read-only original Hepta/compiler/dependency closure checks; no HIA import."""
import hashlib,json,os,shutil,stat,sys
from pathlib import Path
import COMMON as C
import system_binary as SB

def environment(p):
    C.need(sys.flags.isolated and sys.flags.no_site and __debug__,'isolated nonoptimized interpreter')
    C.need(sys.version==p['python']['version'] and sys.executable==p['python']['executable'],'fixed independent local interpreter')
    C.need(not any(k.startswith('HEPTA_') for k in os.environ),'no ambient Hepta execution override')
    bindings=json.loads(C.read(Path(p['root'])/'SOURCE_BINDINGS.json',p['sources']['SOURCE_BINDINGS.json']))
    C.need(bindings['hepta_package_sha256']==p['hepta_package_sha256'],'original source binding')
    root=Path(p['hepta_source']);package=root/'hepta'
    C.need(root.resolve(strict=True)==root and package.resolve(strict=True)==package,'canonical original source root')
    files={};total=0
    for path in sorted(package.rglob('*')):
        rel=path.relative_to(root)
        C.need(not path.is_symlink() and '__pycache__' not in rel.parts and path.suffix!='.pyc','no unpinned package bytecode/symlink')
        if path.is_dir():continue
        data=C.read(path);total+=len(data)
        C.need(len(files)<2048 and total<=64*1024*1024,'bounded complete source package')
        files[rel.as_posix()]=hashlib.sha256(data).hexdigest()
    C.need(len(files)==310 and hashlib.sha256(C.canonical(files)).hexdigest()==p['hepta_package_sha256'],'all310 original package files')
    for name,identity in p['abi_source_pins'].items():C.read(root/name,identity)
    C.need(len(bindings['support_files'])==203 and len(bindings['dependencies'])==131,'original203 support/new131 local dependency closure')
    for name,identity in bindings['support_files'].items():C.read(root/name,identity)
    C.need(set(bindings.get('layout_files',{}))=={'pyproject.toml'},'one explicit original source-layout file')
    for name,identity in bindings['layout_files'].items():C.read(root/name,identity)
    actual_source={path.relative_to(root).as_posix() for path in root.rglob('*') if path.is_file()}
    C.need(actual_source==set(files)|set(bindings['support_files'])|set(bindings['layout_files']) and
           len(actual_source)==514,'exact514 source-layout files; no extra or missing file')
    deps=Path(p['dependencies']);C.need(deps.resolve(strict=True)==deps and stat.S_IMODE(deps.stat().st_mode)==0o700,'private original dependency root')
    actual=[];dirs=[]
    for path in deps.rglob('*'):
        C.need(not path.is_symlink() and path.resolve(strict=True)==path,'ordinary dependency paths')
        if path.is_dir():dirs.append(path.relative_to(deps).as_posix())
        else:actual.append(path.relative_to(deps).as_posix())
    C.need(sorted(actual)==sorted(bindings['dependencies']),'no extra or missing dependency file')
    expected_dirs={str(x) for name in actual for x in Path(name).parents if str(x)!='.'}
    C.need(set(dirs)==expected_dirs,'no unpinned dependency directory')
    for name,identity in bindings['dependencies'].items():C.read(deps/name,identity)
    expected=p['linker'];found=shutil.which('ld')
    C.need(found is not None and str(Path(found).resolve(strict=True))==expected['path'],'fixed resolved linker')
    SB.read(p,'linker')
    C.need('torch' not in sys.modules and 'numpy' not in sys.modules,'no model framework')
    return {'package_sha256':p['hepta_package_sha256'],'package_file_count':len(files),'package_bytes':total,
            'support_files':bindings['support_files'],'layout_files':bindings['layout_files'],
            'dependencies':bindings['dependencies'],'linker':expected,'python':p['python']}
