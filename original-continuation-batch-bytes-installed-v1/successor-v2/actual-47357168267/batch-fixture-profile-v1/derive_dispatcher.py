"""Add one explicitly selected batch profile after the existing public contexts."""
from pathlib import Path
import hashlib,json,difflib

ROOT=Path(__file__).absolute().parent
PATH='.github/scripts/hia_native_observer_pipeline.py'
raw=(ROOT/'before'/PATH).read_bytes();text=raw.decode()
edits=[
 ('REAL_OS_IMPLEMENTATIONS = ("hia_native_shell_real_os_profile.py", "hia_native_shell_real_os_pipeline.py")',
  'REAL_OS_IMPLEMENTATIONS = ("hia_native_shell_real_os_profile.py", "hia_native_shell_real_os_pipeline.py")\n'
  'BATCH_FIXTURE_PROFILE = "hepta.runtime.batch-fixture-copy.v1"\n'
  'BATCH_FIXTURE_IMPLEMENTATIONS = ("hia_native_batch_fixture_copy_profile.py",)'),
 ('def implementation_identity(*, shell_real_os_profile=False):',
  'def implementation_identity(*, shell_real_os_profile=False, batch_fixture_profile=False):'),
 ('    names = IMPLEMENTATIONS + (REAL_OS_IMPLEMENTATIONS if shell_real_os_profile else ())',
  '    names = (IMPLEMENTATIONS + (REAL_OS_IMPLEMENTATIONS if shell_real_os_profile else ())\n'
  '             + (BATCH_FIXTURE_IMPLEMENTATIONS if batch_fixture_profile else ()))'),
 ('    parser.add_argument("--shell-real-os-profile", choices=(REAL_OS_PROFILE,))',
  '    parser.add_argument("--shell-real-os-profile", choices=(REAL_OS_PROFILE,))\n'
  '    parser.add_argument("--batch-fixture-profile", choices=(BATCH_FIXTURE_PROFILE,))'),
 ('    args = parser.parse_args()\n    source = args.source.absolute()',
  '    args = parser.parse_args()\n'
  '    require(not args.batch_fixture_profile or args.entry == "original",\n'
  '            "batch fixture profile requires an explicit original entry")\n'
  '    source = args.source.absolute()'),
 ('    initial_implementation = (implementation_identity(shell_real_os_profile=True)\n'
  '                              if args.shell_real_os_profile else implementation_identity())',
  '    initial_implementation = implementation_identity(\n'
  '        shell_real_os_profile=bool(args.shell_real_os_profile),\n'
  '        batch_fixture_profile=bool(args.batch_fixture_profile))'),
 ('                    required.append(contexts.enter_context(view_original.Binding(entry, public_binding, arguments)))',
  '                    required.append(contexts.enter_context(view_original.Binding(entry, public_binding, arguments)))\n'
  '                    if args.batch_fixture_profile:\n'
  '                        import hia_native_batch_fixture_copy_profile as batch_fixtures\n'
  '                        required.append(contexts.enter_context(batch_fixtures.Binding(\n'
  '                            entry, source, output, before, arguments)))'),
 ('                and (implementation_identity(shell_real_os_profile=True)\n'
  '                     if args.shell_real_os_profile else implementation_identity()) == initial_implementation,',
  '                and implementation_identity(shell_real_os_profile=bool(args.shell_real_os_profile),\n'
  '                    batch_fixture_profile=bool(args.batch_fixture_profile)) == initial_implementation,'),
]
for old,new in edits:
 assert text.count(old)==1,old
 text=text.replace(old,new)
after=text.encode();inverse=text
for old,new in reversed(edits):
 assert inverse.count(new)==1,new
 inverse=inverse.replace(new,old)
assert inverse.encode()==raw
def pin(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),
 git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
target=ROOT/'after'/PATH;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(after)
(ROOT/'dispatcher-exact-successor.json').write_text(json.dumps(dict(path=PATH,before=pin(raw),after=pin(after),
 edits=[dict(before=a,after=b,count=1) for a,b in edits],inverse_equal=True),sort_keys=True,indent=2)+'\n')
(ROOT/'dispatcher.diff').write_text(''.join(difflib.unified_diff(raw.decode().splitlines(True),text.splitlines(True),
 fromfile='before/'+PATH,tofile='after/'+PATH)))
print(json.dumps({'before':pin(raw),'after':pin(after),'edits':len(edits)},sort_keys=True))
