from pathlib import Path
import json,hashlib
root=Path(__file__).resolve().parent
p=root/"candidate/.github/scripts/hia_native_observer_pipeline.py"
old=p.read_text();s=old;edits=[]
def replace(a,b):
 global s
 assert s.count(a)==1,a[:100]
 s=s.replace(a,b);edits.append({"before":a,"after":b})
replace('VIEW_PUBLIC_PROFILE = "hepta.runtime.view-public-pipeline-fixture.v1"\n',
 'VIEW_PUBLIC_PROFILE = "hepta.runtime.view-public-pipeline-fixture.v1"\nAGGREGATE_MUTATION_PROFILE = "hepta.runtime.aggregate-source-mutation-epochs.v1"\nAGGREGATE_MUTATION_IMPLEMENTATIONS = ("hia_native_aggregate_mutation_profile.py",)\n')
replace('def implementation_identity(*, shell_real_os_profile=False, batch_fixture_profile=False):',
 'def implementation_identity(*, shell_real_os_profile=False, batch_fixture_profile=False, aggregate_mutation_profile=False):')
replace('             + (BATCH_FIXTURE_IMPLEMENTATIONS if batch_fixture_profile else ()))',
 '             + (BATCH_FIXTURE_IMPLEMENTATIONS if batch_fixture_profile else ())\n             + (AGGREGATE_MUTATION_IMPLEMENTATIONS if aggregate_mutation_profile else ()))')
replace('    parser.add_argument("--view-public-profile", choices=(VIEW_PUBLIC_PROFILE,))\n',
 '    parser.add_argument("--view-public-profile", choices=(VIEW_PUBLIC_PROFILE,))\n    parser.add_argument("--aggregate-mutation-profile", choices=(AGGREGATE_MUTATION_PROFILE,))\n')
replace('    arguments = selected_arguments(args.entry, source, supplied)\n',
 '    arguments = selected_arguments(args.entry, source, supplied)\n    require(not args.aggregate_mutation_profile or (args.entry == "original" and arguments[0] == "collect"\n            and args.batch_fixture_profile and args.view_public_profile),\n            "aggregate mutation epochs require the explicit original collect and held fixture profiles")\n')
replace('        batch_fixture_profile=bool(args.batch_fixture_profile))\n    saved_path',
 '        batch_fixture_profile=bool(args.batch_fixture_profile),\n        **({"aggregate_mutation_profile": True} if args.aggregate_mutation_profile else {}))\n    aggregate_binding, aggregate_complete = None, False\n    saved_path')
replace('''                        required.append(contexts.enter_context(batch_fixtures.Binding(
                            entry, source, output, before, arguments)))
''','''                        batch_binding = contexts.enter_context(batch_fixtures.Binding(
                            entry, source, output, before, arguments))
                        required.append(batch_binding)
''')
replace('''                        contexts.enter_context(real_os_binding.selection.bind_original(entry.r))
                else:
''','''                        contexts.enter_context(real_os_binding.selection.bind_original(entry.r))
                    if args.aggregate_mutation_profile:
                        import hia_native_aggregate_mutation_profile as mutation_epochs
                        aggregate_binding = contexts.enter_context(mutation_epochs.Binding(
                            entry, source, output, before, arguments,
                            (fs_binding.selection, fs_binding.view_selection, batch_binding.selection)))
                        required.append(aggregate_binding)
                else:
''')
replace('            result = entry.main()\n',
 '            result = entry.main() if aggregate_binding is None else aggregate_binding.capture_main()\n')
replace('''                "complete original source changed during explicit profile execution")
        return result
''','''                "complete original source changed during explicit profile execution")
        aggregate_complete = True
        return result
''')
a='''        require(shell_profile.encoded(preparation.snapshot(source)) == shell_profile.encoded(before)
                and implementation_identity(shell_real_os_profile=bool(args.shell_real_os_profile),
                    batch_fixture_profile=bool(args.batch_fixture_profile)) == initial_implementation,
                "original source or explicit observer implementation changed")
'''
b='''        if aggregate_binding is None:
            require(shell_profile.encoded(preparation.snapshot(source)) == shell_profile.encoded(before)
                    and implementation_identity(shell_real_os_profile=bool(args.shell_real_os_profile),
                        batch_fixture_profile=bool(args.batch_fixture_profile)) == initial_implementation,
                    "original source or explicit observer implementation changed")
        else:
            def original_guard():
                require(shell_profile.encoded(preparation.snapshot(source)) == shell_profile.encoded(before)
                        and implementation_identity(shell_real_os_profile=bool(args.shell_real_os_profile),
                            batch_fixture_profile=bool(args.batch_fixture_profile),
                            aggregate_mutation_profile=True) == initial_implementation,
                        "original source or explicit observer implementation changed")
            aggregate_binding.final_source_guard(sys.exc_info()[1], original_guard)
            if aggregate_complete:
                aggregate_binding.publish_stdout()
'''
replace(a,b)
rev=s
for e in reversed(edits):
 assert rev.count(e["after"])==1
 rev=rev.replace(e["after"],e["before"])
assert rev==old
p.write_text(s)
(root/"dispatcher-exact-edits.json").write_text(json.dumps(edits,indent=2)+"\n")
print(json.dumps({"edits":len(edits),"bytes":len(s.encode()),"sha256":hashlib.sha256(s.encode()).hexdigest()}))

