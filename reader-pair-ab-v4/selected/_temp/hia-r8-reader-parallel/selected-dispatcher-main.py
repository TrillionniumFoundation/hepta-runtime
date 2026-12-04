from __future__ import annotations

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=(PROFILE,), required=True)
    parser.add_argument('--shell-real-os-profile', choices=(REAL_OS_PROFILE,))
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--entry', choices=('native', 'partition', 'original'), required=True)
    parser.add_argument('arguments', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    source = args.source.absolute()
    supplied = args.arguments[1:] if args.arguments[:1] == ['--'] else args.arguments
    arguments = selected_arguments(args.entry, source, supplied)
    require(source.resolve(strict=True) == source, 'ordinary complete original source root required')
    before = preparation.snapshot(source)
    require(all((before.get(name, {}).get('sha256') == pin for name, pin in shell.HISTORICAL.items())), 'original pipeline or qualification source changed')
    initial_implementation = implementation_identity(shell_real_os_profile=True) if args.shell_real_os_profile else implementation_identity()
    saved_path, saved_argv = (sys.path[:], sys.argv[:])
    sys.path.insert(0, str(source / 'scripts'))
    try:
        with ExitStack() as contexts:
            required = []
            if args.entry == 'partition':
                root = Path(__file__).resolve().parent
                entry = shell.load_module(root, 'hia_native_partition.py', 'hia_native_partition')
                chosen = contexts.enter_context(PartitionBinding(entry, source, arguments, before, view_fixture_profile=True, **{'shell_real_os_profile': True} if args.shell_real_os_profile else {}))
                required.append(chosen)
            else:
                output = shell.output_argument(arguments)
                pipeline = shell.load_module(source, 'scripts/hia_native_pipeline.py', 'hia_native_pipeline')
                require(pipeline.q.ROOT == source, 'loaded original qualification source differs')
                shell_binding = contexts.enter_context(shell.PipelineBinding(pipeline, source, output, before, create=args.entry == 'native' and arguments[0] == 'shard'))
                required.append(shell_binding)
                real_os_binding = None
                if args.shell_real_os_profile:
                    import hia_native_shell_real_os_pipeline as real_os
                    real_os_binding = contexts.enter_context(real_os.PipelineBinding(pipeline, source, output, before, create=args.entry == 'native' and arguments[0] == 'shard'))
                    required.append(real_os_binding)
                if args.entry == 'original' or arguments[0] == 'collect':
                    fs_binding = contexts.enter_context(FilesystemBinding(pipeline, source, output, before, create=False, view_fixture_profile=True))
                    required.append(fs_binding)
                if args.entry == 'original':
                    shell_binding.activate(shell.reopen(source, shell_binding.private, before, output))
                    if real_os_binding is not None:
                        real_os_binding.activate(real_os.reopen(source, real_os_binding.private, before, output))
                    fs_binding.activate(reopen_filesystem(source, fs_binding.private, before, output), reopen_view_fixtures(source, fs_binding.view_private, before, output))
                    entry = shell.load_module(source, 'scripts/hia_native_rust_pipeline.py', 'hia_native_rust_pipeline')
                    if real_os_binding is not None:
                        contexts.enter_context(real_os_binding.selection.bind_original(entry.r))
                else:
                    entry = pipeline
            sys.argv = [entry.__file__, *arguments]
            contexts.enter_context(_explicit_reader_binding(entry, arguments, source, preparation))
            result = entry.main()
            require(result == 0, 'original selected pipeline entry failed')
            for chosen in required:
                chosen.require_output()
        require(shell_profile.encoded(preparation.snapshot(source)) == shell_profile.encoded(before), 'complete original source changed during explicit profile execution')
        return result
    finally:
        sys.path[:], sys.argv[:] = (saved_path, saved_argv)
        require(shell_profile.encoded(preparation.snapshot(source)) == shell_profile.encoded(before) and (implementation_identity(shell_real_os_profile=True) if args.shell_real_os_profile else implementation_identity()) == initial_implementation, 'original source or explicit observer implementation changed')
