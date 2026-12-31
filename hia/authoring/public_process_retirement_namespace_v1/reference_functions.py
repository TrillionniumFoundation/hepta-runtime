def _retirement_require_only_fence_namespace():
    with os.scandir(_hepta_directory_pins[-1]) as entries:
        for entry in entries:
            if entry.name not in {'launch.lock', 'launch.json'}:
                _retirement_fail('RETIREMENT_PRIOR_ARTIFACT_REFUSED')
