"""Award the finite scope only after the original physical cleanup succeeds."""


def finalize_native_scope(report):
    report['native_finite_public_subset_qualified'] = (
        report.get('native_finite_public_subset_checks_passed') is True
        and report.get('status') == 'PASS'
        and report.get('evidence_errors') == []
        and report.get('direct_child_namespace_echild') is True
        and report.get('runtime_source_unchanged') is True
        and report.get('core_source_unchanged') is True
    )
