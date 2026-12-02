"""Derive the current public271 workflow from the complete fixed e3 workflow.

The original three jobs, five retained business/health matrix executions and
their fifteen-minute scheduling windows remain. Only current generation
readers, report identities and the exact source checkout domain are replaced.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import types

BASE = 'authoring/rea_verify_admission'
WORKFLOW = '.github/workflows/hia-runtime-combined259.yml'
ORIGINAL = BASE + '/originals/' + WORKFLOW
ORIGINAL_PIN = dict(bytes=145441, sha256='324e934c88bcb09b84c3db28335845d783c54b70cf2ca1ac57490260e90b49c3')
SUPPORT = 'authoring/runtime_combined259_checkout_v1/author.py'
SUPPORT_PIN = dict(bytes=10611, sha256='029302703ef30655f30364068682e68f22e01db5fd44d56f0ffc80f1457a94b2')
CATALOG = 'authoring/public_filebytes_combined_v1/SOURCE_PATHS.json'
BINDING = 'native/runtime_mcp_sources.json'
AUTHOR = BASE + '/checkout.py'
SOURCE_CONTROL = 'tests/hia_native/test_public271_admission_sources.py'


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def support(root):
    path = root / SUPPORT
    require(path.resolve(strict=True) == path and path.is_file() and path.stat().st_nlink == 1,
            'original physical checkout author redirected')
    raw = path.read_bytes()
    require(pin(raw) == SUPPORT_PIN, 'complete original checkout reader differs')
    value = types.ModuleType('public271_fixed_checkout_reader')
    value.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), value.__dict__)
    require(value.read(root, SUPPORT)[0] == raw, 'original checkout reader changed during load')
    return value


def derive_rea_job(original):
    """Derive one additional same-build job; preserve the original job itself."""
    boundary = '\n  business:\n'
    require(original.count(boundary) == original.count('\n  health:\n') == 1,
            'complete original business/health job boundaries differ')
    before = boundary + original.split(boundary, 1)[1].split('\n  health:\n', 1)[0]
    text = before
    operations = []

    def edit(old, new, count=None):
        nonlocal text
        found = text.count(old)
        require(found > 0 and (count is None or found == count), 'new REA job derivation anchor differs')
        text = text.replace(old, new)
        operations.append(dict(before=old, after=new, count=found))

    edit('hia-combined259', 'hia-public271')
    edit('\n  business:\n', '\n  rea:\n', 1)
    edit('    name: Actual combined259 retained public ${{ matrix.lane }} bodies and lifecycle\n',
         '    name: Actual public271 REA responses, lifecycle and filesystem\n', 1)
    strategy = '    strategy:\n      fail-fast: false\n      matrix:\n        lane: [read, write, upload]\n'
    edit(strategy, '    # One complete REA domain consumes this same invocation build.\n', 1)
    edit('runtime/scripts/qualify_hia_combined259_business_v2.py', 'runtime/scripts/qualify_hia_public271_rea.py', 1)
    edit('            --lane "${{ matrix.lane }}" \\\n',
         '            --cargo "$HIA_REA_RUST_ROOT/bin/cargo" \\\n            --rustc "$HIA_REA_RUST_ROOT/bin/rustc" \\\n', 1)
    edit('hia-public271-business-${{ matrix.lane }}', 'hia-public271-rea')
    edit('hia-public271-business-archive', 'hia-public271-rea-archive')
    edit('name: Prove original business source inverse and execute all unchanged lane cases',
         'name: Construct the fresh original oracle and execute all REA public gates', 1)
    edit('name: Preserve complete original business fixtures and all failure bytes',
         'name: Preserve complete REA and original oracle inputs and failure bytes', 1)
    edit('name: Retain the complete same-head business observation',
         'name: Retain the complete same-head REA observation', 1)
    anchor = '          "$HIA_REFERENCE_PYTHON" -I -B runtime/tests/hia_native/test_combined259_observer_sources_v2.py\n'
    edit(anchor, anchor + '          "$HIA_REFERENCE_PYTHON" -I -B runtime/' + SOURCE_CONTROL + '\n', 1)
    rust = '''      - name: Install exact original Rust 1.95.0 oracle toolchain
        shell: bash
        run: |
          set -euo pipefail
          HIA_REA_RUST_DOWNLOAD="$RUNNER_TEMP/hia-public271-rust-download"
          HIA_REA_RUST_ROOT="$RUNNER_TEMP/hia-public271-rust"
          mkdir "$HIA_REA_RUST_DOWNLOAD" "$HIA_REA_RUST_ROOT"
          cd "$HIA_REA_RUST_DOWNLOAD"
          components=(cargo rustc rust-std)
          sizes=(10984780 80351960 29573972)
          hashes=(e74edd2cf7d0f1f1383b4f00eb90c843750bc489e2ccf7214e6476678a907425 8426a3d170a5879f5682f5fbdd024a1779b3951e7baba685af2d6dc32a6dfc15 047ea7098803d3500fa1072e9cee5392697e21525559e4458128a2bf874aa382)
          for i in 0 1 2; do
            archive="${components[$i]}-1.95.0-x86_64-unknown-linux-gnu.tar.xz"
            curl --fail --location --retry 3 --connect-timeout 20 --max-time 300 --output "$archive" "https://static.rust-lang.org/dist/$archive"
            test "$(wc -c < "$archive")" -eq "${sizes[$i]}"
            printf '%s  %s\\n' "${hashes[$i]}" "$archive" | sha256sum --check -
            tar -xJf "$archive"
            "$HIA_REA_RUST_DOWNLOAD/${archive%.tar.xz}/install.sh" --prefix="$HIA_REA_RUST_ROOT" --disable-ldconfig
          done
          "$HIA_REA_RUST_ROOT/bin/cargo" --version
          "$HIA_REA_RUST_ROOT/bin/rustc" --version
          echo "HIA_REA_RUST_ROOT=$HIA_REA_RUST_ROOT" >> "$GITHUB_ENV"
'''
    anchor = "      - name: Restore this invocation's admitted native construction archive\n"
    edit(anchor, rust + anchor, 1)
    inverse = text
    for operation in reversed(operations):
        require(inverse.count(operation['after']) == operation['count'], 'new REA job inverse is ambiguous')
        inverse = inverse.replace(operation['after'], operation['before'])
    require(inverse == before, 'complete original business job preimage differs')
    require(text.count('    timeout-minutes: 15\n') == 1 and 'matrix.lane' not in text
            and text.count('    needs: build\n') == 1, 'same-build REA scheduling identity differs')
    return text, dict(original_business_job=pin(before.encode()), derived_job=pin(text.encode()),
                      exact_reversible_edits=operations, complete_original_job_inverse=True,
                      unchanged_scheduling_minutes=15, original_job_modified=False)


def derive(root, names):
    root = Path(root).resolve(strict=True)
    prior = support(root)
    raw, mode = prior.read(root, ORIGINAL)
    require(pin(raw) == ORIGINAL_PIN and mode == '100644', 'complete immutable e3 workflow differs')
    require(names == sorted(set(names)) and BINDING not in names
            and {WORKFLOW, ORIGINAL, AUTHOR, CATALOG, SOURCE_CONTROL} <= set(names),
            'complete current workflow checkout domain differs')
    for name in names:
        prior.canonical(name)
    original = raw.decode('utf-8')
    start = '          sparse-checkout: |\n'
    end = '      - name: Verify the complete physical construction input domain\n'
    require(original.count(start) == original.count(end) == 1, 'fixed construction checkout boundary differs')
    left, tail = original.split(start)
    old_patterns, right = tail.split(end)
    selected = sorted([*names, BINDING])
    new_patterns = ''.join('            ' + prior.literal_pattern(name) + '\n' for name in selected)
    text = left + start + new_patterns + end + right
    # Report namespaces are restricted to hyphenated artifact names; original
    # Python installer, source controls and historical file names remain fixed.
    edits = [
        ('name: HIA combined259 actual native construction and retained public business',
         'name: HIA public271 actual native construction and retained public business'),
        ('name: Fresh combined259 graph and complete actual build admission',
         'name: Fresh public271 graph and complete actual build admission'),
        ('name: Actual combined259 retained public ', 'name: Actual public271 retained public '),
        ('name: Actual combined259 original health ', 'name: Actual public271 original health '),
        ('hia-combined259', 'hia-public271'),
        ('runtime/authoring/runtime_combined259_checkout_v1/author.py', 'runtime/' + AUTHOR),
        ('runtime/authoring/public_filebytes_combined_v1/bind_sources.py',
         'runtime/authoring/rea_verify_admission/bind_sources.py'),
        ('runtime/scripts/qualify_hia_combined259_build.py', 'runtime/scripts/qualify_hia_public271_build.py'),
        ('runtime/scripts/qualify_hia_combined259_business_v2.py', 'runtime/scripts/qualify_hia_public271_business.py'),
        ('runtime/scripts/qualify_hia_combined259_health_v1.py', 'runtime/scripts/qualify_hia_public271_health.py'),
        ('runtime/tests/hia_native/test_read_fallback_restore.py',
         'runtime/tests/hia_native/public271_read_fallback_restore.py'),
    ]
    operations = []
    for before, after in edits:
        count = text.count(before)
        require(count > 0 and after not in text, 'fixed workflow generation anchor differs')
        text = text.replace(before, after)
        operations.append(dict(role='current_generation', before=before, after=after, count=count))
    anchor = '          "$HIA_REFERENCE_PYTHON" -I -B runtime/scripts/qualify_hia_public271_build.py \\\n'
    replacement = '          "$HIA_REFERENCE_PYTHON" -I -B runtime/' + SOURCE_CONTROL + '\n' + anchor
    require(text.count(anchor) == 1, 'fresh build control location differs')
    text = text.replace(anchor, replacement, 1)
    operations.append(dict(role='new_source_controls', before=anchor, after=replacement, count=1))
    anchor = '          "$HIA_REFERENCE_PYTHON" -I -B runtime/tests/hia_native/test_combined259_observer_sources_v2.py\n'
    replacement = anchor + '          "$HIA_REFERENCE_PYTHON" -I -B runtime/' + SOURCE_CONTROL + '\n'
    require(text.count(anchor) == 2, 'complete original business and health control locations differ')
    text = text.replace(anchor, replacement)
    operations.append(dict(role='new_source_controls', before=anchor, after=replacement, count=2))
    inverse = text
    for edit in reversed(operations):
        require(inverse.count(edit['after']) == edit['count'], 'complete current workflow inverse is ambiguous')
        inverse = inverse.replace(edit['after'], edit['before'])
    require(inverse.count(start + new_patterns + end) == 1, 'literal current checkout domain differs')
    inverse = inverse.replace(start + new_patterns + end, start + old_patterns + end, 1)
    require(inverse == original, 'complete original workflow byte inverse differs')
    require(re.findall(r'^  (build|business|health):$', text, re.M) == ['build', 'business', 'health']
            and re.findall(r'^    timeout-minutes: ([0-9]+)$', text, re.M) == ['15', '15', '15']
            and text.count('lane: [read, write, upload]') == 1
            and text.count('transport: [controlled, openssh]') == 1,
            'complete original job, case matrix or scheduling domain differs')
    rea_job, rea_derivation = derive_rea_job(original)
    before_new_job = text
    text += rea_job
    require(text[:-len(rea_job)] == before_new_job, 'three original jobs changed while adding the real REA gate')
    generated = text.encode('utf-8')
    return generated, dict(schema='hepta.runtime.public271.workflow-generation.v1', status='PASS',
        original=pin(raw), workflow=pin(generated), selected_paths=selected,
        original_checkout_patterns=pin(old_patterns.encode()), current_checkout_patterns=pin(new_patterns.encode()),
        exact_reversible_edits=operations, complete_original_workflow_inverse=True,
        original_jobs_preserved=3, retained_business_lanes=3, retained_health_transports=2,
        additional_rea_jobs=1, rea_job_derivation=rea_derivation,
        original_scheduling_minutes=[15, 15, 15], original_inner_deadlines_changed=False,
        original_business_bodies_changed=False, native_executed=False, historical_pass_transferred=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--check-installed', action='store_true')
    args = parser.parse_args()
    root = args.source.resolve(strict=True)
    output = args.output.absolute()
    require(not os.path.lexists(output) and not output.is_relative_to(root)
            and not root.is_relative_to(output) and not any(p.is_symlink() for p in output.parents),
            'fresh independent source-checkout output required')
    prior = support(root)
    catalog_raw, unused = prior.read(root, CATALOG)
    binding_raw, binding_mode = prior.read(root, BINDING)
    catalog, binding = prior.unique(catalog_raw), prior.unique(binding_raw)
    names = catalog['paths']
    require(catalog['schema'] == 'hepta.runtime.combined-source-paths.v1'
            and binding['schema'] == 'hepta.runtime.public-source-closure.v2'
            and binding_mode == '100644', 'complete current source authorities differ')
    modes = binding['configured_filebytes_composition']['source_modes']
    require(set(names) == set(binding['sources']) == set(modes), 'complete source catalog/binding/mode domains differ')
    generated, report = derive(root, names)
    report.update(source_catalog=pin(catalog_raw), source_binding=pin(binding_raw), bound_source_count=len(names))
    if args.check_installed:
        require(prior.read(root, WORKFLOW)[0] == generated, 'installed current public271 workflow differs')
        for name in names:
            raw, mode = prior.read(root, name)
            require(pin(raw) == binding['sources'][name] and mode == modes[name],
                    'complete selected source bytes/mode differ: ' + name)
        require(prior.read(root, CATALOG)[0] == catalog_raw and prior.read(root, BINDING)[0] == binding_raw,
                'complete source authority changed during physical verification')
        report['complete_bound_physical_source_check'] = True
        with output.open('x') as stream:
            json.dump(report, stream, sort_keys=True, indent=2)
            stream.write('\n')
    else:
        output.mkdir(parents=True)
        p = output / WORKFLOW
        p.parent.mkdir(parents=True)
        p.write_bytes(generated)
        p.chmod(0o644)
        (output / 'SOURCE_CHECKOUT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', selected_count=len(names) + 1,
                         complete_physical_check=args.check_installed, native_executed=False), sort_keys=True))


if __name__ == '__main__':
    main()
