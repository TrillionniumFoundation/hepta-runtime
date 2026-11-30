"""Render exact non-cone construction checkout from the complete source catalog.

Only the normal build job's runtime checkout changes. Its original observer and
compiler checkouts, all original process bodies and all original limits remain
in the complete physical workflow preimage. The three existing business lanes
retain their complete subject checkouts and unchanged business bodies.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import stat
import types

HERE = Path(__file__).resolve().parent
WORKFLOW = '.github/workflows/hia-runtime-combined259.yml'
AUTHOR = 'authoring/runtime_combined259_checkout_v1/author.py'
TEMPLATE = 'authoring/runtime_combined259_checkout_v1/original_workflow.yml'
CATALOG = 'authoring/public_filebytes_combined_v1/SOURCE_PATHS.json'
BINDING = 'native/runtime_mcp_sources.json'
TEMPLATE_PIN = dict(bytes=10764, sha256='f4cfc4c9a27b139adad7527d2df50520bffc5c2121fe7de0427260fe28402e04')


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def unique(raw):
    def pairs(rows):
        result = {}
        for key, value in rows:
            require(key not in result, 'duplicate source authority key')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def canonical(name):
    require(type(name) is str and name and not name.startswith('/')
            and Path(name).as_posix() == name
            and all(part not in ('', '.', '..') for part in name.split('/'))
            and all(ord(char) >= 32 and char != '\x7f' for char in name),
            'noncanonical literal construction path')
    return name


def read(root, name):
    parts = canonical(name).split('/')
    directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(root, directory)
    try:
        for part in parts[:-1]:
            child = os.open(part, directory, dir_fd=fd)
            os.close(fd)
            fd = child
        source = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
        with os.fdopen(source, 'rb') as stream:
            before = os.fstat(stream.fileno())
            mode = stat.S_IMODE(before.st_mode)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and mode in (0o644, 0o755),
                    'nonregular or redirected construction input')
            raw = stream.read()
            after = os.fstat(stream.fileno())
            fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
            require(len(raw) == after.st_size and all(getattr(before, key) == getattr(after, key) for key in fields),
                    'construction input changed during physical read')
        return raw, '100755' if mode == 0o755 else '100644'
    finally:
        os.close(fd)


def literal_pattern(name):
    canonical(name)
    return '/' + ''.join('\\' + char if char in '\\*?[]!# ' else char for char in name)


def authority(root):
    catalog_raw, unused = read(root, CATALOG)
    binding_raw, binding_mode = read(root, BINDING)
    catalog, binding = unique(catalog_raw), unique(binding_raw)
    require(catalog.get('schema') == 'hepta.runtime.combined-source-paths.v1'
            and binding.get('schema') == 'hepta.runtime.public-source-closure.v2', 'source authority schema differs')
    names = catalog['paths']
    require(type(names) is list and names == sorted(set(names))
            and CATALOG in names and BINDING not in names
            and {WORKFLOW, AUTHOR, TEMPLATE} <= set(names), 'complete acyclic source catalog differs')
    for name in names:
        canonical(name)
    modes = binding['configured_filebytes_composition']['source_modes']
    require(set(names) == set(binding['sources']) == set(modes),
            'complete catalog, binding and mode domains must be exactly equal')
    require(all(mode in ('100644', '100755') for mode in modes.values()) and binding_mode == '100644',
            'source mode authority differs')
    return names, catalog_raw, binding_raw, binding


def render(template, names):
    require(pin(template) == TEMPLATE_PIN, 'complete original workflow preimage differs')
    names = sorted(set(names))
    require(BINDING not in names and {WORKFLOW, AUTHOR, TEMPLATE, CATALOG} <= set(names),
            'complete build checkout domain differs')
    selected = sorted([*names, BINDING])
    patterns = '\n'.join('            ' + literal_pattern(name) for name in selected)
    text = template.decode()
    boundary = '\n  business:\n'
    require(text.count(boundary) == 1, 'complete business lane boundary differs')
    start, business = text.split(boundary, 1)
    anchor = '''      - name: Checkout complete exact subject source
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          path: runtime
          ref: ${{ env.HIA_SUBJECT_SHA }}
          persist-credentials: false
'''
    replacement = anchor.replace('Checkout complete exact subject source', 'Checkout every exact bound construction input')
    replacement += '          sparse-checkout-cone-mode: false\n          sparse-checkout: |\n' + patterns + '\n'
    replacement += (
        '      - name: Verify the complete physical construction input domain\n'
        '        shell: bash\n'
        '        run: |\n'
        '          set -euo pipefail\n'
        '          python3 -I -B runtime/authoring/runtime_combined259_checkout_v1/author.py \\\n'
        '            --source "$GITHUB_WORKSPACE/runtime" --check-installed \\\n'
        '            --output "$RUNNER_TEMP/hia-combined259-source-checkout.json"\n'
        '          python3 -I -B runtime/authoring/public_filebytes_combined_v1/bind_sources.py \\\n'
        '            --source "$GITHUB_WORKSPACE/runtime" \\\n'
        '            --output "$RUNNER_TEMP/hia-combined259-rebound-sources.json"\n'
        '          cmp runtime/native/runtime_mcp_sources.json "$RUNNER_TEMP/hia-combined259-rebound-sources.json"\n'
    )
    require(start.count(anchor) == 1, 'original build checkout is ambiguous')
    start = start.replace(anchor, replacement, 1)
    artifact = '            ${{ runner.temp }}/hia-combined259-python/python-archive.sha256\n'
    require(start.count(artifact) == 1, 'original construction evidence upload is ambiguous')
    start = start.replace(artifact, artifact + '            ${{ runner.temp }}/hia-combined259-source-checkout.json\n', 1)
    generated = (start + boundary + business).encode()
    inverse = start.replace(replacement, anchor, 1).replace(
        artifact + '            ${{ runner.temp }}/hia-combined259-source-checkout.json\n', artifact, 1)
    require((inverse + boundary + business).encode() == template, 'complete original workflow inverse differs')
    return generated, selected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--check-installed', action='store_true')
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    output = args.output.absolute()
    require(not output.exists() and not output.is_relative_to(source), 'fresh independent source-checkout output required')
    names, catalog_raw, binding_raw, binding = authority(source)
    template, unused = read(source, TEMPLATE)
    generated, selected = render(template, names)
    health_author_name = 'authoring/runtime_combined259_health_v1/author.py'
    health_raw, health_mode = read(source, health_author_name)
    require(pin(health_raw) == binding['sources'][health_author_name]
            and health_mode == binding['configured_filebytes_composition']['source_modes'][health_author_name],
            'complete health author source identity differs')
    health_author = types.ModuleType('combined259_health_job_author_v1')
    health_author.__file__ = str(source / health_author_name)
    exec(compile(health_raw, health_author.__file__, 'exec'), health_author.__dict__)
    health_products, health_observation = health_author.produce(source, compare=True)
    health_job = health_products['authoring/runtime_combined259_health_v1/health_job.yml']
    prior_workflow = generated
    generated += health_job
    require(generated[:-len(health_job)] == prior_workflow, 'complete prior workflow changed')
    report = dict(schema='hepta.runtime.combined259.complete-checkout-author.v1', status='PASS',
                  source_catalog=pin(catalog_raw), source_binding=pin(binding_raw), selected_paths=selected,
                  bound_source_count=len(names), selected_count=len(selected), workflow=pin(generated),
                  original_workflow=pin(template), complete_original_workflow_inverse=True,
                  business_jobs_changed=False, observer_checkout_changed=False, compiler_checkout_changed=False,
                  original_deadlines_changed=False, native_executed=False,
                  health_observation_jobs_added=2, health_source_reproduction=health_observation)
    if args.check_installed:
        require(read(source, WORKFLOW)[0] == generated, 'installed exact checkout workflow differs')
        modes = binding['configured_filebytes_composition']['source_modes']
        for name in names:
            raw, mode = read(source, name)
            require(pin(raw) == binding['sources'][name] and mode == modes[name],
                    'complete selected source bytes/mode differ: ' + name)
        require(read(source, CATALOG)[0] == catalog_raw and read(source, BINDING)[0] == binding_raw,
                'complete source authority changed during physical verification')
        report.update(complete_bound_physical_source_check=True, original_build_source_check_unchanged=True)
        with output.open('x') as stream:
            json.dump(report, stream, sort_keys=True, indent=2)
            stream.write('\n')
    else:
        output.mkdir(parents=True)
        path = output / WORKFLOW
        path.parent.mkdir(parents=True)
        path.write_bytes(generated)
        path.chmod(0o644)
        (output / 'SOURCE_CHECKOUT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', selected_count=len(selected), complete_physical_check=args.check_installed,
                          native_executed=False), sort_keys=True))


if __name__ == '__main__':
    main()
