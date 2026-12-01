"""Append original health observations without changing the three business jobs.

The complete previous checkout author and workflow remain physical preimages.
Both new health jobs are derived from the original business job with explicit
reversible edits. The existing complete construction checkout is still rendered
by its original function before the independently admitted health block is added.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import stat
import types

BASE = 'authoring/runtime_combined259_health_v1'
ORIGINAL = BASE + '/original_checkout_author.py'
AUTHOR = 'authoring/runtime_combined259_checkout_v1/author.py'
TEMPLATE = 'authoring/runtime_combined259_checkout_v1/original_workflow.yml'
JOB = BASE + '/health_job.yml'
DRIVER = 'scripts/qualify_hia_combined259_health_v1.py'
CAPTURES = BASE + '/CAPTURES.json'
ORIGINAL_PIN = dict(bytes=9564, sha256='f414297cd5fa9443ae3bc0d111b71ba163a8a198137f2351327449d679c36e9b')
TEMPLATE_PIN = dict(bytes=10764, sha256='f4cfc4c9a27b139adad7527d2df50520bffc5c2121fe7de0427260fe28402e04')
DRIVER_PIN = dict(bytes=18226, sha256='288fedb8f96bb5645d4e8de633667b7275cbe8387e4c8fdcaabd34828da580de')


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def read(root, name):
    path = root / name
    require(path.resolve(strict=True) == path, 'redirected health author input')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, 'unique regular author input required')
        raw = stream.read()
        after = os.fstat(stream.fileno())
        now = path.stat(follow_symlinks=False)
        fields = ('st_dev', 'st_ino', 'st_size', 'st_mode', 'st_nlink', 'st_mtime_ns', 'st_ctime_ns')
        require(len(raw) == after.st_size and all(getattr(before, k) == getattr(after, k) == getattr(now, k)
                for k in fields), 'complete health author input changed')
    return raw


def replace_exact(text, edits):
    actual = []
    for before, after, count in edits:
        require(before != after and text.count(before) == count and after not in text,
                'health derivation anchor differs')
        text = text.replace(before, after)
        actual.append((before, after, count))
    return text, actual


def inverse(text, edits):
    for before, after, count in reversed(edits):
        require(text.count(after) == count, 'health derivation inverse domain differs')
        text = text.replace(after, before)
    return text


def derive_job(template):
    require(pin(template) == TEMPLATE_PIN, 'complete original workflow differs')
    text = template.decode('utf-8')
    boundary = '\n  business:\n'
    require(text.count(boundary) == 1, 'original business job boundary differs')
    original = boundary + text.split(boundary, 1)[1]
    edits = [
        ('\n  business:\n', '\n  health:\n', 1),
        ('name: Actual combined259 retained public ', 'name: Actual combined259 original health ', 1),
        (' bodies and lifecycle\n', ' transport and lifecycle\n', 1),
        ('lane: [read, write, upload]', 'transport: [controlled, openssh]', 1),
        ('matrix.lane', 'matrix.transport', original.count('matrix.lane')),
        ('--lane ', '--transport ', 1),
        ('scripts/qualify_hia_combined259_business_v2.py', 'scripts/qualify_hia_combined259_health_v1.py', 1),
        ('hia-combined259-business', 'hia-combined259-health', original.count('hia-combined259-business')),
        ('name: Prove original business source inverse and execute all unchanged lane cases',
         'name: Verify original health captures and execute the unchanged health body', 1),
        ('name: Preserve complete original business fixtures and all failure bytes',
         'name: Preserve complete original health fixtures and all failure bytes', 1),
        ('name: Retain the complete same-head business observation',
         'name: Retain the complete same-head health observation', 1),
        ('          "$HIA_REFERENCE_PYTHON" -I -B runtime/tests/hia_native/test_combined259_observer_sources_v2.py\n',
         '          "$HIA_REFERENCE_PYTHON" -I -B runtime/tests/hia_native/test_combined259_observer_sources_v2.py\n'
         '          "$HIA_REFERENCE_PYTHON" -I -B runtime/tests/hia_native/test_combined259_health_sources_v1.py\n'
         '          "$HIA_REFERENCE_PYTHON" -I -B runtime/tests/hia_native/test_read_fallback_restore.py\n', 1),
    ]
    derived, operations = replace_exact(original, edits)
    require(inverse(derived, operations) == original, 'whole original business job inverse differs')
    require('    timeout-minutes: 15\n' in derived, 'original scheduling window changed')
    return derived.encode('utf-8'), operations, original.encode('utf-8')


def derive_checkout(original):
    require(pin(original) == ORIGINAL_PIN, 'complete original checkout author differs')
    anchor = '    generated, selected = render(template, names)\n'
    added = anchor + """    health_author_name = 'authoring/runtime_combined259_health_v1/author.py'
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
"""
    edits = [
        ('import stat\n', 'import stat\nimport types\n', 1),
        (anchor, added, 1),
        ('                  original_deadlines_changed=False, native_executed=False)\n',
         '                  original_deadlines_changed=False, native_executed=False,\n'
         '                  health_observation_jobs_added=2, health_source_reproduction=health_observation)\n', 1),
    ]
    derived, operations = replace_exact(original.decode('utf-8'), edits)
    require(inverse(derived, operations).encode('utf-8') == original, 'whole original checkout author inverse differs')
    return derived.encode('utf-8'), operations


def produce(root, compare=True):
    root = Path(root).resolve(strict=True)
    original = read(root, ORIGINAL)
    template = read(root, TEMPLATE)
    driver = read(root, DRIVER)
    require(pin(driver) == DRIVER_PIN, 'complete independent health observer differs')
    capture_raw = read(root, CAPTURES)
    support = types.ModuleType('combined259_health_capture_admission_v1')
    support.__file__ = str(root / DRIVER)
    exec(compile(driver, support.__file__, 'exec'), support.__dict__)
    originals = support.captures(capture_raw)
    job, job_edits, original_job = derive_job(template)
    checkout, checkout_edits = derive_checkout(original)
    products = {AUTHOR: checkout, JOB: job}
    if compare:
        for name, raw in products.items():
            require(read(root, name) == raw, 'installed complete health product differs: ' + name)
    report = dict(schema='hepta.runtime.combined259.original-health-author.v1', status='PASS',
                  original_checkout_author=pin(original), original_workflow=pin(template),
                  complete_original_business_job=pin(original_job), health_driver=pin(driver),
                  original_capture_container=pin(capture_raw),
                  original_captures={name: pin(raw) for name, raw in originals.items()},
                  products={name: pin(raw) for name, raw in products.items()},
                  original_parameter_records=1029, original_value_records=3064,
                  new_health_transports=['controlled', 'openssh'],
                  complete_original_checkout_author_inverse=True, complete_original_business_job_inverse=True,
                  existing_business_jobs_changed=False, original_health_body_changed=False,
                  original_inner_deadlines_changed=False, original_captures_synthesized=False,
                  native_executed=False, historical_pass_transferred=False)
    return products, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--compare', action='store_true')
    args = parser.parse_args()
    root = args.source.resolve(strict=True)
    output = args.output.absolute()
    require(not os.path.lexists(output) and not output.is_relative_to(root)
            and not root.is_relative_to(output) and not any(p.is_symlink() for p in output.parents),
            'fresh independent author output required')
    products, report = produce(root, compare=args.compare)
    output.mkdir(parents=True, exist_ok=False)
    for name, raw in products.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            os.fchmod(stream.fileno(), 0o644)
            stream.write(raw)
    (output / 'SOURCE_REPRODUCTION.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', products=len(products), native_executed=False), sort_keys=True))


if __name__ == '__main__':
    main()
