"""Read the complete fixed original R7 artifact; execute no product or native image."""
from pathlib import Path, PurePosixPath
import hashlib, io, json, os, stat, sys, time, urllib.error, urllib.parse, urllib.request, zipfile

REPO = 'TrillionniumFoundation/hepta-runtime'
RUN = 47196976455
JOB = 144577678394
HEAD = '564ed860ddb3cd8561ce3255b3bc26050bbf7a12'
ARTIFACT = 15772997515
SIZE = 1016479802
DIGEST = 'cfa69359107b2b67bb5cf25db1e71cf665bd17c73dfb512305a6f162ebb20198'
NAME = 'hia-common-native-' + HEAD + '-1'
MAX_SELECTED = 160 << 20
EXTRA_INPUTS = {'hia-common-cold/qualification/base/B3.flat': {'bytes': 641344, 'sha256': 'acb6478d1a466d17210611c5fcbbd5aeec3109b0813e917f0bb5c8419f3c33a9'}, 'hia-common-native/current-release-set/installed-release/7d822188edb6b629071383b82f4624e240a5c0add4f21a62dba39bbc70a55a85/hia-release-build': {'bytes': 330573, 'sha256': '5cb995eab1610dabd29403e9a36fc29166067164fb9d64a84b4cd0dfba0f8c56'}, 'hia-common-native/current-release-set/installed-release/7d822188edb6b629071383b82f4624e240a5c0add4f21a62dba39bbc70a55a85/hia-release-owner': {'bytes': 946725, 'sha256': 'df0507054504bc6e5567e6be303ee7f417843ab59631fee7755584acb1f9691f'}, 'hia-common-native/current-release-set/installed-release/7d822188edb6b629071383b82f4624e240a5c0add4f21a62dba39bbc70a55a85/hia-source-build': {'bytes': 814475, 'sha256': 'd3f6ad17b19c179fa799e80d0220e2c20cfe17af2a007b40dd04c16219818073'}, 'hia-common-native/current-release-set/installed-release/7d822188edb6b629071383b82f4624e240a5c0add4f21a62dba39bbc70a55a85/hia-source-capture': {'bytes': 136977, 'sha256': '1b0dc25ceb6d868392fd8a9c6b280a2ca0c15ee30b7975a257085c30e29c09e5'}, 'hia-common-native/current-release-set/installed-release/7d822188edb6b629071383b82f4624e240a5c0add4f21a62dba39bbc70a55a85/hia-subprocess': {'bytes': 198303, 'sha256': 'a2d80e53f9616b5ec7acb4e24b600cb2cff9b42fb72024fef0cf5f955c28c684'}}

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        return None

def require(value, label):
    if not value:
        raise ValueError(label)

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def wire(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()

def main():
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, 'isolated reader')
    out = Path(os.environ['RUNNER_TEMP']) / 'r7-common-original-startup-inputs-v1'
    out.mkdir(mode=0o700)
    token = os.environ.pop('GITHUB_TOKEN')
    started = time.monotonic_ns()
    report = {'schema': 'hepta.runtime.r7-common-startup-input-readback.v1', 'passed': False,
              'artifact': {'id': ARTIFACT, 'bytes': SIZE, 'sha256': DIGEST},
              'original_run': RUN, 'original_job': JOB, 'original_runtime_source': HEAD,
              'native_executed': False, 'original_run_qualified': False, 'selected': [],
              'selected_oversize': [], 'members': []}
    def save(name, raw):
        path = out / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open('xb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        require(path.read_bytes() == raw, 'complete output readback')
        return pin(raw)
    def api(path, redirect=False):
        require(path.startswith('/repos/' + REPO + '/'), 'fixed repository API only')
        request = urllib.request.Request('https://api.github.com' + path, headers={
            'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'hepta-fixed-original-artifact-reader'})
        opener = urllib.request.build_opener(NoRedirect())
        try:
            with opener.open(request, timeout=45) as response:
                raw = response.read(8 << 20)
                require(len(raw) < 8 << 20, 'bounded complete metadata')
                return raw
        except urllib.error.HTTPError as error:
            if redirect and error.code in (301, 302, 303, 307, 308):
                location = error.headers.get('Location', '')
                parsed = urllib.parse.urlsplit(location)
                host = parsed.hostname or ''
                require(parsed.scheme == 'https' and not parsed.username and not parsed.password and
                        (host.endswith('.blob.core.windows.net') or host.endswith('.actions.githubusercontent.com') or
                         host.endswith('.githubusercontent.com')), 'official artifact object location')
                return location
            raise RuntimeError('GitHub metadata HTTP status ' + str(error.code)) from None
    try:
        raw = api('/repos/' + REPO + '/actions/runs/' + str(RUN))
        run = json.loads(raw)
        require(run['id'] == RUN and run['head_sha'] == HEAD and run['status'] == 'completed' and
                run['conclusion'] == 'failure', 'exact original completed failed run')
        report['run_metadata'] = save('metadata/original-run.json', raw)
        raw = api('/repos/' + REPO + '/actions/jobs/' + str(JOB))
        job = json.loads(raw)
        require(job['id'] == JOB and job['run_id'] == RUN and job['head_sha'] == HEAD and
                job['conclusion'] == 'failure', 'exact original failed job')
        report['job_metadata'] = save('metadata/original-job.json', raw)
        raw = api('/repos/' + REPO + '/actions/artifacts/' + str(ARTIFACT))
        metadata = json.loads(raw)
        require(metadata['id'] == ARTIFACT and metadata['size_in_bytes'] == SIZE and
                metadata['digest'] == 'sha256:' + DIGEST and metadata['name'] == NAME and
                metadata['expired'] is False and metadata['workflow_run']['id'] == RUN and
                metadata['workflow_run']['head_sha'] == HEAD, 'exact original complete artifact metadata')
        report['artifact_metadata'] = save('metadata/original-artifact.json', raw)
        location = api('/repos/' + REPO + '/actions/artifacts/' + str(ARTIFACT) + '/zip', redirect=True)
        # The signed object request has no GitHub authorization header.
        archive = io.BytesIO(); digest = hashlib.sha256()
        with urllib.request.urlopen(urllib.request.Request(location), timeout=60) as response:
            while True:
                block = response.read(2 << 20)
                if not block:
                    break
                archive.write(block); digest.update(block)
                require(archive.tell() <= SIZE, 'original ZIP extent')
        del location
        require(archive.tell() == SIZE and digest.hexdigest() == DIGEST, 'whole original ZIP SHA256')
        report['complete_zip_read'] = True
        print('COMPLETE_ORIGINAL_ZIP', SIZE, DIGEST, flush=True)
        selected_bytes = 0
        with zipfile.ZipFile(archive) as original:
            members = original.infolist()
            require(len(members) == 3454 and len({item.filename for item in members}) == len(members), 'all original unique ZIP members')
            for index, item in enumerate(members):
                name = item.filename; path = PurePosixPath(name)
                require(not item.flag_bits & 1 and not item.is_dir() and not path.is_absolute() and
                        '..' not in path.parts and '\\' not in name, 'ordinary bounded artifact path')
                wanted = name.startswith(('hia-common-stage/', 'hia-common-cold/', 'hia-common-post/',
                                         'hia-common-release/', 'hia-common-native/', 'hia-common-language')) and (
                          name.endswith(('.json', '.jsonl', '.stderr', '.stdout', '.log', '.trace', '.txt')))
                wanted = wanted or name in EXTRA_INPUTS
                keep = wanted and item.file_size <= 16 << 20
                if wanted and not keep:
                    report['selected_oversize'].append({'path': name, 'bytes': item.file_size})
                hasher = hashlib.sha256(); chunks = []; size = 0
                with original.open(item) as stream:
                    while True:
                        chunk = stream.read(1 << 20)
                        if not chunk:
                            break
                        size += len(chunk); hasher.update(chunk)
                        if keep:
                            chunks.append(chunk)
                require(size == item.file_size, 'complete original member')
                row = {'path': name, 'bytes': size, 'sha256': hasher.hexdigest(),
                       'crc32': format(item.CRC, '08x'), 'zip_external_attr': item.external_attr}
                report['members'].append(row)
                if name in EXTRA_INPUTS:
                    require({key: row[key] for key in ('bytes', 'sha256')} == EXTRA_INPUTS[name], 'exact complete original startup input')
                if keep:
                    require(selected_bytes + size <= MAX_SELECTED, 'bounded complete diagnostic export')
                    raw = b''.join(chunks); saved = save('selected/' + name, raw)
                    report['selected'].append({**row, 'git_blob': saved['git_blob']})
                    selected_bytes += size
                if index % 500 == 0:
                    print('COMPLETE_MEMBER_PROGRESS', index, len(members), flush=True)
        require(set(EXTRA_INPUTS) <= {row['path'] for row in report['selected']}, 'all six original startup inputs preserved')
        report['extra_startup_inputs'] = EXTRA_INPUTS
        report.update(passed=True, all_original_members_complete=True, all_original_crc_and_sha=True,
                      selected_bytes=selected_bytes, total_original_uncompressed_bytes=sum(row['bytes'] for row in report['members']))
    except BaseException as error:
        report['error_type'] = type(error).__name__
        report['error'] = str(error)
        raise
    finally:
        report['elapsed_nanoseconds'] = str(time.monotonic_ns() - started)
        save('readback.json', wire(report))
        print('R7_ORIGINAL_READBACK_RESULT', json.dumps({key: report.get(key) for key in
              ('passed', 'error_type', 'error', 'elapsed_nanoseconds', 'selected_bytes', 'total_original_uncompressed_bytes')}), flush=True)

if __name__ == '__main__':
    main()
