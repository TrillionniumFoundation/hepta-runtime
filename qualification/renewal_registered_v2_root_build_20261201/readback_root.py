"""Independent complete official root-build byte readback; never execute the ELF."""
import hashlib
import json
import math
from pathlib import Path, PurePosixPath
import resource
import stat
import sys
import tarfile
import time
import zipfile

SOURCE = '72782bc224f14bf827adf6d6b06ae28bfe91282b'
TREE = 'dd79986e7f2678c63d37f0f61affb8a4db92be03'
MATH = 'f8169d5b65658cf7e1a3ebba0726ad4212e7b08e8ef87c2eab69bfe25c41caac'
MATH_PATHS = (
    'src/mcp/weight_semantic/lib.rs', 'src/mcp/weight_semantic/complete_graph.rs',
    'src/mcp/weight_semantic/numeric_profile.rs',
    'qualification/renewal_exp235_terminal_20261130/src/lib.rs',
    'qualification/renewal_exp235_terminal_20261130/Cargo.toml',
    'qualification/renewal_numpy_exp_compat_20261130/src/lib.rs',
    'qualification/renewal_numpy_exp_compat_20261130/src/constants.rs',
    'qualification/renewal_numpy_exp_compat_20261130/Cargo.toml',
    'qualification/renewal_numpy_tanh_compat_20261129/src/lib.rs',
    'qualification/renewal_numpy_tanh_compat_20261129/src/coefficients.rs',
    'qualification/renewal_numpy_tanh_compat_20261129/Cargo.toml',
    'qualification/renewal_exact_envelope_20261129/Cargo.toml',
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def file_pin(path):
    with path.open('rb') as f:
        return dict(bytes=path.stat().st_size, sha256=hashlib.file_digest(f, 'sha256').hexdigest())


def safe(name):
    p = PurePosixPath(name)
    require(name and '\\' not in name and not p.is_absolute() and all(x not in ('', '.', '..') for x in p.parts), 'safe archive member')
    require(p.as_posix() == name, 'canonical archive member')
    return p


def git_hash(kind, raw):
    return hashlib.sha1(kind+b' '+str(len(raw)).encode()+b'\0'+raw).digest()


def tree_hash(node):
    entries = []
    for name, value in node.items():
        if type(value) is dict:
            mode, oid = b'40000', tree_hash(value)
        else:
            mode, oid = value
        entries.append((name.encode()+(b'/' if mode == b'40000' else b''), mode+b' '+name.encode()+b'\0'+oid))
    return git_hash(b'tree', b''.join(v for _,v in sorted(entries)))


def main(base):
    origin = time.monotonic()
    base = Path(base).resolve(strict=True)
    out = base/'readback'
    out.mkdir(mode=0o700, exist_ok=False)
    artifact = out/'artifact'; artifact.mkdir()
    result = dict(schema='hepta-combined-v2-root-build-readback-v1', complete=False,
        source_commit=SOURCE, source_tree=TREE, new_native_invocations=0,
        new_controls=0, original_inputs_opened=0, original_graph_calls=0,
        root_binary_is_not_the_test_ELF=True, normal_release_gates_replaced=False)
    try:
        run_raw = (base/'OFFICIAL_RUN.original.json').read_bytes()
        jobs_raw = (base/'OFFICIAL_JOBS.original.json').read_bytes()
        run, jobs = json.loads(run_raw), json.loads(jobs_raw)
        require(run['id'] == 46560497433 and run['head_sha'] == SOURCE and run['run_attempt'] == 1
            and run['status'] == 'completed' and run['conclusion'] == 'success', 'original official run terminal')
        rows = jobs['jobs']
        require(len(rows) == 1 and rows[0]['id'] == 142346427596 and rows[0]['run_id'] == run['id']
            and rows[0]['status'] == 'completed' and rows[0]['conclusion'] == 'success', 'original official job terminal')
        require(all(s['status'] == 'completed' and s['conclusion'] == 'success' for s in rows[0]['steps']), 'all original job steps successful')
        result['official'] = dict(run=run['id'], job=rows[0]['id'], attempt=1,
            conclusion='success', run_raw=pin(run_raw), jobs_raw=pin(jobs_raw),
            complete_job_log=file_pin(base/'JOB.original.log'))
        archive = base/'original_artifact.zip'
        result['archive'] = file_pin(archive)
        members = {}
        with zipfile.ZipFile(archive) as z:
            infos = z.infolist()
            require(len(infos) <= 128 and len({i.filename for i in infos}) == len(infos), 'unique bounded artifact members')
            require(sum(i.file_size for i in infos) <= (512 << 20)+(1 << 20), 'complete artifact size cap')
            for info in infos:
                if info.is_dir():
                    safe(info.filename.rstrip('/'))
                    continue
                name = safe(info.filename).as_posix()
                require(not stat.S_ISLNK(info.external_attr >> 16), 'no ZIP links')
                path = artifact/name
                path.parent.mkdir(parents=True, exist_ok=True)
                digest = hashlib.sha256(); count = 0
                with z.open(info) as src, path.open('xb') as dst:
                    while True:
                        block = src.read(1 << 20)
                        if not block: break
                        dst.write(block); digest.update(block); count += len(block)
                require(count == info.file_size, 'whole ZIP file size and CRC')
                members[name] = dict(bytes=count, sha256=digest.hexdigest())
        result['artifact_members'] = members
        build = json.loads((artifact/'BUILD_RESULT.json').read_bytes())
        binary = json.loads((artifact/'ROOT_BINARY.json').read_bytes())
        require(build['schema'] == 'hepta-combined-v2-root-build-v1' and build['complete'] is True
            and build['source_commit'] == SOURCE and build['source_tree'] == TREE
            and build['root_build_attempts'] == 1 and build['root_executable_invocations'] == 0
            and build['test_invocations'] == 0, 'single successful root-only build')
        require(set(members) == set(build['artifacts']) | {'BUILD_RESULT.json'}
            and all(members[k] == v for k,v in build['artifacts'].items()), 'exact artifact coverage and full SHA')
        require(binary['schema'] == 'hepta.combined-v2.root-only-executable.v1'
            and binary['source_commit'] == SOURCE and binary['source_tree'] == TREE
            and binary['math_source_sha256'] == MATH
            and binary['binary'] == build['root_binary']
            and build['root_binary_manifest'] == members['ROOT_BINARY.json']
            and binary['source_archive'] == members['source.tar.gz'], 'root manifest identity')
        require(binary['root_executable_executed'] is False and binary['full_four_binary_release_package'] is False
            and binary['normal_release_gates_replaced'] is False and binary['production_eligible'] is False,
            'research root-only scope')
        require(build['sources_before'] == build['sources_after'], 'full source unchanged before/after build')
        require(all(c['returncode'] == 0 and c['status'] == 'RETURNED' and c['direct_child_reaped'] is True
            and c['process_group_alive_after_wait'] is False and not c.get('timed_out') for c in build['commands']),
            'all build child commands returned')
        for c in build['commands']:
            require(members[c['stdout_path']] == c['stdout'] and members[c['stderr_path']] == c['stderr'], 'command logs bound')
            require(all(type(c[k]) in (int,float) and math.isfinite(c[k]) and c[k] >= 0
                for k in ('waited_child_cpu_seconds','wall_seconds')), 'finite measured build cost')
        artifact_messages = [json.loads(line) for line in (artifact/'build-root-runtime.stdout').read_text().splitlines() if line.strip()]
        selected = [m for m in artifact_messages if m.get('reason') == 'compiler-artifact'
            and m.get('target',{}).get('name') == 'hepta-runtime'
            and m.get('target',{}).get('kind') == ['bin'] and not m.get('profile',{}).get('test') and m.get('executable')]
        require(len(selected) == 1 and selected[0] == binary['compiler_artifact'], 'actual unique Cargo compiler artifact')
        declared = binary['binary']
        require(declared['path'] == 'bin/hepta-runtime' and declared['build_path'] == 'target/release/hepta-runtime'
            and declared['mode'] == '0755' and {k:declared[k] for k in ('bytes','sha256')} == members[declared['path']], 'complete root ELF')
        with (artifact/declared['path']).open('rb') as f:
            require(f.read(4) == b'\x7fELF', 'retained executable ELF header')
        result['binary'] = members[declared['path']]
        result['complete_root_elf_verified'] = True

        # Reconstruct the complete tracked Git tree from actual tar bytes and modes.
        # Tar links are hashed as link data only, never followed or extracted.
        nodes, source_pins, retained = {}, {}, {}
        wanted = set(MATH_PATHS) | {'Cargo.lock', 'qualification/renewal_registered_exp235_optin_20261201/PATCH_PROTOCOL.json',
            'qualification/renewal_registered_v2_root_build_20261201/BUILD_PLAN.json'}
        count = 0
        with tarfile.open(artifact/'source.tar.gz', 'r:gz') as tar:
            for member in tar:
                name = safe(member.name.rstrip('/')).as_posix()
                require(name == 'source' or name.startswith('source/'), 'source tar prefix')
                if member.isdir(): continue
                name = name[len('source/'):]
                require(name and name not in source_pins and (member.isfile() or member.issym()), 'unique source file/link')
                count += member.size
                require(count <= 1 << 30, 'bounded whole uncompressed source')
                if member.issym():
                    raw = member.linkname.encode()
                    identity = git_hash(b'blob', raw)
                    source_pins[name] = dict(**pin(raw), mode='120000')
                    mode = b'120000'
                else:
                    data = tar.extractfile(member)
                    digest = hashlib.sha256()
                    git_digest = hashlib.sha1(b'blob '+str(member.size).encode()+b'\0')
                    size = 0; pieces = []
                    while True:
                        block = data.read(1 << 20)
                        if not block: break
                        digest.update(block); git_digest.update(block); size += len(block)
                        if name in wanted: pieces.append(block)
                    require(size == member.size, 'whole tar member')
                    mode = b'100755' if member.mode & 0o111 else b'100644'
                    identity = git_digest.digest()
                    source_pins[name] = dict(bytes=size, sha256=digest.hexdigest(), mode=mode.decode())
                    if name in wanted: retained[name] = b''.join(pieces)
                parts = PurePosixPath(name).parts; node = nodes
                for part in parts[:-1]:
                    node = node.setdefault(part,{})
                    require(type(node) is dict, 'no source file/directory collision')
                require(parts[-1] not in node, 'no source tree duplicate')
                node[parts[-1]] = (mode, identity)
            comment = tar.pax_headers.get('comment')
        require(tree_hash(nodes).hex() == TREE, 'complete original Git tree reconstructed from source archive')
        require(comment in (None,SOURCE), 'source archive commit header')
        source_record = build['sources_before']
        for entry in source_record['qualified_patch_source_files'] + source_record['build_source_files']:
            require({k:source_pins[entry['path']][k] for k in ('bytes','sha256')} == {k:entry[k] for k in ('bytes','sha256')}, 'frozen source body bytes')
        require(pin(retained['Cargo.lock']) == binary['cargo_lock'], 'complete unchanged Cargo lock')
        digest = hashlib.sha256(b'hepta.fused-tanh-exp235-complete-numeric-source.v2\0')
        for name in MATH_PATHS:
            raw = retained[name]
            require(pin(raw) == source_record['math_files'][name], 'exact math source bytes')
            digest.update(len(name.encode()).to_bytes(8,'little')); digest.update(name.encode())
            digest.update(len(raw).to_bytes(8,'little')); digest.update(raw)
        require(digest.hexdigest() == MATH, 'full twelve-source numeric commitment')
        result.update(source_archive=members['source.tar.gz'], source_archive_full_verified=True,
            reconstructed_tree_sha256_authority=False, reconstructed_git_tree_sha1=TREE,
            source_file_count=len(source_pins), source_files=source_pins,
            math_source_sha256=MATH, build_result=members['BUILD_RESULT.json'],
            root_binary_manifest=members['ROOT_BINARY.json'], complete=True,
            all_waited_child_cpu_seconds=build['all_waited_child_cpu_seconds'],
            driver_cpu_seconds=build['driver_cpu_seconds'], build_wall_seconds=build['wall_seconds_before_final_receipt'],
            build_cost_scope=build['cost_scope'], final_encoding_upload_cleanup_cpu='UNKNOWN')
    except BaseException as exc:
        result['error'] = dict(type=type(exc).__name__, message=str(exc))
    usage = resource.getrusage(resource.RUSAGE_SELF)
    result['readback_cost'] = dict(cpu_cumulative=usage.ru_utime+usage.ru_stime, wall_seconds=time.monotonic()-origin,
        new_native_invocations=0, cost_scope='Readback process CPU through final record construction; encoding/write tail excluded.')
    # Keep the large source/member inventory separate; the admission record remains bounded.
    inventory = dict(source_files=result.pop('source_files',{}), artifact_members=result.pop('artifact_members',{}))
    inv_raw = (json.dumps(inventory,sort_keys=True,indent=2)+'\n').encode()
    (out/'FULL_MEMBERS.json').write_bytes(inv_raw)
    result['complete_member_inventory'] = pin(inv_raw)
    raw = (json.dumps(result,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    (out/'READBACK.json').write_bytes(raw)
    print(json.dumps(dict(complete=result['complete'], error=result.get('error'), readback=pin(raw),
        root_binary=result.get('binary'), source_files=result.get('source_file_count')), sort_keys=True))
    return 0 if result['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1]))
