def private_open_job_file(name):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=_hepta_directory_pins[-1])
    except FileNotFoundError:
        return None
    except OSError as error:
        raise SystemExit('unsafe remote job file ' + name) from error
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 18:
        os.close(fd)
        raise SystemExit('unsafe remote job file ' + name + ': non-regular or linked inode')
    return fd

def _retirement_stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

def _retirement_read_fence(query, lock_fd):
    fd = private_open_job_file('launch.json')
    if fd is None:
        return None
    try:
        before = os.fstat(fd)
        if stat.S_IMODE(before.st_mode) != 384 or before.st_size > RETIREMENT_MAX_BYTES:
            _retirement_fail('RETIREMENT_FENCE_MODE_OR_SIZE')
        raw = os.read(fd, RETIREMENT_MAX_BYTES + 1)
        after = os.fstat(fd)
        current = os.stat('launch.json', dir_fd=_hepta_directory_pins[-1], follow_symlinks=False)
        if len(raw) != before.st_size or len(raw) > RETIREMENT_MAX_BYTES or _retirement_stamp(before) != _retirement_stamp(after) or (_retirement_stamp(after) != _retirement_stamp(current)):
            _retirement_fail('RETIREMENT_FENCE_CHANGED')
        fence = _retirement_json(raw)
        if not isinstance(fence, dict):
            _retirement_fail('RETIREMENT_FENCE_SCHEMA')
        if fence.get('schema') == RETIREMENT_SCHEMA:
            keys = _RETIREMENT_RECORD_KEYS
        elif fence.get('schema') == RETIREMENT_CURRENT_SCHEMA:
            keys = _RETIREMENT_CURRENT_RECORD_KEYS
        else:
            _retirement_fail('RETIREMENT_FENCE_SCHEMA')
        if set(fence) != keys:
            _retirement_fail('RETIREMENT_FENCE_SCHEMA')
        _retirement_qualification(fence, retained=True)
        if any((fence.get(key) != query.get(key) for key in _RETIREMENT_BINDING_KEYS)):
            _retirement_fail('RETIREMENT_FENCE_IDENTITY')
        if fence['backend'] != 'retired_unobserved' or fence['original_launch_state'] != 'launch_unknown' or fence['historical_execution_outcome'] != 'unknown' or (fence['original_request_must_not_be_replayed'] is not True) or (fence['current_process_quiescence_verified'] is not False) or (fence['business_effects_reverted'] is not False) or (type(fence['created_unix_ms']) is not int) or (not 0 < fence['created_unix_ms'] < 2 ** 63) or (not isinstance(fence['host_alias'], str)) or (not re.fullmatch('[A-Za-z0-9_-]{1,64}', fence['host_alias'])) or ('host_alias' in query and fence['host_alias'] != query['host_alias']):
            _retirement_fail('RETIREMENT_FENCE_CLAIM_OR_SCOPE')
        for name, info in (('directory_identity', os.fstat(_hepta_directory_pins[-1])), ('launch_lock_identity', os.fstat(lock_fd))):
            identity = fence[name]
            if not isinstance(identity, dict) or set(identity) != {'device', 'inode', 'uid'} or any((type(v) is not int or v < 0 for v in identity.values())) or (identity != _retirement_identity(info)):
                _retirement_fail('RETIREMENT_FENCE_FILESYSTEM_IDENTITY')
        if _retirement_encode(fence) != raw:
            _retirement_fail('RETIREMENT_FENCE_NONCANONICAL')
        return (fence, raw, fd)
    except BaseException:
        os.close(fd)
        raise
