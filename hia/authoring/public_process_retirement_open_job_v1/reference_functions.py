def private_job_directory(raw, create=False):
    if not isinstance(raw, str) or not raw.startswith('/') or any((p in ('.', '..') for p in raw.split('/'))):
        raise SystemExit('unsafe remote job path')
    parts = [p for p in raw.split('/') if p]
    if len(parts) < 3 or parts[-2] != 'jobs':
        raise SystemExit('remote job path must name a dedicated state/jobs/job directory')
    shared_access = getattr(os, 'O_PATH', os.O_RDONLY) if sys.platform == 'linux' else os.O_RDONLY
    path_only_shared = shared_access != os.O_RDONLY
    directory_flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open('/', shared_access | directory_flags)
    _hepta_directory_pins.append(fd)
    for offset, part in enumerate(parts):
        private = offset >= len(parts) - 3
        if create and private and (not path_only_shared):
            try:
                os.mkdir(part, mode=448, dir_fd=fd)
                os.fsync(fd)
            except FileExistsError:
                pass
        access = os.O_RDONLY if private else shared_access
        try:
            child = os.open(part, access | directory_flags, dir_fd=fd)
        except FileNotFoundError:
            if not (create and private and path_only_shared):
                raise
            sync_parent = os.open('.', os.O_RDONLY | directory_flags, dir_fd=fd)
            _hepta_directory_pins.append(sync_parent)
            pinned = os.fstat(fd)
            readable = os.fstat(sync_parent)
            if (pinned.st_dev, pinned.st_ino) != (readable.st_dev, readable.st_ino):
                raise SystemExit('remote parent directory identity changed; no directory created')
            try:
                os.mkdir(part, mode=448, dir_fd=sync_parent)
            except FileExistsError:
                pass
            else:
                os.fsync(sync_parent)
            child = os.open(part, os.O_RDONLY | directory_flags, dir_fd=sync_parent)
        _hepta_directory_pins.append(child)
        info = os.fstat(child)
        if private and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 448):
            raise SystemExit('unsafe remote state/jobs/job directory; existing permissions are never repaired')
        fd = child
    os.fchdir(fd)
    return pathlib.Path('.')

def _retirement_open_job(raw):
    """Create only the final job component; missing ancestors fail closed."""
    pins_before = len(_hepta_directory_pins)
    parts = [part for part in raw.split('/') if part]
    try:
        return private_job_directory(raw)
    except FileNotFoundError as error:
        if error.filename != parts[-1] or len(_hepta_directory_pins) - pins_before != len(parts):
            raise
        parent = _hepta_directory_pins[-1]
        try:
            os.mkdir(parts[-1], 448, dir_fd=parent)
        except FileExistsError:
            pass
        else:
            os.fsync(parent)
        fd = os.open(parts[-1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        _hepta_directory_pins.append(fd)
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 448:
            _retirement_fail('RETIREMENT_UNSAFE_JOB_DIRECTORY')
        os.fchdir(fd)
        return pathlib.Path('.')
