def _retirement_open_lock(create, exclusive):
    flags = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    flags |= os.O_RDWR | os.O_CREAT if create else os.O_RDONLY
    fd = os.open('launch.lock', flags, 384, dir_fd=_hepta_directory_pins[-1])
    try:
        info = os.fstat(fd)
        current = os.stat('launch.lock', dir_fd=_hepta_directory_pins[-1], follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() or (stat.S_IMODE(info.st_mode) != 384) or ((current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)):
            _retirement_fail('RETIREMENT_UNSAFE_LAUNCH_LOCK')
        fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        _retirement_validate_live_lock(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise

def _retirement_validate_live_lock(fd):
    info = os.fstat(fd)
    current = os.stat('launch.lock', dir_fd=_hepta_directory_pins[-1], follow_symlinks=False)
    if not stat.S_ISREG(current.st_mode) or current.st_nlink != 1 or current.st_uid != os.geteuid() or (stat.S_IMODE(current.st_mode) != 384) or ((current.st_dev, current.st_ino) != (info.st_dev, info.st_ino)):
        _retirement_fail('RETIREMENT_LAUNCH_LOCK_REPLACED')
