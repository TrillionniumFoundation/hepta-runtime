def _retirement_publish_fence_raw(raw):
    if len(raw) > RETIREMENT_MAX_BYTES:
        _retirement_fail('RETIREMENT_FENCE_TOO_LARGE')
    fd = os.open('launch.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 384, dir_fd=_hepta_directory_pins[-1])
    try:
        view = memoryview(raw)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                _retirement_fail('RETIREMENT_SHORT_WRITE')
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(_hepta_directory_pins[-1])

def _retirement_resync_fence_raw(retained_fd, lock_fd):
    os.fsync(retained_fd)
    os.fsync(lock_fd)
    os.fsync(_hepta_directory_pins[-1])
