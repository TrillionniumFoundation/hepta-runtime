def _hr_seal(raw, name='hepta-selected-worker-entry', mode=320):
    fd = _hr_os.memfd_create(name, _hr_os.MFD_CLOEXEC | _hr_os.MFD_ALLOW_SEALING)
    try:
        _hr_os.fchmod(fd, mode)
        offset = 0
        while offset < len(raw):
            count = _hr_os.write(fd, raw[offset:])
            if count <= 0:
                _hr_reject('entry image write incomplete')
            offset += count
        seals = _hr_fcntl.F_SEAL_SEAL | _hr_fcntl.F_SEAL_WRITE | _hr_fcntl.F_SEAL_GROW | _hr_fcntl.F_SEAL_SHRINK
        _hr_fcntl.fcntl(fd, _hr_fcntl.F_ADD_SEALS, seals)
        if _hr_fcntl.fcntl(fd, _hr_fcntl.F_GET_SEALS) != seals or _hr_os.pread(fd, len(raw) + 1, 0) != raw:
            _hr_reject('entry image seal or full readback differs')
        if _hr_os.lseek(fd, 0, _hr_os.SEEK_SET) != 0:
            _hr_reject('sealed capture position differs')
        return fd
    except BaseException:
        _hr_os.close(fd)
        raise
