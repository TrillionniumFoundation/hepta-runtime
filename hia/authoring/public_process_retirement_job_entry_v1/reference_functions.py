def _retirement_validate_job_entry(raw):
    parent_fd, job_fd = _hepta_directory_pins[-2:]
    leaf = raw.split('/')[-1]
    pinned = os.fstat(job_fd)
    current = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
    if not stat.S_ISDIR(current.st_mode) or current.st_uid != os.geteuid() or stat.S_IMODE(current.st_mode) != 448 or ((current.st_dev, current.st_ino) != (pinned.st_dev, pinned.st_ino)):
        _retirement_fail('RETIREMENT_JOB_ENTRY_REPLACED')

def _retirement_sync_job_entry(raw):
    _retirement_validate_job_entry(raw)
    os.fsync(_hepta_directory_pins[-2])
    _retirement_validate_job_entry(raw)
