def require(value, message):
    if not value:
        raise ValueError(message)

def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())

def regular(root, name):
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts, "ordinary relative source path")
    path = root / relative
    require(path.resolve(strict=True) == path and not path.is_symlink()
            and stat.S_ISREG(path.stat().st_mode), "ordinary source file required: " + str(name))
    return path.read_bytes(), stat.S_IMODE(path.stat().st_mode)

def identity(root, name):
    raw, mode = regular(root, name)
    return {**pin(raw), "mode": mode}

def file_names(root):
    names = set()
    for directory in DIRECTORIES:
        folder = root / directory
        if not folder.exists():
            continue
        require(folder.resolve(strict=True) == folder and folder.is_dir(), "ordinary source directory")
        for path in folder.rglob("*"):
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            require(not path.is_symlink(), "source projection refuses symbolic links")
            if not path.is_dir():
                names.add(path.relative_to(root).as_posix())
    for name in ROOT_FILES:
        if (root / name).exists():
            names.add(name)
    return sorted(names)

def snapshot(root):
    return {name: identity(root, name) for name in file_names(root)}
