import hashlib,sys
raw=sys.stdin.buffer.read(31638)
assert len(raw)==31637
assert hashlib.sha256(raw).hexdigest()=="c9cea519f05ee1b3127ae05d2936992d6d0731060eef2de5f9c8e80d7fdb524f"
exec(compile(raw,"RESTORE_MISSING_RUNTIME.py","exec"),{"__name__":"__main__","__sealed_source__":raw})
