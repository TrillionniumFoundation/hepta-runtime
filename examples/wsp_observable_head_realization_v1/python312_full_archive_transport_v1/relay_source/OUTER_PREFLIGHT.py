import hashlib,sys
raw=sys.stdin.buffer.read(18861)
assert len(raw)==18860
assert hashlib.sha256(raw).hexdigest()=="4f29dd5e0c6ba1792615361b05e87f20d74c8cdca3b6150e824b82484b66d113"
exec(compile(raw,"RELAY_ORIGINAL_ARCHIVE.py","exec"),{"__name__":"__main__","__sealed_source__":raw})
