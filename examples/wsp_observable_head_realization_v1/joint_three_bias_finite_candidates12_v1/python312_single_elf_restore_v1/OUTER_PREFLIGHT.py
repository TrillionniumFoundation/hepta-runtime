import hashlib,sys
raw=sys.stdin.buffer.read(17717)
if len(raw)!=17716 or hashlib.sha256(raw).hexdigest()!="390eca7b5a1fd07c2d20d625235754be28009a475cce739a9fb9d51976b80cd9":
    raise SystemExit("SEALED_RESTORE_SOURCE_MISMATCH")
exec(compile(raw,"RESTORE_SINGLE_ELF.py","exec"),{"__name__":"__main__","__file__":"RESTORE_SINGLE_ELF.py","__sealed_source__":raw})
