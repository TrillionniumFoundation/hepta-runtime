import hashlib,sys
r=sys.stdin.buffer.read(32769)
if len(r)!=13068:raise RuntimeError('stage_source_size')
if hashlib.sha256(r).hexdigest()!='050715424ea08456e4815904315d85bcca74947539d40a72029be7d04bbfbddb':raise RuntimeError('stage_source_SHA')
exec(compile(r,'<frozen-fixed66-byte-stage>','exec'),{'__name__':'__main__','__frozen_source__':r})
