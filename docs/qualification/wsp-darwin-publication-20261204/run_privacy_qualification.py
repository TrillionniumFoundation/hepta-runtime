#!/usr/bin/env python3
"""Darwin ACL counterexamples and the final descriptor privacy gate."""
import argparse
import ctypes
import hashlib
import json
import os
import pathlib
import subprocess
import time


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--binary',type=pathlib.Path,required=True)
    parser.add_argument('--root',type=pathlib.Path,required=True)
    args=parser.parse_args()
    root=args.root
    root.mkdir(mode=0o700,exist_ok=False)
    records=[]
    started=time.monotonic()

    def probe(path,passes,tag,operation='privacy'):
        p=subprocess.run([str(args.binary),operation,str(path)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=15)
        record={'case':tag,'exit_code':p.returncode,'stdout':p.stdout,'stderr':p.stderr,
                'expected_acceptance':passes,'observed_mode':oct(path.stat().st_mode&0o777)}
        records.append(record)
        (root/'privacy-progress.json').write_text(json.dumps(records,indent=2)+'\n')
        assert (p.returncode==0)==passes,record

    def chmod(*parts):
        p=subprocess.run(['/bin/chmod']+list(parts),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=10)
        assert p.returncode==0,(p.stdout,p.stderr)

    def create(path):
        fd=os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        os.write(fd,b'synthetic ACL qualification bytes');os.fsync(fd);os.close(fd)

    plain=root/'plain';plain.mkdir(mode=0o700)
    member=plain/'member';create(member)
    probe(plain,True,'plain_0700_directory')
    probe(member,True,'plain_0600_file')
    inherited=root/'inherited';inherited.mkdir(mode=0o700)
    chmod('+a','everyone allow read,write,execute,file_inherit,directory_inherit',str(inherited))
    child=inherited/'child';child.mkdir(mode=0o700)
    file=child/'member';create(file)
    for path,label in [(inherited,'explicit_directory_acl'),(child,'inherited_directory_acl'),(file,'inherited_file_acl')]:
        probe(path,False,label)
    assert inherited.stat().st_mode&0o777==0o700 and child.stat().st_mode&0o777==0o700
    assert file.stat().st_mode&0o777==0o600

    empty=root/'explicit-empty';create(empty)
    lib=ctypes.CDLL(None,use_errno=True)
    lib.acl_init.argtypes=[ctypes.c_int];lib.acl_init.restype=ctypes.c_void_p
    lib.acl_set_fd_np.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_int];lib.acl_set_fd_np.restype=ctypes.c_int
    lib.acl_free.argtypes=[ctypes.c_void_p];lib.acl_free.restype=ctypes.c_int
    lib.acl_get_fd_np.argtypes=[ctypes.c_int,ctypes.c_int];lib.acl_get_fd_np.restype=ctypes.c_void_p
    acl=lib.acl_init(0);assert acl
    fd=os.open(str(empty),os.O_RDONLY|os.O_NOFOLLOW)
    try:
        assert lib.acl_set_fd_np(fd,acl,0x100)==0,ctypes.get_errno()
    finally:
        lib.acl_free(acl);os.close(fd)
    # APFS may normalize a zero-entry ACL setter to no ACL at all. Observe the
    # kernel result independently; never infer property presence from setter success.
    fd=os.open(str(empty),os.O_RDONLY|os.O_NOFOLLOW)
    ctypes.set_errno(0)
    observed=lib.acl_get_fd_np(fd,0x100)
    observed_errno=ctypes.get_errno()
    empty_property_present=bool(observed)
    if observed:lib.acl_free(observed)
    os.close(fd)
    if not observed:assert observed_errno==2,observed_errno
    probe(empty,not empty_property_present,'zero_entry_acl_native_presence_'+str(empty_property_present))
    probe(root,True,'real_kernel_nonfilesystem_fd_error','privacy-socket')

    # Disposable synthetic objects only: demonstrate the absence state again.
    for path in [file,child,inherited,empty]:
        chmod('-N',str(path))
        probe(path,True,'removed_acl_'+path.name)
    result={'schema':'hepta.darwin.privacy.qualification.v1','passed':len(records),'total':len(records),
            'all_passed':True,'elapsed_seconds':time.monotonic()-started,'records':records,
            'binary_sha256':hashlib.sha256(args.binary.read_bytes()).hexdigest(),
            'zero_entry_acl_property_present_after_set':empty_property_present,
            'ignore_ownership_negative_mount_executed':False,'no_online_state_changed':True}
    (root/'privacy-results.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({key:result[key] for key in ['passed','total','all_passed','elapsed_seconds','binary_sha256']}))


if __name__=='__main__':
    main()
