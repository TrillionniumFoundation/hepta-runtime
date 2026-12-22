/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Qualification-only observation; never linked into the native owner. */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/user.h>
int main(void) {
    int base=O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK;
    printf("{\"stat_bytes\":%zu,\"dev\":%zu,\"ino\":%zu,\"mode\":%zu,\"uid\":%zu,"
           "\"dev_bytes\":%zu,\"ino_bytes\":%zu,\"mode_bytes\":%zu,\"uid_bytes\":%zu,"
           "\"fstat\":%ld,\"newfstatat\":%ld,\"geteuid\":%ld,\"openat\":%ld,\"flock\":%ld,\"close\":%ld,"
           "\"nofollow\":%d,\"regs_bytes\":%zu,\"orig_rax\":%zu,\"rax\":%zu,"
           "\"nlink\":%zu,\"nlink_bytes\":%zu,\"open_flags_base\":%d,\"open_flags_create\":%d,"
           "\"lock_shared_nonblock\":%d,\"lock_exclusive_nonblock\":%d}\n",
           sizeof(struct stat),offsetof(struct stat,st_dev),offsetof(struct stat,st_ino),
           offsetof(struct stat,st_mode),offsetof(struct stat,st_uid),
           sizeof(((struct stat*)0)->st_dev),sizeof(((struct stat*)0)->st_ino),
           sizeof(((struct stat*)0)->st_mode),sizeof(((struct stat*)0)->st_uid),
           (long)SYS_fstat,(long)SYS_newfstatat,(long)SYS_geteuid,(long)SYS_openat,(long)SYS_flock,(long)SYS_close,
           AT_SYMLINK_NOFOLLOW,sizeof(struct user_regs_struct),
           offsetof(struct user_regs_struct,orig_rax),offsetof(struct user_regs_struct,rax),
           offsetof(struct stat,st_nlink),sizeof(((struct stat*)0)->st_nlink),base,base|O_RDWR|O_CREAT,
           LOCK_SH|LOCK_NB,LOCK_EX|LOCK_NB);
    return 0;
}
