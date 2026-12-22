/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Qualification only, not linked into the native directory owner. */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/user.h>
int main(void) {
    printf("{\"openat\":%ld,\"mkdirat\":%ld,\"fstat\":%ld,\"geteuid\":%ld,\"fsync\":%ld,\"fchdir\":%ld,"
           "\"root_flags\":%d,\"private_flags\":%d,\"mode\":%d,\"stat_bytes\":%zu,"
           "\"dev\":%zu,\"ino\":%zu,\"mode_offset\":%zu,\"uid\":%zu,\"mode_bytes\":%zu,\"uid_bytes\":%zu,"
           "\"regs_bytes\":%zu,\"orig_rax\":%zu,\"rax\":%zu}\n",
           (long)SYS_openat,(long)SYS_mkdirat,(long)SYS_fstat,(long)SYS_geteuid,(long)SYS_fsync,(long)SYS_fchdir,
           O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC,0700,sizeof(struct stat),
           offsetof(struct stat,st_dev),offsetof(struct stat,st_ino),offsetof(struct stat,st_mode),offsetof(struct stat,st_uid),
           sizeof(((struct stat*)0)->st_mode),sizeof(((struct stat*)0)->st_uid),sizeof(struct user_regs_struct),
           offsetof(struct user_regs_struct,orig_rax),offsetof(struct user_regs_struct,rax));
    return 0;
}
