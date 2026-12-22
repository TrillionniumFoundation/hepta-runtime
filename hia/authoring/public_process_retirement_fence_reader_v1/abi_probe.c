/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Qualification-time layout observation; never linked into the native owner. */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/user.h>
int main(void) {
    printf("{\"stat_bytes\":%zu,\"dev\":%zu,\"ino\":%zu,\"nlink\":%zu,\"mode\":%zu,\"uid\":%zu,"
           "\"size\":%zu,\"mtime\":%zu,\"mtime_nsec\":%zu,\"ctime\":%zu,\"ctime_nsec\":%zu,"
           "\"dev_bytes\":%zu,\"ino_bytes\":%zu,\"nlink_bytes\":%zu,\"mode_bytes\":%zu,\"uid_bytes\":%zu,"
           "\"size_bytes\":%zu,\"time_bytes\":%zu,\"nsec_bytes\":%zu,"
           "\"openat\":%ld,\"fstat\":%ld,\"geteuid\":%ld,\"read\":%ld,\"newfstatat\":%ld,\"close\":%ld,"
           "\"open_flags\":%d,\"nofollow\":%d,\"regs_bytes\":%zu,\"orig_rax\":%zu,\"rax\":%zu}\n",
           sizeof(struct stat),offsetof(struct stat,st_dev),offsetof(struct stat,st_ino),
           offsetof(struct stat,st_nlink),offsetof(struct stat,st_mode),offsetof(struct stat,st_uid),
           offsetof(struct stat,st_size),offsetof(struct stat,st_mtim.tv_sec),offsetof(struct stat,st_mtim.tv_nsec),
           offsetof(struct stat,st_ctim.tv_sec),offsetof(struct stat,st_ctim.tv_nsec),
           sizeof(((struct stat*)0)->st_dev),sizeof(((struct stat*)0)->st_ino),
           sizeof(((struct stat*)0)->st_nlink),sizeof(((struct stat*)0)->st_mode),sizeof(((struct stat*)0)->st_uid),
           sizeof(((struct stat*)0)->st_size),sizeof(((struct stat*)0)->st_mtim.tv_sec),sizeof(((struct stat*)0)->st_mtim.tv_nsec),
           (long)SYS_openat,(long)SYS_fstat,(long)SYS_geteuid,(long)SYS_read,(long)SYS_newfstatat,(long)SYS_close,
           O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,AT_SYMLINK_NOFOLLOW,sizeof(struct user_regs_struct),
           offsetof(struct user_regs_struct,orig_rax),offsetof(struct user_regs_struct,rax));
    return 0;
}
