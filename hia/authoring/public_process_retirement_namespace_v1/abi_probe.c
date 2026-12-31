/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Qualification only; never linked into the native owner. */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/user.h>
int main(void) {
    printf("{\"ino\":%zu,\"off\":%zu,\"reclen\":%zu,\"type\":%zu,\"name\":%zu,"
           "\"ino_bytes\":%zu,\"off_bytes\":%zu,\"reclen_bytes\":%zu,\"alignment\":%zu,"
           "\"openat\":%ld,\"getdents64\":%ld,\"close\":%ld,\"open_flags\":%d,"
           "\"regs_bytes\":%zu,\"orig_rax\":%zu,\"rax\":%zu}\n",
           offsetof(struct dirent64,d_ino),offsetof(struct dirent64,d_off),
           offsetof(struct dirent64,d_reclen),offsetof(struct dirent64,d_type),
           offsetof(struct dirent64,d_name),sizeof(((struct dirent64*)0)->d_ino),
           sizeof(((struct dirent64*)0)->d_off),sizeof(((struct dirent64*)0)->d_reclen),
           _Alignof(struct dirent64),(long)SYS_openat,(long)SYS_getdents64,(long)SYS_close,
           O_RDONLY|O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW,sizeof(struct user_regs_struct),
           offsetof(struct user_regs_struct,orig_rax),offsetof(struct user_regs_struct,rax));
    return 0;
}
