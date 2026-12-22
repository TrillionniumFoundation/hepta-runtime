/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Qualification only; never linked into the native owner. */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/user.h>
int main(void) {
    printf("{\"openat\":%ld,\"write\":%ld,\"fsync\":%ld,\"close\":%ld,"
           "\"open_flags\":%d,\"mode\":%d,\"regs_bytes\":%zu,\"orig_rax\":%zu,\"rax\":%zu}\n",
           (long)SYS_openat,(long)SYS_write,(long)SYS_fsync,(long)SYS_close,
           O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600,
           sizeof(struct user_regs_struct),offsetof(struct user_regs_struct,orig_rax),
           offsetof(struct user_regs_struct,rax));
    return 0;
}
