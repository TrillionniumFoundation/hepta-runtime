/* Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0 */
/* Qualification-time syscall constants, never linked into the native owner. */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/user.h>
int main(void) {
    printf("{\"memfd_create\":%ld,\"fchmod\":%ld,\"write\":%ld,\"fcntl\":%ld,"
           "\"pread64\":%ld,\"lseek\":%ld,\"close\":%ld,\"memfd_flags\":%d,"
           "\"add_seals\":%d,\"get_seals\":%d,\"all_seals\":%d,\"seek_set\":%d,"
           "\"regs_bytes\":%zu,\"orig_rax\":%zu,\"rax\":%zu}\n",
           (long)SYS_memfd_create,(long)SYS_fchmod,(long)SYS_write,(long)SYS_fcntl,
           (long)SYS_pread64,(long)SYS_lseek,(long)SYS_close,
           MFD_CLOEXEC|MFD_ALLOW_SEALING,F_ADD_SEALS,F_GET_SEALS,
           F_SEAL_SEAL|F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK,SEEK_SET,
           sizeof(struct user_regs_struct),offsetof(struct user_regs_struct,orig_rax),
           offsetof(struct user_regs_struct,rax));
    return 0;
}
