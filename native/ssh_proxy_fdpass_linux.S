/* Copyright 2026 TrillionniumFoundation
 * SPDX-License-Identifier: Apache-2.0
 * Use the module image from the admitted HIA build, not the stdio ELF.
 */
.section .text.hepta_ssh_proxy_policy,"ax",@progbits
.p2align 4
.global hepta_ssh_proxy_policy
.hidden hepta_ssh_proxy_policy
.type hepta_ssh_proxy_policy,@function
hepta_ssh_proxy_policy:
.incbin "module.image.bin"
.size hepta_ssh_proxy_policy, .-hepta_ssh_proxy_policy
.section .note.GNU-stack,"",@progbits
