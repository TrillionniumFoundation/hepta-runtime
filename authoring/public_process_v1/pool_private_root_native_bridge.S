	.file	"pool_private_root_native_bridge.c"
	.text
	.p2align 4
	.type	pr_result_free, @function
pr_result_free:
	testq	%rdi, %rdi
	je	.L9
	pushq	%r14
	pushq	%rbx
	movq	96(%rdi), %rax
	movq	%rdi, %rbx
	testq	%rax, %rax
	je	.L35
	cmpq	%rdi, %rax
	movq	%rdi, %r14
	movl	$4294967295, %eax
	jne	.L1
	movabsq	$3544424519723664200, %rdx
	cmpq	%rdx, 104(%rdi)
	jne	.L1
	movq	64(%rdi), %rdi
	testq	%rdi, %rdi
	je	.L1
	testl	$4095, %edi
	jne	.L1
	movq	80(%rbx), %rsi
	cmpq	$12287, %rsi
	jbe	.L1
	testl	$4095, %esi
	jne	.L1
	movq	%rsi, %rcx
	addq	%rdi, %rcx
	jc	.L1
	movq	88(%rbx), %rcx
	leaq	-8192(%rsi), %rdx
	cmpq	%rcx, %rdx
	jb	.L1
	leaq	-4096(%rsi), %rdx
	movq	72(%rbx), %r8
	subq	%rcx, %rdx
	addq	%rdi, %rdx
	cmpq	%rdx, %r8
	jne	.L1
	cmpq	(%rbx), %r8
	jne	.L1
	cmpq	8(%rbx), %rcx
	jb	.L1
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	xorl	%edx, %edx
	movl	$11, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	leaq	64(%rbx), %rax
	leaq	96(%rbx), %rdx
	.p2align 4
	.p2align 4
	.p2align 3
.L7:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L7
	leaq	112(%rbx), %rax
.L8:
	leaq	2(%r14), %rcx
	movb	$0, (%r14)
	movb	$0, 1(%r14)
	movq	%rcx, %r14
	cmpq	%rax, %rcx
	jne	.L8
.L4:
	xorl	%eax, %eax
.L1:
	popq	%rbx
	popq	%r14
	ret
	.p2align 4,,10
	.p2align 3
.L35:
	movl	$4294967295, %eax
	cmpq	$0, 104(%rdi)
	jne	.L1
	cmpq	$0, (%rdi)
	jne	.L1
	cmpq	$0, 64(%rdi)
	jne	.L1
	jmp	.L4
	.p2align 4,,10
	.p2align 3
.L9:
	movl	$4294967295, %eax
	ret
	.size	pr_result_free, .-pr_result_free
	.p2align 4
	.type	pr_owned_result, @function
pr_owned_result:
	xorl	%eax, %eax
	cmpq	96(%rdi), %rdi
	je	.L51
.L36:
	ret
	.p2align 4,,10
	.p2align 3
.L51:
	movabsq	$3544424519723664200, %rdx
	cmpq	%rdx, 104(%rdi)
	jne	.L36
	movq	64(%rdi), %rdx
	testq	%rdx, %rdx
	je	.L36
	testl	$4095, %edx
	jne	.L36
	movq	80(%rdi), %rcx
	cmpq	$12287, %rcx
	jbe	.L36
	testl	$4095, %ecx
	jne	.L36
	movq	%rcx, %rsi
	addq	%rdx, %rsi
	jc	.L36
	movq	88(%rdi), %rsi
	leaq	-8192(%rcx), %r8
	cmpq	%rsi, %r8
	jb	.L36
	subq	$4096, %rcx
	movq	72(%rdi), %r8
	subq	%rsi, %rcx
	addq	%rcx, %rdx
	cmpq	%rdx, %r8
	jne	.L36
	cmpq	(%rdi), %r8
	jne	.L36
	xorl	%eax, %eax
	cmpq	8(%rdi), %rsi
	setnb	%al
	ret
	.size	pr_owned_result, .-pr_owned_result
	.p2align 4
	.type	pr_cstring, @function
pr_cstring:
	xorl	%eax, %eax
	testq	%rsi, %rsi
	je	.L52
	cmpb	$0, -1(%rdi,%rsi)
	jne	.L52
	leaq	-1(%rdi,%rsi), %rax
	jmp	.L54
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L55:
	addq	$1, %rdi
	cmpb	$0, -1(%rdi)
	je	.L58
.L54:
	cmpq	%rax, %rdi
	jne	.L55
	movl	$1, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L58:
	xorl	%eax, %eax
.L52:
	ret
	.size	pr_cstring, .-pr_cstring
	.p2align 4
	.type	pr_has_fd.part.0, @function
pr_has_fd.part.0:
	leaq	320(%rdi), %rax
	addq	$352, %rdi
.L62:
	cmpq	%rsi, (%rax)
	je	.L63
	addq	$8, %rax
	cmpq	%rdi, %rax
	jne	.L62
	xorl	%eax, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L63:
	movl	$1, %eax
	ret
	.size	pr_has_fd.part.0, .-pr_has_fd.part.0
	.p2align 4
	.type	pr_close_unpublished, @function
pr_close_unpublished:
	pushq	%r12
	leaq	352(%rdi), %r12
	pushq	%rbp
	movq	%rdi, %rbp
	pushq	%rbx
	leaq	320(%rdi), %rbx
.L69:
	movq	(%rbx), %rdi
	testq	%rdi, %rdi
	jne	.L76
.L66:
	addq	$8, %rbx
	cmpq	%r12, %rbx
	jne	.L69
	popq	%rbx
	popq	%rbp
	popq	%r12
	ret
	.p2align 4,,10
	.p2align 3
.L76:
	xorl	%eax, %eax
	jmp	.L68
	.p2align 5
	.p2align 4,,10
	.p2align 3
.L67:
	addq	$1, %rax
	cmpq	$4, %rax
	je	.L66
.L68:
	cmpq	320(%rbp,%rax,8), %rdi
	jne	.L67
	movl	%eax, %eax
	xorl	%esi, %esi
	subq	$1, %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	%rsi, %rdx
	movq	$0, 320(%rbp,%rax,8)
	movl	$3, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L66
	.size	pr_close_unpublished, .-pr_close_unpublished
	.p2align 4
	.type	pr_add_fd, @function
pr_add_fd:
	leaq	320(%rdi), %rax
	leaq	352(%rdi), %rdx
.L79:
	cmpq	(%rax), %rsi
	je	.L82
	addq	$8, %rax
	cmpq	%rdx, %rax
	jne	.L79
	xorl	%eax, %eax
.L81:
	cmpq	$0, 320(%rdi,%rax,8)
	je	.L85
	addq	$1, %rax
	cmpq	$4, %rax
	jne	.L81
.L82:
	xorl	%eax, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L85:
	movl	%eax, %eax
	movq	%rsi, 320(%rdi,%rax,8)
	movl	$1, %eax
	ret
	.size	pr_add_fd, .-pr_add_fd
	.p2align 4
	.type	pr_destroy, @function
pr_destroy:
	pushq	%r14
	pushq	%r13
	pushq	%r12
	movq	%rdi, %r12
	pushq	%rbp
	pushq	%rbx
	movq	16(%rdi), %r13
	movq	32(%rdi), %r14
	movq	48(%rdi), %rdi
	testq	%rdi, %rdi
	je	.L87
	movq	64(%r12), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L87:
	leaq	48(%r12), %rax
	leaq	80(%r12), %rbx
	.p2align 4
	.p2align 4
	.p2align 3
.L88:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rbx, %rax
	jne	.L88
	movq	80(%r12), %rdi
	testq	%rdi, %rdi
	je	.L89
	movq	96(%r12), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L89:
	leaq	112(%r12), %rbp
	movq	%rbp, %rax
	subq	%rbx, %rax
	testb	$1, %al
	je	.L90
	movb	$0, (%rbx)
	addq	$1, %rbx
	cmpq	%rbp, %rbx
	je	.L157
	.p2align 4
	.p2align 4
	.p2align 3
.L90:
	movb	$0, (%rbx)
	addq	$2, %rbx
	movb	$0, -1(%rbx)
	cmpq	%rbp, %rbx
	jne	.L90
.L157:
	movq	112(%r12), %rdi
	testq	%rdi, %rdi
	je	.L91
	movq	128(%r12), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%edx, %edx
	xorl	%r9d, %r9d
	movl	$11, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L91:
	leaq	144(%r12), %rbx
	movq	%rbx, %rax
	subq	%rbp, %rax
	testb	$1, %al
	je	.L92
	movb	$0, 0(%rbp)
	addq	$1, %rbp
	cmpq	%rbx, %rbp
	je	.L156
	.p2align 5
	.p2align 4
	.p2align 3
.L92:
	movb	$0, 0(%rbp)
	addq	$2, %rbp
	movb	$0, -1(%rbp)
	cmpq	%rbx, %rbp
	jne	.L92
.L156:
	movq	144(%r12), %rdi
	testq	%rdi, %rdi
	je	.L93
	movq	160(%r12), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%edx, %edx
	xorl	%r9d, %r9d
	movl	$11, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L93:
	leaq	176(%r12), %rbp
	movq	%rbp, %rax
	subq	%rbx, %rax
	testb	$1, %al
	je	.L94
	movb	$0, (%rbx)
	addq	$1, %rbx
	cmpq	%rbp, %rbx
	je	.L155
	.p2align 4
	.p2align 4
	.p2align 3
.L94:
	movb	$0, (%rbx)
	addq	$2, %rbx
	movb	$0, -1(%rbx)
	cmpq	%rbp, %rbx
	jne	.L94
.L155:
	movq	176(%r12), %rdi
	testq	%rdi, %rdi
	je	.L95
	movq	192(%r12), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%edx, %edx
	xorl	%r9d, %r9d
	movl	$11, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L95:
	leaq	208(%r12), %rbx
	movq	%rbx, %rax
	subq	%rbp, %rax
	testb	$1, %al
	je	.L96
	movb	$0, 0(%rbp)
	addq	$1, %rbp
	cmpq	%rbx, %rbp
	je	.L154
	.p2align 5
	.p2align 4
	.p2align 3
.L96:
	movb	$0, 0(%rbp)
	addq	$2, %rbp
	movb	$0, -1(%rbp)
	cmpq	%rbx, %rbp
	jne	.L96
.L154:
	movq	208(%r12), %rdi
	testq	%rdi, %rdi
	je	.L97
	movq	224(%r12), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%edx, %edx
	xorl	%r9d, %r9d
	movl	$11, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L97:
	leaq	240(%r12), %rax
	movq	%rax, %rdx
	subq	%rbx, %rdx
	andl	$1, %edx
	je	.L98
	movb	$0, (%rbx)
	addq	$1, %rbx
	cmpq	%rbx, %rax
	je	.L153
	.p2align 4
	.p2align 4
	.p2align 3
.L98:
	movb	$0, (%rbx)
	addq	$2, %rbx
	movb	$0, -1(%rbx)
	cmpq	%rbx, %rax
	jne	.L98
.L153:
	movq	$0, 8(%r12)
	movq	$0, (%r12)
	testq	%r13, %r13
	je	.L86
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
	movq	%r13, %rdi
	movq	%r14, %rsi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L86:
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	ret
	.size	pr_destroy, .-pr_destroy
	.p2align 4
	.type	pr_map_grow.constprop.0, @function
pr_map_grow.constprop.0:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	cmpq	%rsi, 24(%rdi)
	jnb	.L166
	movq	%rsi, %r12
	testq	%rsi, %rsi
	js	.L166
	leaq	4095(%rsi), %rbp
	movq	%rdi, %rbx
	xorl	%edi, %edi
	xorl	%r9d, %r9d
	andq	$-4096, %rbp
	movl	$34, %r10d
	movl	$9, %eax
	movq	%rdi, %rdx
	leaq	8192(%rbp), %r15
	movq	$-1, %r8
	movq	%r15, %rsi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %r13
	movq	%rax, %r14
	cmpq	$-4096, %rax
	ja	.L159
	leaq	4096(%rax), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	movq	%rbp, %rsi
	movl	$10, %eax
	movl	$3, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, -8(%rsp)
	testq	%rax, %rax
	jne	.L180
	movq	8(%rbx), %rcx
	subq	%r12, %rbp
	leaq	4096(%r13,%rbp), %rbp
	testq	%rcx, %rcx
	je	.L162
	movq	24(%rbx), %rsi
	testq	%rsi, %rsi
	je	.L162
	xorl	%eax, %eax
	.p2align 5
	.p2align 4
	.p2align 3
.L163:
	movzbl	(%rcx,%rax), %edx
	movb	%dl, 0(%rbp,%rax)
	addq	$1, %rax
	cmpq	%rax, %rsi
	jne	.L163
.L162:
	movq	(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L164
	movq	16(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L164:
	movq	%rbx, %rax
	leaq	32(%rbx), %rdx
	.p2align 4
	.p2align 4
	.p2align 3
.L165:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L165
	movq	%r13, (%rbx)
	xorl	%r14d, %r14d
	movq	%rbp, 8(%rbx)
	movq	%r15, 16(%rbx)
	movq	%r12, 24(%rbx)
.L159:
	popq	%rbx
	movq	%r14, %rax
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L180:
	movl	$11, %eax
	movq	%r13, %rdi
	movq	%r15, %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	-8(%rsp), %r14
	popq	%rbx
	popq	%rbp
	popq	%r12
	movq	%r14, %rax
	popq	%r13
	popq	%r14
	popq	%r15
	ret
.L166:
	movq	$-22, %r14
	jmp	.L159
	.size	pr_map_grow.constprop.0, .-pr_map_grow.constprop.0
	.p2align 4
	.type	pr_run.part.0, @function
pr_run.part.0:
	movabsq	$9223372036854775743, %rax
	pushq	%r15
	pxor	%xmm0, %xmm0
	pushq	%r14
	pushq	%r13
	pushq	%r12
	movq	%rdi, %r12
	pushq	%rbp
	pushq	%rbx
	subq	$632, %rsp
	movq	72(%rdi), %rbp
	movq	%rdx, (%rsp)
	movaps	%xmm0, 64(%rsp)
	movaps	%xmm0, 80(%rsp)
	movaps	%xmm0, 96(%rsp)
	movaps	%xmm0, 112(%rsp)
	cmpq	%rbp, %rax
	jnb	.L418
	movl	$4294967292, %ebp
	leaq	64(%rsp), %r13
	leaq	96(%rsp), %rbx
.L182:
	movq	%r13, %rax
.L319:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rbx, %rax
	jne	.L319
	movq	96(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L320
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	112(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L320:
	testq	%rbp, %rbp
	je	.L181
	movq	$1, 360(%r12)
.L181:
	addq	$632, %rsp
	movq	%rbp, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L418:
	leaq	64(%rsp), %r13
	movq	%rsi, %r15
	leaq	64(%rbp), %rsi
	movq	%r13, %rdi
	leaq	96(%rsp), %rbx
	call	pr_map_grow.constprop.0
	movq	64(%rsp), %r14
	testq	%rax, %rax
	jne	.L414
	movl	$256, %esi
	movq	%rbx, %rdi
	call	pr_map_grow.constprop.0
	testq	%rax, %rax
	jne	.L414
	movabsq	$3544386032571994184, %rax
	movq	72(%rsp), %rcx
	movq	%rax, (%rcx)
	movq	%r15, 8(%rcx)
	movq	312(%r12), %rax
	movq	%rbp, 24(%rcx)
	addq	$1, %rax
	movq	%rax, 16(%rcx)
	testq	%rbp, %rbp
	je	.L190
	movq	56(%r12), %rsi
	xorl	%eax, %eax
	.p2align 5
	.p2align 4
	.p2align 3
.L189:
	movzbl	(%rsi,%rax), %edx
	movb	%dl, 64(%rcx,%rax)
	addq	$1, %rax
	cmpq	%rax, %rbp
	jne	.L189
.L190:
	movq	80(%rsp), %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	leaq	4096(%r14), %rdi
	movl	$1, %edx
	leaq	-8192(%rax), %rsi
	movl	$10, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L187
	addq	$1, 312(%r12)
.L409:
	movq	88(%rsp), %rax
	movq	%rax, 8(%rsp)
	movq	72(%rsp), %rax
	movq	%rax, 16(%rsp)
.L191:
	movq	120(%rsp), %r14
	movq	104(%rsp), %rbp
	movq	136(%r12), %r9
	movq	120(%r12), %r8
	movq	%r14, %rcx
	movq	8(%rsp), %rsi
	movq	16(%rsp), %rdi
	movq	%rbp, %rdx
	call	*240(%r12)
	movl	$4294967248, %ecx
	cmpq	%rcx, %rax
	je	.L419
	movl	$4294967280, %edx
	cmpq	%rdx, %rax
	jne	.L198
	movq	136(%r12), %rsi
	cmpq	$255, %rsi
	jbe	.L417
	leaq	-256(%rsi), %rax
	cmpq	$127, %rax
	jbe	.L417
	movq	120(%r12), %r8
	leaq	272(%rsp), %rax
	leaq	400(%rsp), %r10
	leaq	256(%r8), %rdx
	.p2align 5
	.p2align 4
	.p2align 3
.L201:
	movzbl	(%rdx), %ecx
	addq	$1, %rax
	addq	$1, %rdx
	movb	%cl, -1(%rax)
	cmpq	%r10, %rax
	jne	.L201
	movabsq	$3544386062636765256, %rax
	cmpq	%rax, 272(%rsp)
	jne	.L417
	cmpq	$0, 280(%rsp)
	je	.L417
	movq	288(%rsp), %r9
	leaq	-1(%r9), %rax
	cmpq	$12, %rax
	ja	.L417
	cmpq	$0, 312(%rsp)
	jne	.L417
	cmpq	$0, 352(%rsp)
	jne	.L417
	cmpq	$0, 360(%rsp)
	jne	.L417
	cmpq	$0, 368(%rsp)
	jne	.L417
	cmpq	$0, 376(%rsp)
	jne	.L417
	cmpq	$0, 384(%rsp)
	jne	.L417
	movq	392(%rsp), %rax
	movq	%rax, 8(%rsp)
	testq	%rax, %rax
	jne	.L417
	movq	320(%rsp), %r11
	cmpq	%r11, %rsi
	jb	.L417
	movq	328(%rsp), %rbp
	subq	%r11, %rsi
	cmpq	%rbp, %rsi
	jb	.L417
	leaq	160(%rsp), %rdi
	xorl	%eax, %eax
	movl	$28, %ecx
	movq	%rdi, 24(%rsp)
	rep stosl
	movq	%r10, %rax
.L214:
	movb	$0, (%rax)
	leaq	624(%rsp), %rcx
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rcx, %rax
	jne	.L214
	cmpq	$1, %r9
	je	.L420
	cmpq	$2, %r9
	je	.L421
	leaq	(%r8,%r11), %rax
	movq	%rax, 16(%rsp)
	cmpq	$3, %r9
	je	.L422
	cmpq	$4, %r9
	je	.L423
	movq	296(%rsp), %rdx
	cmpq	$5, %r9
	je	.L424
	cmpq	$6, %r9
	je	.L336
	cmpq	$13, %r9
	je	.L336
	cmpq	$7, %r9
	je	.L425
	cmpq	$8, %r9
	je	.L426
	cmpq	$9, %r9
	je	.L427
	cmpq	$12, %r9
	je	.L271
	testq	%rdx, %rdx
	jne	.L417
	movq	304(%rsp), %r14
	testq	%r14, %r14
	jne	.L417
	movq	344(%rsp), %rax
	movq	%rax, 32(%rsp)
	cmpq	$10, %r9
	je	.L428
	cmpq	$0, 32(%rsp)
	jne	.L417
	movq	280(%r12), %rax
	movl	$4096, %ecx
	movq	%rax, 40(%rsp)
.L277:
	cmpq	$65535, 200(%r12)
	jbe	.L278
.L281:
	cmpq	%rcx, 232(%r12)
	jb	.L429
.L280:
	movq	200(%r12), %rcx
	movq	184(%r12), %rax
	jmp	.L282
.L284:
	movb	$0, (%rax,%r14)
	addq	$1, %r14
.L282:
	cmpq	%r14, %rcx
	jne	.L284
	movq	%r9, %r14
.L290:
	movq	216(%r12), %rdx
	movq	16(%rsp), %rdi
	movq	%rbp, %rsi
	movq	232(%r12), %rcx
	movq	200(%r12), %r9
	movq	184(%r12), %r8
	call	*40(%rsp)
	movq	%rax, %rdx
	movl	$4294967248, %eax
	cmpq	%rax, %rdx
	jne	.L285
	cmpq	$31, 232(%r12)
	jbe	.L287
	movq	216(%r12), %rax
	movabsq	$3616443635283937096, %rcx
	cmpq	%rcx, (%rax)
	jne	.L287
	cmpq	$0, 24(%rax)
	jne	.L287
	movq	8(%rax), %rdx
	leaq	176(%r12), %rdi
	cmpq	$1, %rdx
	je	.L289
	cmpq	$2, %rdx
	jne	.L287
	leaq	208(%r12), %rdi
.L289:
	movq	16(%rax), %rsi
	cmpq	%rsi, 24(%rdi)
	jnb	.L287
	call	pr_map_grow.constprop.0
	testq	%rax, %rax
	je	.L290
	jmp	.L298
	.p2align 4,,10
	.p2align 3
.L419:
	movabsq	$3616443635283937096, %rax
	cmpq	%rax, 0(%rbp)
	jne	.L417
	cmpq	$0, 24(%rbp)
	jne	.L417
	movq	8(%rbp), %rax
	cmpq	$1, %rax
	je	.L430
	cmpq	$2, %rax
	jne	.L417
	movq	%rbx, %rdi
.L196:
	movq	16(%rbp), %rsi
	cmpq	%rsi, %r14
	jnb	.L417
	call	pr_map_grow.constprop.0
	testq	%rax, %rax
	je	.L191
.L187:
	movq	64(%rsp), %r14
.L414:
	movl	$4294967292, %ebp
.L185:
	testq	%r14, %r14
	je	.L182
	movq	80(%rsp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
	movq	%r14, %rdi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L182
.L420:
	movq	%rbp, %rax
	orq	%r11, %rax
	orq	296(%rsp), %rax
	orq	304(%rsp), %rax
	orq	344(%rsp), %rax
	jne	.L417
	movq	24(%rsp), %r14
	xorl	%r8d, %r8d
	xorl	%ecx, %ecx
	xorl	%edx, %edx
	movq	288(%r12), %rdi
	movl	$1, %esi
	movq	%r14, %r9
	call	runtime_pool_profile_verify_native@PLT
	testq	%rax, %rax
	jne	.L396
	movq	%r14, %rdi
	movq	%rax, 16(%rsp)
	call	pr_owned_result
	testl	%eax, %eax
	je	.L218
.L410:
	movq	160(%rsp), %r10
	movq	168(%rsp), %r14
	movq	16(%rsp), %rdx
.L219:
	testq	%r10, %r10
	je	.L332
.L248:
	movq	336(%rsp), %rbp
	testq	%rbp, %rbp
	js	.L287
	movabsq	$9223372036854775807, %rax
	subq	%rbp, %rax
	cmpq	%r14, %rax
	jb	.L287
	leaq	0(%rbp,%r14), %rsi
	cmpq	%rsi, 136(%r12)
	jb	.L296
.L299:
	xorl	%eax, %eax
	addq	120(%r12), %rbp
	jmp	.L297
.L300:
	movzbl	(%r10,%rax), %ecx
	movb	%cl, 0(%rbp,%rax)
	addq	$1, %rax
.L297:
	cmpq	%r14, %rax
	jne	.L300
.L411:
	movq	120(%r12), %r8
	movq	8(%rsp), %rax
.L301:
	movzbl	272(%rsp,%rax), %ecx
	cmpb	%cl, 256(%r8,%rax)
	jne	.L287
	addq	$1, %rax
	cmpq	$128, %rax
	jne	.L301
	movabsq	$3544385963852517448, %rax
	movq	%rax, 256(%r8)
	movq	120(%r12), %rax
	movq	%rdx, 336(%rax)
	movq	120(%r12), %rax
	movq	%r14, 344(%rax)
	addq	$1, 352(%r12)
	cmpq	$0, 224(%rsp)
	je	.L409
	movq	24(%rsp), %rdi
	call	pr_result_free
	testq	%rax, %rax
	je	.L409
	.p2align 4
	.p2align 3
.L417:
	movq	64(%rsp), %r14
	movl	$4294967295, %ebp
	jmp	.L185
.L430:
	movq	136(%r12), %r14
	leaq	112(%r12), %rdi
	jmp	.L196
.L198:
	movq	%rax, 8(%rsp)
	movq	%rax, %rcx
	leaq	-224(%rax), %rsi
	movl	$4294966815, %eax
	cmpq	%rsi, %rax
	jb	.L417
	cmpq	%rcx, %r14
	jb	.L417
	movabsq	$3544386036866961480, %rax
	cmpq	%rax, 0(%rbp)
	jne	.L417
	movq	8(%rbp), %rax
	cmpq	$1, %rax
	ja	.L417
	movq	24(%rbp), %rcx
	cmpq	%r15, 16(%rbp)
	jne	.L417
	cmpq	$1, %rcx
	ja	.L417
	movq	32(%rbp), %rdi
	cmpq	$0, 56(%rbp)
	jne	.L417
	cmpq	%rdi, %rsi
	jb	.L417
	movq	8(%rsp), %r8
	movq	40(%rbp), %rsi
	subq	%rdi, %r8
	leaq	-224(%r8), %rdi
	cmpq	%rdi, %rsi
	jne	.L417
	xorq	$1, %rax
	andl	$1, %eax
	testq	%rsi, %rsi
	sete	%sil
	cmpb	%sil, %al
	jne	.L417
	cmpq	$4095, 48(%rbp)
	ja	.L417
	testq	%rcx, %rcx
	je	.L312
	movq	120(%r12), %rax
	movq	128(%rax), %rdx
	leaq	-1(%rdx), %rax
	cmpq	$2147483647, %rax
	ja	.L417
	movq	%rdx, %rsi
	movq	%r12, %rdi
	call	pr_has_fd.part.0
	testl	%eax, %eax
	je	.L417
	xorl	%eax, %eax
.L314:
	movq	320(%r12,%rax,8), %rcx
	testq	%rcx, %rcx
	je	.L337
	cmpq	%rcx, %rdx
	jne	.L417
.L337:
	addq	$1, %rax
	cmpq	$4, %rax
	jne	.L314
.L315:
	movq	112(%rsp), %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	leaq	-8192(%rax), %rsi
	movq	96(%rsp), %rax
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movl	$4294967292, %ebp
	movq	64(%rsp), %r14
	testq	%rax, %rax
	jne	.L185
	movq	(%rsp), %rcx
	movq	8(%rsp), %rax
	leaq	128(%rsp), %rdx
	movdqa	96(%rsp), %xmm0
	movq	%rax, 8(%rcx)
	movq	352(%r12), %rax
	movups	%xmm0, 64(%rcx)
	movdqa	112(%rsp), %xmm0
	movq	%rax, 16(%rcx)
	movq	104(%rsp), %rax
	movq	%rcx, 96(%rcx)
	movq	%rax, (%rcx)
	movabsq	$3544424519723664200, %rax
	movq	%rax, 104(%rcx)
	movq	%rbx, %rax
	movups	%xmm0, 80(%rcx)
.L316:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L316
	xorl	%ebp, %ebp
	jmp	.L185
.L312:
	movq	320(%r12), %rax
	orq	328(%r12), %rax
	orq	336(%r12), %rax
	orq	344(%r12), %rax
	je	.L315
	jmp	.L417
.L285:
	movl	$4294967039, %eax
	cmpq	%rdx, %rax
	jb	.L218
	cmpq	%rdx, 232(%r12)
	jb	.L218
	cmpq	$10, %r14
	movq	216(%r12), %r10
	movq	%rdx, %r14
	jne	.L219
	cmpq	%rdx, 32(%rsp)
	jnb	.L219
.L218:
	cmpq	$0, 224(%rsp)
	je	.L431
	movl	$4294967295, %edx
.L303:
	movq	24(%rsp), %rdi
	movq	%rdx, 8(%rsp)
	call	pr_result_free
	movq	8(%rsp), %rdx
	testq	%rax, %rax
	je	.L305
	movq	%rdx, %rbp
	testq	%rdx, %rdx
	je	.L417
.L322:
	movq	64(%rsp), %r14
	jmp	.L185
.L296:
	leaq	112(%r12), %rdi
	movq	%rdx, 32(%rsp)
	movq	%r10, 16(%rsp)
	call	pr_map_grow.constprop.0
	movq	16(%rsp), %r10
	movq	32(%rsp), %rdx
	testq	%rax, %rax
	je	.L299
.L298:
	movl	$4294967292, %ebp
.L217:
	cmpq	$0, 224(%rsp)
	je	.L322
	movq	24(%rsp), %rdi
	call	pr_result_free
	jmp	.L322
.L396:
	movq	%rax, %rbp
	jmp	.L217
.L429:
	leaq	208(%r12), %rdi
	movq	%rcx, %rsi
	movq	%r9, 48(%rsp)
	call	pr_map_grow.constprop.0
	movq	48(%rsp), %r9
	testq	%rax, %rax
	je	.L280
.L283:
	movl	$4294967292, %edx
.L247:
	cmpq	$0, 224(%rsp)
	jne	.L303
.L305:
	testq	%rdx, %rdx
	je	.L409
	movq	%rdx, %rbp
	jmp	.L322
.L431:
	movl	$4294967295, %ebp
	jmp	.L322
.L287:
	movl	$4294967295, %ebp
	jmp	.L217
.L332:
	xorl	%r14d, %r14d
	jmp	.L411
.L278:
	leaq	176(%r12), %rdi
	movl	$65536, %esi
	movq	%rcx, 56(%rsp)
	movq	%r9, 48(%rsp)
	call	pr_map_grow.constprop.0
	movq	48(%rsp), %r9
	movq	56(%rsp), %rcx
	testq	%rax, %rax
	je	.L281
	jmp	.L283
.L428:
	cmpq	$512, %rax
	jne	.L417
	movq	256(%r12), %rax
	movl	$512, %ecx
	movq	%rax, 40(%rsp)
	jmp	.L277
.L271:
	testq	%rdx, %rdx
	jne	.L417
	cmpq	$0, 304(%rsp)
	jne	.L417
	cmpq	$0, 336(%rsp)
	jne	.L417
	movq	344(%rsp), %r14
	testq	%r14, %r14
	jne	.L417
	movq	16(%rsp), %rdi
	movq	%rbp, %rsi
	call	pr_cstring
	testl	%eax, %eax
	je	.L417
	movq	16(%rsp), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$84, %eax
.L413:
	movq	%rdx, %rsi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rdx
	movq	120(%r12), %r8
	movq	8(%rsp), %rax
	jmp	.L301
.L427:
	orq	304(%rsp), %rdx
	orq	344(%rsp), %rdx
	jne	.L417
	movq	264(%r12), %rax
	movq	24(%rsp), %r14
	leaq	128(%rsp), %rdi
	movq	%rbp, %rcx
	movq	16(%rsp), %rdx
	movq	304(%r12), %rsi
	movq	%rax, 128(%rsp)
	movq	256(%r12), %rax
	movq	%r14, %r8
	movq	%rax, 136(%rsp)
	movq	280(%r12), %rax
	movq	%rax, 144(%rsp)
	movq	272(%r12), %rax
	movq	%rax, 152(%rsp)
	call	runtime_pool_profile_directory_run_native@PLT
	movq	%rax, %rdx
	testq	%rax, %rax
	jne	.L247
	movq	%r14, %rdi
	movq	%rax, 16(%rsp)
	call	pr_owned_result
	testl	%eax, %eax
	jne	.L410
	movl	$4294967295, %edx
	jmp	.L247
.L426:
	leaq	-1(%rdx), %rax
	cmpq	$2147483647, %rax
	ja	.L417
	movq	%rdx, %rsi
	movq	%r12, %rdi
	call	pr_has_fd.part.0
	testl	%eax, %eax
	je	.L417
	orq	%rbp, %r11
	orq	304(%rsp), %r11
	jne	.L417
	cmpq	$0, 344(%rsp)
	jne	.L417
	movq	304(%r12), %rsi
	leal	-1(%rdx), %ecx
	movq	272(%r12), %rdi
	xorl	%edx, %edx
	pushq	$224
	xorl	%r9d, %r9d
	xorl	%r8d, %r8d
	pushq	%r10
	movq	%r10, 32(%rsp)
	call	runtime_statx_metadata_native
	movq	%rax, %rdx
	popq	%rax
	popq	%rcx
	cmpq	$224, %rdx
	jne	.L247
	movq	16(%rsp), %r10
	movl	$224, %r14d
	jmp	.L248
.L425:
	leaq	-1(%rdx), %rax
	movq	%rax, %rcx
	cmpq	$2147483647, %rax
	ja	.L417
	movq	%rdx, %rsi
	movq	%r12, %rdi
	call	pr_has_fd.part.0
	testl	%eax, %eax
	je	.L417
	cmpq	$448, 304(%rsp)
	jne	.L417
	cmpq	$0, 336(%rsp)
	jne	.L417
	movq	344(%rsp), %r14
	testq	%r14, %r14
	jne	.L417
	movq	16(%rsp), %rdi
	movq	%rbp, %rsi
	call	pr_cstring
	testl	%eax, %eax
	je	.L417
	movq	16(%rsp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$258, %eax
	movq	%rcx, %rdi
	movl	$448, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rdx
	movq	120(%r12), %r8
	movq	8(%rsp), %rax
	jmp	.L301
.L336:
	testq	%rdx, %rdx
	jne	.L417
	orq	%rbp, %r11
	orq	304(%rsp), %r11
	jne	.L417
	cmpq	$0, 336(%rsp)
	jne	.L417
	movq	344(%rsp), %r14
	testq	%r14, %r14
	jne	.L417
	cmpq	$6, %r9
	movl	$107, %eax
	movl	$39, %ecx
	movq	%rdx, %rdi
	cmove	%rcx, %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	jmp	.L413
.L424:
	testq	%rdx, %rdx
	jne	.L417
	cmpq	$0, 304(%rsp)
	jne	.L417
	cmpq	$16, %rbp
	jne	.L417
	cmpq	$0, 344(%rsp)
	jne	.L417
	movq	16(%rsp), %rdx
	movl	$80, %r9d
	movq	%r10, %r8
	movq	296(%r12), %rsi
	movq	248(%r12), %rdi
	movl	$16, %ecx
	movq	%r10, 32(%rsp)
	call	runtime_pool_entropy_native@PLT
	movq	%rax, %rdx
	cmpq	$80, %rax
	jne	.L247
	movq	32(%rsp), %r10
	movl	$80, %r14d
	jmp	.L248
.L423:
	orq	%rbp, %r11
	orq	304(%rsp), %r11
	jne	.L417
	cmpq	$0, 336(%rsp)
	jne	.L417
	movq	344(%rsp), %r14
	testq	%r14, %r14
	jne	.L417
	movq	296(%rsp), %rdx
	leaq	-1(%rdx), %rbp
	cmpq	$2147483647, %rbp
	ja	.L417
	movq	%rdx, %rsi
	movq	%r12, %rdi
	call	pr_has_fd.part.0
	testl	%eax, %eax
	je	.L417
	xorl	%eax, %eax
.L240:
	cmpq	320(%r12,%rax,8), %rdx
	je	.L432
	addq	$1, %rax
	cmpq	$4, %rax
	jne	.L240
	movq	8(%rsp), %rax
	movl	$4294967295, %edx
	jmp	.L301
.L422:
	movq	296(%rsp), %rsi
	leaq	-1(%rsi), %rax
	movq	%rax, %rcx
	cmpq	$2147483647, %rax
	ja	.L417
	movq	%r12, %rdi
	call	pr_has_fd.part.0
	testl	%eax, %eax
	je	.L417
	cmpq	$722944, 304(%rsp)
	jne	.L417
	cmpq	$0, 336(%rsp)
	jne	.L417
	movq	344(%rsp), %r14
	testq	%r14, %r14
	jne	.L417
	movq	16(%rsp), %rdi
	movq	%rbp, %rsi
	call	pr_cstring
	testl	%eax, %eax
	je	.L417
	movq	16(%rsp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$257, %eax
	movq	%rcx, %rdi
	movl	$722944, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %r8
	movq	%rax, %rdx
	testq	%rax, %rax
	js	.L411
	cmpq	$2147483647, %rax
	jg	.L234
	leaq	1(%rax), %rdx
	movq	%r12, %rdi
	movq	%rdx, %rsi
	movq	%rdx, 16(%rsp)
	call	pr_add_fd
	testl	%eax, %eax
	je	.L234
.L412:
	movq	120(%r12), %r8
	movq	8(%rsp), %rax
	movq	16(%rsp), %rdx
	jmp	.L301
.L421:
	movq	%rbp, %r14
	orq	%r11, %r14
	orq	296(%rsp), %r14
	orq	304(%rsp), %r14
	orq	336(%rsp), %r14
	orq	344(%rsp), %r14
	jne	.L417
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$257, %eax
	movw	$47, 128(%rsp)
	leaq	128(%rsp), %rsi
	movl	$524288, %edx
	movq	$-100, %rdi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rcx
	movq	%rax, %rdx
	testq	%rax, %rax
	js	.L411
	cmpq	$2147483647, %rax
	jg	.L224
	addq	$1, %rdx
	movq	%r12, %rdi
	movq	%rdx, %rsi
	movq	%rdx, 16(%rsp)
	call	pr_add_fd
	testl	%eax, %eax
	jne	.L412
.L224:
	xorl	%esi, %esi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rcx, %rdi
	movq	%rsi, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L417
.L234:
	xorl	%esi, %esi
	movq	%r8, %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rsi, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L417
.L432:
	xorl	%esi, %esi
	movl	%eax, %eax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	movq	%rsi, 320(%r12,%rax,8)
	xorl	%esi, %esi
	xorl	%r9d, %r9d
	movq	%rbp, %rdi
	movl	$3, %eax
	movq	%rsi, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rdx
	movq	120(%r12), %r8
	movq	8(%rsp), %rax
	jmp	.L301
	.size	pr_run.part.0, .-pr_run.part.0
	.p2align 4
	.type	pr_run, @function
pr_run:
	movq	%rdx, %rcx
	testq	%rdx, %rdx
	je	.L440
	movq	%rdx, %rax
	leaq	112(%rdx), %rdx
	jmp	.L435
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L445:
	addq	$1, %rax
	cmpq	%rdx, %rax
	je	.L444
.L435:
	cmpb	$0, (%rax)
	je	.L445
.L440:
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L444:
	cmpq	$-1, 312(%rdi)
	je	.L440
	movq	%rcx, %rdx
	jmp	pr_run.part.0
	.size	pr_run, .-pr_run
	.p2align 4
	.type	pr_invoke, @function
pr_invoke:
	testq	%rdx, %rdx
	je	.L447
	movq	%rdi, %r8
	leaq	112(%rdx), %rcx
	movq	%rdx, %rdi
	movq	%rdx, %rax
	jmp	.L448
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L473:
	addq	$1, %rax
	cmpq	%rcx, %rax
	je	.L472
.L448:
	cmpb	$0, (%rax)
	je	.L473
.L447:
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L472:
	testq	%r8, %r8
	je	.L447
	cmpq	(%r8), %r8
	jne	.L447
	movabsq	$3544421147973144648, %rax
	cmpq	%rax, 8(%r8)
	jne	.L447
	cmpq	24(%r8), %r8
	jne	.L447
	cmpq	$0, 288(%r8)
	je	.L447
	cmpq	$0, 296(%r8)
	je	.L447
	cmpq	$0, 304(%r8)
	je	.L447
	cmpq	$0, 360(%r8)
	jne	.L447
	leaq	368(%r8), %r9
	xorl	%eax, %eax
	movl	$1, %r10d
	lock cmpxchgl	%r10d, (%r9)
	jne	.L455
	cmpq	$511, 136(%r8)
	jbe	.L450
	movq	120(%r8), %rax
	cmpq	$1, 40(%rax)
	jne	.L450
	subq	$24, %rsp
	jmp	.L451
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L475:
	addq	$1, %rdi
	cmpq	%rcx, %rdi
	je	.L474
.L451:
	cmpb	$0, (%rdi)
	je	.L475
.L457:
	movl	$4294967295, %eax
.L452:
	movl	$0, 368(%r8)
	addq	$24, %rsp
	ret
	.p2align 4,,10
	.p2align 3
.L450:
	movl	$4294967295, %eax
	movl	$0, 368(%r8)
	ret
.L474:
	cmpq	$-1, 312(%r8)
	je	.L457
	movq	%r8, %rdi
	movq	%r8, 8(%rsp)
	call	pr_run.part.0
	movq	8(%rsp), %r8
	jmp	.L452
.L455:
	movl	$4294967289, %eax
	ret
	.size	pr_invoke, .-pr_invoke
	.p2align 4
	.type	pr_create.constprop.0, @function
pr_create.constprop.0:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$200, %rsp
	testq	%rsi, %rsi
	sete	%al
	testq	%r8, %r8
	sete	%r10b
	orb	%r10b, %al
	jne	.L479
	testq	%rdi, %rdi
	je	.L479
	cmpq	$0, (%r8)
	jne	.L479
	testq	%r9, %r9
	je	.L479
	movq	%r9, %r15
	leaq	112(%r9), %rbx
	movq	%r9, %rax
	jmp	.L481
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L526:
	addq	$1, %rax
	cmpq	%rax, %rbx
	je	.L525
.L481:
	cmpb	$0, (%rax)
	je	.L526
.L479:
	movl	$4294967295, %ebp
.L476:
	addq	$200, %rsp
	movq	%rbp, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L525:
	cmpq	$0, (%rdi)
	je	.L479
	cmpq	$0, 8(%rdi)
	je	.L479
	cmpq	$0, 16(%rdi)
	je	.L479
	cmpq	$0, 24(%rdi)
	je	.L479
	cmpq	$0, 32(%rdi)
	je	.L479
	cmpq	$0, 40(%rdi)
	je	.L479
	movq	%rdi, (%rsp)
	movq	%rdx, %rdi
	movq	%r9, %r12
	movq	%r8, %r13
	movq	%rcx, 16(%rsp)
	movq	%rcx, %rbp
	movq	%rsi, %r14
	movq	%rdx, 8(%rsp)
	call	runtime_pool_entropy_anchor_validate_native@PLT
	testq	%rax, %rax
	jne	.L479
	movq	%rbp, %rdi
	call	hia_runtime_statx_native_validate
	testl	%eax, %eax
	jne	.L479
	leaq	40(%rsp), %rdx
	leaq	32(%rsp), %rsi
	movq	%r14, %rdi
	movq	$0, 32(%rsp)
	movq	$0, 40(%rsp)
	call	runtime_pool_profile_view_native@PLT
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L476
	cmpq	$0, 32(%rsp)
	je	.L479
	movabsq	$9223372036854775487, %rdx
	movq	40(%rsp), %rax
	subq	$256, %rax
	cmpq	%rax, %rdx
	jb	.L479
	pxor	%xmm0, %xmm0
	leaq	48(%rsp), %rdi
	movl	$376, %esi
	movaps	%xmm0, 48(%rsp)
	movaps	%xmm0, 64(%rsp)
	call	pr_map_grow.constprop.0
	testq	%rax, %rax
	jne	.L484
	movq	56(%rsp), %rax
	movdqa	48(%rsp), %xmm0
	movabsq	$3544421147973144648, %rcx
	movq	40(%rsp), %rsi
	movq	%rcx, 8(%rax)
	movq	(%rsp), %rcx
	leaq	48(%rax), %rdi
	movups	%xmm0, 16(%rax)
	movdqa	64(%rsp), %xmm0
	movq	%rax, (%rax)
	movups	%xmm0, 32(%rax)
	movdqu	(%rcx), %xmm0
	movq	%rax, 24(%rsp)
	movups	%xmm0, 240(%rax)
	movdqu	16(%rcx), %xmm0
	movups	%xmm0, 256(%rax)
	movdqu	32(%rcx), %xmm0
	movq	8(%rsp), %rcx
	movq	%r14, 288(%rax)
	movq	%rcx, 296(%rax)
	movq	16(%rsp), %rcx
	movups	%xmm0, 272(%rax)
	movq	%rcx, 304(%rax)
	call	pr_map_grow.constprop.0
	testq	%rax, %rax
	jne	.L521
	movq	40(%rsp), %rdx
	testq	%rdx, %rdx
	je	.L490
	movq	24(%rsp), %rax
	movq	32(%rsp), %rsi
	movq	56(%rax), %rcx
.L489:
	movzbl	(%rsi,%rbp), %eax
	movb	%al, (%rcx,%rbp)
	addq	$1, %rbp
	cmpq	%rbp, %rdx
	jne	.L489
.L490:
	movq	24(%rsp), %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	movq	64(%rax), %rcx
	movq	48(%rax), %rax
	leaq	-8192(%rcx), %rsi
	movq	%rax, (%rsp)
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	je	.L488
	jmp	.L521
	.p2align 5
	.p2align 4,,10
	.p2align 3
.L528:
	leaq	1(%r15), %rax
	movq	%rax, %r15
	cmpq	%rax, %rbx
	je	.L527
.L488:
	cmpb	$0, (%r15)
	je	.L528
.L510:
	movl	$4294967295, %ebp
.L491:
	movq	24(%rsp), %rbx
	movq	%rbx, %rdi
	call	pr_close_unpublished
	movq	%rbx, %rdi
	call	pr_destroy
	jmp	.L476
.L521:
	movq	24(%rsp), %rdi
	call	pr_destroy
.L484:
	movl	$4294967292, %ebp
	jmp	.L476
.L527:
	movq	24(%rsp), %rax
	cmpq	$-1, 312(%rax)
	je	.L510
	movq	24(%rsp), %rdi
	movq	%r12, %rdx
	movl	$1, %esi
	call	pr_run.part.0
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L491
	movq	(%r12), %rax
	movq	8(%rax), %rbx
	testq	%rbx, %rbx
	jne	.L529
	cmpq	$1, 24(%rax)
	jne	.L530
	movq	24(%rsp), %rax
	movq	8(%r12), %rsi
	leaq	144(%rax), %rdi
	call	pr_map_grow.constprop.0
	testq	%rax, %rax
	jne	.L500
	movq	8(%r12), %rax
	testq	%rax, %rax
	je	.L503
	movq	24(%rsp), %rdx
	movq	(%r12), %rcx
	movq	152(%rdx), %rdx
.L502:
	movzbl	(%rcx,%rbx), %esi
	movb	%sil, (%rdx,%rbx)
	addq	$1, %rbx
	cmpq	%rbx, %rax
	jne	.L502
.L503:
	movq	24(%rsp), %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	movq	160(%rax), %rcx
	movq	144(%rax), %rax
	leaq	-8192(%rcx), %rsi
	movq	%rax, (%rsp)
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/root-native-source-v1/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L500
.L523:
	movq	24(%rsp), %rcx
	movq	%rcx, 0(%r13)
	jmp	.L476
.L500:
	xorl	%eax, %eax
	leaq	80(%rsp), %rdi
	movl	$28, %ecx
	movl	$3, %esi
	rep stosl
	movq	24(%rsp), %rdi
	leaq	80(%rsp), %rdx
	call	pr_run
	movq	%rax, %rbp
	testq	%rax, %rax
	je	.L531
	movq	%r12, %rdi
	call	pr_result_free
	jmp	.L523
.L530:
	movq	%r12, %rdi
	call	pr_result_free
	movq	24(%rsp), %rbx
	movq	%rbx, %rdi
	call	pr_close_unpublished
	movq	%rbx, %rdi
	call	pr_destroy
	jmp	.L479
.L529:
	movq	24(%rsp), %rdi
	call	pr_destroy
	jmp	.L476
.L531:
	leaq	80(%rsp), %rdi
	movl	$4294967292, %ebp
	call	pr_result_free
	movq	%r12, %rdi
	call	pr_result_free
	movq	24(%rsp), %rdi
	call	pr_destroy
	jmp	.L476
	.size	pr_create.constprop.0, .-pr_create.constprop.0
	.p2align 4
	.globl	runtime_pool_private_root_create_native
	.type	runtime_pool_private_root_create_native, @function
runtime_pool_private_root_create_native:
	jmp	pr_create.constprop.0
	.size	runtime_pool_private_root_create_native, .-runtime_pool_private_root_create_native
	.p2align 4
	.globl	runtime_pool_private_root_verify_native
	.type	runtime_pool_private_root_verify_native, @function
runtime_pool_private_root_verify_native:
	movq	%rsi, %rdx
	movl	$2, %esi
	jmp	pr_invoke
	.size	runtime_pool_private_root_verify_native, .-runtime_pool_private_root_verify_native
	.p2align 4
	.globl	runtime_pool_private_root_drop_native
	.type	runtime_pool_private_root_drop_native, @function
runtime_pool_private_root_drop_native:
	movq	%rsi, %rdx
	movl	$3, %esi
	jmp	pr_invoke
	.size	runtime_pool_private_root_drop_native, .-runtime_pool_private_root_drop_native
	.p2align 4
	.globl	runtime_pool_private_root_remove_empty_native
	.type	runtime_pool_private_root_remove_empty_native, @function
runtime_pool_private_root_remove_empty_native:
	movq	%rsi, %rdx
	movl	$4, %esi
	jmp	pr_invoke
	.size	runtime_pool_private_root_remove_empty_native, .-runtime_pool_private_root_remove_empty_native
	.p2align 4
	.globl	runtime_pool_private_root_view_native
	.type	runtime_pool_private_root_view_native, @function
runtime_pool_private_root_view_native:
	testq	%rsi, %rsi
	je	.L540
	testq	%rdx, %rdx
	je	.L540
	movq	$0, (%rsi)
	movq	$0, (%rdx)
	testq	%rdi, %rdi
	je	.L540
	cmpq	(%rdi), %rdi
	je	.L547
.L540:
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L547:
	movabsq	$3544421147973144648, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L540
	cmpq	24(%rdi), %rdi
	jne	.L540
	cmpq	$0, 288(%rdi)
	je	.L540
	cmpq	$0, 296(%rdi)
	je	.L540
	cmpq	$0, 304(%rdi)
	je	.L540
	movq	360(%rdi), %rax
	testq	%rax, %rax
	jne	.L540
	movl	368(%rdi), %ecx
	testl	%ecx, %ecx
	jne	.L540
	cmpq	$511, 136(%rdi)
	jbe	.L540
	movq	120(%rdi), %rcx
	cmpq	$1, 40(%rcx)
	jne	.L540
	movq	152(%rdi), %rcx
	testq	%rcx, %rcx
	je	.L540
	movq	%rcx, (%rsi)
	movq	168(%rdi), %rcx
	movq	%rcx, (%rdx)
	ret
	.size	runtime_pool_private_root_view_native, .-runtime_pool_private_root_view_native
	.p2align 4
	.globl	runtime_pool_private_root_free_native
	.type	runtime_pool_private_root_free_native, @function
runtime_pool_private_root_free_native:
	testq	%rdi, %rdi
	je	.L572
	movq	%rdi, %r8
	cmpq	(%rdi), %rdi
	jne	.L572
	movabsq	$3544421147973144648, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L572
	cmpq	24(%rdi), %rdi
	je	.L577
.L572:
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L577:
	cmpq	$0, 288(%rdi)
	je	.L572
	cmpq	$0, 296(%rdi)
	je	.L572
	cmpq	$0, 304(%rdi)
	je	.L572
	cmpq	$0, 360(%rdi)
	jne	.L572
	leaq	368(%rdi), %rdx
	xorl	%eax, %eax
	movl	$1, %ecx
	lock cmpxchgl	%ecx, (%rdx)
	jne	.L561
	subq	$136, %rsp
	cmpq	$511, 136(%rdi)
	jbe	.L552
	movq	120(%rdi), %rax
	cmpq	$1, 40(%rax)
	je	.L578
.L552:
	movq	320(%r8), %rax
	orq	328(%r8), %rax
	orq	336(%r8), %rax
	orq	344(%r8), %rax
	jne	.L576
	movq	%r8, %rdi
	movq	%rax, (%rsp)
	call	pr_destroy
	movq	(%rsp), %rax
.L548:
	addq	$136, %rsp
	ret
	.p2align 4,,10
	.p2align 3
.L553:
	cmpq	$-1, 312(%r8)
	je	.L563
	movq	%r8, %rdi
	movl	$3, %esi
	movq	%r8, (%rsp)
	movq	%rdx, 8(%rsp)
	call	pr_run.part.0
	movq	(%rsp), %r8
	testq	%rax, %rax
	jne	.L554
	movq	8(%rsp), %rdi
	movq	%r8, (%rsp)
	call	pr_result_free
	movq	(%rsp), %r8
	testq	%rax, %rax
	je	.L552
.L576:
	movl	$4294967295, %eax
	movl	$0, 368(%r8)
	addq	$136, %rsp
	ret
	.p2align 4,,10
	.p2align 3
.L578:
	xorl	%eax, %eax
	leaq	16(%rsp), %rdi
	movl	$14, %ecx
	rep stosq
	leaq	16(%rsp), %rdx
	movq	%rdx, %rax
	.p2align 5
	.p2align 4
	.p2align 3
.L555:
	addq	$1, %rax
	leaq	128(%rsp), %rsi
	cmpq	%rax, %rsi
	je	.L553
	cmpb	$0, (%rax)
	je	.L555
.L563:
	movl	$4294967295, %eax
.L554:
	movl	$0, 368(%r8)
	jmp	.L548
.L561:
	movl	$4294967289, %eax
	ret
	.size	runtime_pool_private_root_free_native, .-runtime_pool_private_root_free_native
	.p2align 4
	.globl	runtime_pool_private_root_result_free_native
	.type	runtime_pool_private_root_result_free_native, @function
runtime_pool_private_root_result_free_native:
	jmp	pr_result_free
	.size	runtime_pool_private_root_result_free_native, .-runtime_pool_private_root_result_free_native
	.hidden	hia_runtime_statx_native_validate
	.hidden	runtime_statx_metadata_native
	.section	.note.GNU-stack,"",@progbits
