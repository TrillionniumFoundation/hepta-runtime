	.file	"pool_validation_native_bridge.c"
	.text
	.p2align 4
	.type	pthread_mutex_lock, @function
pthread_mutex_lock:
	xorl	%eax, %eax
	movl	$1, %edx
	lock cmpxchgl	%edx, (%rdi)
	jne	.L7
.L5:
	xorl	%eax, %eax
	ret
.L7:
	movl	$128, %esi
	movl	$1, %edx
.L2:
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$202, %eax
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	xorl	%eax, %eax
	movl	$1, %ecx
	lock cmpxchgl	%ecx, (%rdi)
	je	.L5
	jmp	.L2
	.size	pthread_mutex_lock, .-pthread_mutex_lock
	.p2align 4
	.type	lookup, @function
lookup:
	cmpq	%rsi, 96(%rdi)
	jne	.L11
	testq	%rdx, %rdx
	je	.L11
	movq	128(%rdi), %rax
	testq	%rax, %rax
	jne	.L10
	ret
	.p2align 5
	.p2align 4,,10
	.p2align 3
.L17:
	movq	(%rax), %rax
	testq	%rax, %rax
	je	.L16
.L10:
	cmpq	%rdx, 160(%rax)
	jne	.L17
	ret
	.p2align 4,,10
	.p2align 3
.L11:
	xorl	%eax, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L16:
	ret
	.size	lookup, .-lookup
	.p2align 4
	.type	pthread_mutex_unlock, @function
pthread_mutex_unlock:
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$0, (%rdi)
	movl	$202, %eax
	movl	$129, %esi
	movl	$1, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	xorl	%eax, %eax
	ret
	.size	pthread_mutex_unlock, .-pthread_mutex_unlock
	.p2align 4
	.type	pthread_cond_timedwait, @function
pthread_cond_timedwait:
	pushq	%r13
	movq	%rsi, %r13
	pushq	%r12
	pushq	%rbp
	movq	%rdi, %rbp
	pushq	%rbx
	subq	$24, %rsp
	movq	%rdx, 8(%rsp)
	movl	(%rdi), %ebx
	movq	%rsi, %rdi
	call	pthread_mutex_unlock
	movq	8(%rsp), %r10
	movl	%ebx, %edx
	movl	$137, %esi
	.p2align 4
	.p2align 3
.L20:
	xorl	%r8d, %r8d
	movl	$4294967295, %r9d
	movl	$202, %eax
	movq	%rbp, %rdi
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rbx
	cmpq	$-4, %rax
	je	.L20
	movq	%r13, %rdi
	call	pthread_mutex_lock
	xorl	%eax, %eax
	movl	$110, %edx
	cmpq	$-110, %rbx
	cmove	%edx, %eax
	addq	$24, %rsp
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	ret
	.size	pthread_cond_timedwait, .-pthread_cond_timedwait
	.p2align 4
	.type	pthread_cond_wait, @function
pthread_cond_wait:
	xorl	%edx, %edx
	jmp	pthread_cond_timedwait
	.size	pthread_cond_wait, .-pthread_cond_wait
	.p2align 4
	.type	pn_free.part.0, @function
pn_free.part.0:
	movq	%rdi, %rax
	movq	-32(%rdi), %rdi
	testq	%rdi, %rdi
	je	.L27
	movq	-16(%rax), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L27:
	ret
	.size	pn_free.part.0, .-pn_free.part.0
	.p2align 4
	.type	ticket_release, @function
ticket_release:
	subq	$1, 168(%rdi)
	jne	.L32
	pushq	%rbx
	movq	56(%rdi), %rax
	movq	%rdi, %rbx
	testq	%rax, %rax
	je	.L34
	movq	24(%rdi), %rdi
	call	*%rax
.L34:
	movq	64(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L35
	movq	80(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L35:
	movq	96(%rbx), %rdi
	pxor	%xmm0, %xmm0
	movups	%xmm0, 64(%rbx)
	movups	%xmm0, 80(%rbx)
	testq	%rdi, %rdi
	je	.L36
	movq	112(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L36:
	pxor	%xmm0, %xmm0
	movq	%rbx, %rdi
	movups	%xmm0, 96(%rbx)
	movups	%xmm0, 112(%rbx)
	popq	%rbx
	jmp	pn_free.part.0
	.p2align 4,,10
	.p2align 3
.L32:
	ret
	.size	ticket_release, .-ticket_release
	.p2align 4
	.type	pc_map_grow, @function
pc_map_grow:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	cmpq	%rsi, 24(%rdi)
	jnb	.L55
	movq	%rsi, %r12
	cmpq	%rsi, %rdx
	jb	.L55
	leaq	4095(%rsi), %rbx
	movq	%rdi, %rbp
	xorl	%edi, %edi
	xorl	%r9d, %r9d
	andq	$-4096, %rbx
	movl	$34, %r10d
	movl	$9, %eax
	movq	%rdi, %rdx
	leaq	8192(%rbx), %r15
	movq	$-1, %r8
	movq	%r15, %rsi
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %r13
	movq	%rax, %r14
	cmpq	$-4096, %rax
	ja	.L49
	leaq	4096(%rax), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	movq	%rbx, %rsi
	movl	$10, %eax
	movl	$3, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, -8(%rsp)
	testq	%rax, %rax
	jne	.L67
	movq	8(%rbp), %rcx
	subq	%r12, %rbx
	leaq	4096(%r13,%rbx), %rbx
	testq	%rcx, %rcx
	je	.L52
	movq	24(%rbp), %rsi
	testq	%rsi, %rsi
	je	.L52
	xorl	%eax, %eax
	.p2align 4
	.p2align 4
	.p2align 3
.L53:
	movzbl	(%rcx,%rax), %edx
	movb	%dl, (%rbx,%rax)
	addq	$1, %rax
	cmpq	%rax, %rsi
	jne	.L53
.L52:
	movq	0(%rbp), %rdi
	testq	%rdi, %rdi
	je	.L54
	movq	16(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L54:
	movq	%r13, 0(%rbp)
	xorl	%r14d, %r14d
	movq	%rbx, 8(%rbp)
	movq	%r15, 16(%rbp)
	movq	%r12, 24(%rbp)
.L49:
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
.L67:
	movl	$11, %eax
	movq	%r13, %rdi
	movq	%r15, %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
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
.L55:
	movq	$-22, %r14
	jmp	.L49
	.size	pc_map_grow, .-pc_map_grow
	.p2align 4
	.type	pn_malloc, @function
pn_malloc:
	cmpq	$-48, %rdi
	ja	.L75
	leaq	15(%rdi), %rsi
	subq	$40, %rsp
	pxor	%xmm0, %xmm0
	movabsq	$9223372036854775807, %rdx
	andq	$-16, %rsi
	movq	%rsp, %rdi
	movaps	%xmm0, (%rsp)
	addq	$32, %rsi
	movaps	%xmm0, 16(%rsp)
	call	pc_map_grow
	testq	%rax, %rax
	jne	.L71
	movq	8(%rsp), %rax
	movdqa	(%rsp), %xmm0
	movups	%xmm0, (%rax)
	movdqa	16(%rsp), %xmm0
	addq	$32, %rax
	movups	%xmm0, -16(%rax)
	addq	$40, %rsp
	ret
	.p2align 4,,10
	.p2align 3
.L71:
	xorl	%eax, %eax
	addq	$40, %rsp
	ret
	.p2align 4,,10
	.p2align 3
.L75:
	xorl	%eax, %eax
	ret
	.size	pn_malloc, .-pn_malloc
	.p2align 4
	.type	child_call, @function
child_call:
	pushq	%rbx
	movq	%rsi, %rax
	movq	%rdx, %rbx
	leaq	128(%rdi), %rsi
	movq	24(%rdi), %rdi
	call	*%rax
	testl	%eax, %eax
	jne	.L79
	movq	(%rbx), %rax
	cmpq	$2, %rax
	jbe	.L99
.L79:
	movq	8(%rbx), %rdi
.L78:
	testq	%rdi, %rdi
	je	.L82
	call	pn_free.part.0
.L82:
	pxor	%xmm0, %xmm0
	leaq	16(%rbx), %rax
	leaq	24(%rbx), %rdx
	movups	%xmm0, (%rbx)
.L83:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rax, %rdx
	jne	.L83
	movl	$59, %edi
	call	pn_malloc
	movq	%rax, 8(%rbx)
	movq	%rax, %rcx
	testq	%rax, %rax
	je	.L87
	xorl	%eax, %eax
	leaq	text.1(%rip), %rsi
.L85:
	movdqa	(%rsi,%rax), %xmm0
	movups	%xmm0, (%rcx,%rax)
	addq	$16, %rax
	cmpq	$48, %rax
	jne	.L85
	.p2align 5
	.p2align 4
	.p2align 3
.L86:
	movzbl	(%rsi,%rax), %edx
	movb	%dl, (%rcx,%rax)
	addq	$1, %rax
	cmpq	$59, %rax
	jne	.L86
	movq	$59, 16(%rbx)
	movq	$2, (%rbx)
.L80:
	xorl	%eax, %eax
.L76:
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L99:
	cmpq	$0, 16(%rbx)
	je	.L80
	movq	8(%rbx), %rdi
	testq	%rax, %rax
	je	.L78
	testq	%rdi, %rdi
	je	.L82
	xorl	%eax, %eax
	jmp	.L76
	.p2align 4,,10
	.p2align 3
.L87:
	movl	$12, %eax
	popq	%rbx
	ret
	.size	child_call, .-child_call
	.p2align 4
	.type	transition, @function
transition:
	pushq	%r15
	movl	$4294966271, %eax
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$248, %rsp
	cmpq	%r8, %rax
	jb	.L141
	cmpq	$2, %rdx
	ja	.L141
	testq	%r8, %r8
	je	.L145
	movl	$22, %ebx
	testq	%rcx, %rcx
	jne	.L145
.L100:
	addq	$248, %rsp
	movl	%ebx, %eax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L145:
	movq	%rdx, 16(%rsp)
	movq	16(%rdi), %r14
	movq	%rdi, %r12
	movq	%r8, %rbp
	movq	%rsi, 8(%rsp)
	leaq	80(%rsp), %rdi
	movl	$4294967295, %edx
	movq	%rcx, %r13
	leaq	128(%r8), %rsi
	movq	%r9, 40(%rsp)
	movq	$0, 80(%rsp)
	movq	$0, 88(%rsp)
	movq	$0, 96(%rsp)
	movq	$0, 104(%rsp)
	call	pc_map_grow
	testq	%rax, %rax
	je	.L103
	movl	%eax, %ebx
	negl	%ebx
	jne	.L100
	.p2align 4
	.p2align 3
.L103:
	movq	80(%rsp), %rax
	leaq	112(%rsp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	movq	%rsi, 56(%rsp)
	movq	88(%rsp), %r15
	xorl	%r9d, %r9d
	xorl	%edx, %edx
	movq	%rax, 24(%rsp)
	movq	96(%rsp), %rax
	movl	$1, %edi
	movq	%rax, 32(%rsp)
	movq	104(%rsp), %rax
	movq	%rax, 48(%rsp)
	movl	$228, %eax
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L104
	movq	112(%rsp), %rax
	testq	%rax, %rax
	js	.L107
	movq	120(%rsp), %rcx
	cmpq	$999999999, %rcx
	ja	.L107
	movl	$1000000000, %edx
	movq	%rcx, %rbx
	mulq	%rdx
	sarq	$63, %rbx
	addq	%rcx, %rax
	adcq	%rbx, %rdx
	movq	%rax, %rcx
.L108:
	movq	8(%rsp), %rbx
	xorl	%edi, %edi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	movabsq	$3544386032639103048, %rax
	xorl	%r9d, %r9d
	movq	%rdi, %rsi
	movq	%rax, 112(%rsp)
	movq	%rbx, 120(%rsp)
	movq	96(%r14), %rax
	movq	%rdx, 152(%rsp)
	movq	%rdi, %rdx
	movq	%rax, 128(%rsp)
	movq	160(%r12), %rax
	movq	%rcx, 144(%rsp)
	movq	%rax, 136(%rsp)
	movq	16(%r14), %rax
	movq	(%rax), %rax
	movq	%rax, 160(%rsp)
	movl	$186, %eax
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, 168(%rsp)
	xorl	%eax, %eax
	cmpq	$1, %rbx
	jne	.L110
	movq	136(%r12), %rdx
	movq	144(%r12), %rax
.L110:
	movq	%rax, 184(%rsp)
	movq	16(%rsp), %rax
	leaq	128(%r15), %rcx
	movq	$0, 200(%rsp)
	movq	%rax, 192(%rsp)
	movq	16(%r14), %rax
	movq	%rbp, 208(%rsp)
	movq	$0, 216(%rsp)
	movq	$0, 232(%rsp)
	movq	%rdx, 176(%rsp)
	movq	56(%rsp), %rdx
	movq	%rax, 224(%rsp)
	movq	%r15, %rax
	.p2align 5
	.p2align 4
	.p2align 3
.L112:
	movdqa	(%rdx), %xmm0
	addq	$16, %rax
	addq	$16, %rdx
	movups	%xmm0, -16(%rax)
	cmpq	%rcx, %rax
	jne	.L112
	testq	%rbp, %rbp
	je	.L116
	xorl	%eax, %eax
	.p2align 5
	.p2align 4
	.p2align 3
.L113:
	movzbl	0(%r13,%rax), %edx
	movb	%dl, 128(%r15,%rax)
	addq	$1, %rax
	cmpq	%rax, %rbp
	jne	.L113
.L116:
	movq	32(%rsp), %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	leaq	-8192(%rax), %rsi
	movq	24(%rsp), %rax
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rbx
	testq	%rax, %rax
	jne	.L189
	movq	72(%r12), %rcx
	xorl	%eax, %eax
	.p2align 5
	.p2align 4
	.p2align 3
.L118:
	movzbl	24(%r14,%rax), %edx
	movb	%dl, (%rcx,%rax)
	addq	$1, %rax
	cmpq	$64, %rax
	jne	.L118
	leaq	96(%r12), %rax
	movl	$4294967248, %ebp
	movabsq	$3616443635283937096, %r13
	movq	%rax, 16(%rsp)
.L125:
	movq	120(%r12), %rdi
	call	pn_malloc
	movq	%rax, %rbx
	testq	%rax, %rax
	je	.L144
	movq	120(%r12), %rcx
	movq	104(%r12), %rdx
	movq	%r15, %rdi
	movq	88(%r12), %r9
	movq	72(%r12), %r8
	movq	48(%rsp), %rsi
	call	*88(%r14)
	cmpq	%rbp, %rax
	jne	.L120
	movq	%rbx, %rdi
	call	pn_free.part.0
	cmpq	$31, 120(%r12)
	jbe	.L121
	movq	104(%r12), %rax
	cmpq	%r13, (%rax)
	jne	.L121
	cmpq	$0, 24(%rax)
	jne	.L121
	movq	8(%rax), %rdx
	movq	16(%rax), %rsi
	cmpq	$1, %rdx
	je	.L190
	cmpq	$2, %rdx
	jne	.L121
	movq	16(%rsp), %rdi
	movl	$4294967295, %edx
	call	pc_map_grow
	testq	%rax, %rax
	je	.L125
.L185:
	negl	%eax
	testl	%eax, %eax
	je	.L125
	movl	%eax, %ebx
.L119:
	movq	24(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L100
	movq	32(%rsp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L100
	.p2align 4,,10
	.p2align 3
.L141:
	movl	$22, %ebx
	jmp	.L100
	.p2align 4,,10
	.p2align 3
.L104:
	movl	%eax, %ebx
	negl	%ebx
	jne	.L119
	xorl	%edx, %edx
	xorl	%ecx, %ecx
	jmp	.L108
	.p2align 4,,10
	.p2align 3
.L190:
	leaq	64(%r12), %rdi
	movl	$4294967295, %edx
	call	pc_map_grow
	testq	%rax, %rax
	je	.L125
	jmp	.L185
	.p2align 4,,10
	.p2align 3
.L189:
	movq	24(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L117
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
	movq	32(%rsp), %rsi
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L117:
	negl	%ebx
	jmp	.L100
.L120:
	cmpq	$95, %rax
	jbe	.L129
	movq	120(%r12), %rdx
	movl	$4294967294, %ecx
	cmpq	%rcx, %rdx
	cmova	%rcx, %rdx
	cmpq	%rax, %rdx
	jnb	.L127
.L129:
	movq	%rbx, %rdi
	call	pn_free.part.0
.L121:
	movl	$71, %ebx
	jmp	.L119
.L144:
	movl	$12, %ebx
	jmp	.L119
.L107:
	movl	$75, %ebx
	jmp	.L119
.L127:
	movabsq	$3544386036934070344, %rdx
	movq	104(%r12), %rcx
	cmpq	%rdx, (%rcx)
	jne	.L129
	movq	8(%rsp), %rsi
	cmpq	8(%rcx), %rsi
	jne	.L129
	leaq	-96(%rax), %rdx
	cmpq	48(%rcx), %rdx
	jne	.L129
	movq	24(%rcx), %r13
	xorl	%edx, %edx
	leaq	72(%rsp), %rbp
.L130:
	movzbl	88(%rcx,%rdx), %esi
	movb	%sil, 0(%rbp,%rdx)
	addq	$1, %rdx
	cmpq	$8, %rdx
	jne	.L130
	movq	72(%rsp), %rsi
	cmpq	%rsi, 96(%r14)
	jne	.L129
	cmpq	$31, %r13
	ja	.L129
	xorl	%edx, %edx
.L131:
	movzbl	(%rcx,%rdx), %esi
	movb	%sil, (%rbx,%rdx)
	addq	$1, %rdx
	cmpq	%rdx, %rax
	jne	.L131
	movq	72(%r12), %rcx
	xorl	%eax, %eax
.L132:
	movzbl	(%rcx,%rax), %esi
	movb	%sil, 24(%r14,%rax)
	addq	$1, %rax
	cmpq	$64, %rax
	jne	.L132
	movq	40(%rsp), %rax
	movq	%rbx, (%rax)
	movq	%rdx, 8(%rax)
	testb	$1, %r13b
	jne	.L191
	testb	$19, %r13b
	jne	.L134
.L135:
	andb	$4, %r13b
	jne	.L192
.L136:
	xorl	%ebx, %ebx
	jmp	.L119
.L191:
	movq	16(%r14), %rax
	movq	$1, (%rax)
.L134:
	leaq	4(%r14), %rdi
	lock addl	$1, 4(%r14)
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$202, %eax
	movl	$129, %esi
	movl	$2147483647, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movl	$1, %eax
	movl	$8, %edx
	movq	%rbp, %rsi
	movq	$1, 72(%rsp)
	movslq	160(%r14), %rdi
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L135
.L192:
	cmpb	$0, 176(%r12)
	je	.L136
	movq	16(%r12), %rdx
	leaq	128(%rdx), %rax
	movq	128(%rdx), %rdx
	jmp	.L138
.L194:
	movq	(%rax), %rcx
	cmpq	%rcx, %r12
	je	.L193
	movq	(%rcx), %rdx
	movq	%rcx, %rax
.L138:
	testq	%rdx, %rdx
	jne	.L194
	xorl	%ebx, %ebx
	jmp	.L119
.L193:
	cmpq	%rdx, %r12
	jne	.L136
	movq	(%r12), %rdx
	movq	%r12, %rdi
	xorl	%ebx, %ebx
	movq	%rdx, (%rax)
	movb	$0, 176(%r12)
	call	ticket_release
	jmp	.L119
	.size	transition, .-transition
	.p2align 4
	.type	temporary, @function
temporary:
	pushq	%r15
	movq	%rdi, %r8
	xorl	%eax, %eax
	movl	$23, %ecx
	pushq	%r14
	movq	%rdx, %r15
	movq	%rsi, %r14
	movl	$4294967295, %edx
	pushq	%rbp
	movl	$512, %esi
	pushq	%rbx
	subq	$200, %rsp
	movq	%rsp, %rdi
	rep stosq
	leaq	64(%rsp), %rdi
	movq	%r8, 16(%rsp)
	movq	$1, 168(%rsp)
	call	pc_map_grow
	testq	%rax, %rax
	jne	.L214
.L196:
	leaq	96(%rsp), %rdi
	movl	$4294967295, %edx
	movl	$512, %esi
	call	pc_map_grow
	testq	%rax, %rax
	je	.L198
	movl	%eax, %ebp
	negl	%ebp
	je	.L198
.L197:
	movq	64(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L199
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	80(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L199:
	movq	96(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 64(%rsp)
	movaps	%xmm0, 80(%rsp)
	testq	%rdi, %rdi
	je	.L195
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	112(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L195:
	addq	$200, %rsp
	movl	%ebp, %eax
	popq	%rbx
	popq	%rbp
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L214:
	movl	%eax, %ebp
	negl	%ebp
	jne	.L197
	jmp	.L196
	.p2align 4,,10
	.p2align 3
.L198:
	movq	%r15, %r9
	xorl	%r8d, %r8d
	xorl	%ecx, %ecx
	xorl	%edx, %edx
	movq	%r14, %rsi
	movq	%rsp, %rdi
	call	transition
	movl	%eax, %ebp
	jmp	.L197
	.size	temporary, .-temporary
	.p2align 4
	.type	ticket_operation, @function
ticket_operation:
	pushq	%r14
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$24, %rsp
	testq	%rdi, %rdi
	je	.L218
	testq	%r8, %r8
	je	.L218
	pxor	%xmm0, %xmm0
	movq	%rdx, %r12
	movq	%rsi, 8(%rsp)
	movq	%rdi, %rbx
	movups	%xmm0, (%r8)
	movq	%r8, %rbp
	movq	%rcx, %r14
	call	pthread_mutex_lock
	movq	8(%rsp), %rsi
	movq	%r12, %rdx
	movq	%rbx, %rdi
	movl	$2, %r12d
	call	lookup
	movq	%rax, %rdi
	testq	%rax, %rax
	je	.L217
	addq	$1, 168(%rax)
	movq	%rbp, %r9
	xorl	%r8d, %r8d
	xorl	%ecx, %ecx
	xorl	%edx, %edx
	movq	%r14, %rsi
	movq	%rax, 8(%rsp)
	call	transition
	movq	8(%rsp), %rdi
	movl	%eax, %r12d
	call	ticket_release
.L217:
	movq	%rbx, %rdi
	call	pthread_mutex_unlock
	addq	$24, %rsp
	movl	%r12d, %eax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r14
	ret
	.p2align 4,,10
	.p2align 3
.L218:
	addq	$24, %rsp
	movl	$22, %r12d
	popq	%rbx
	movl	%r12d, %eax
	popq	%rbp
	popq	%r12
	popq	%r14
	ret
	.size	ticket_operation, .-ticket_operation
	.p2align 4
	.globl	pool_validation_native_serial_valid
	.type	pool_validation_native_serial_valid, @function
pool_validation_native_serial_valid:
	endbr64
	xorl	%eax, %eax
	testq	%rdi, %rdi
	je	.L222
	testb	$7, %dil
	jne	.L222
	cmpq	(%rdi), %rdi
	je	.L230
.L222:
	ret
	.p2align 4,,10
	.p2align 3
.L230:
	movabsq	$3552304723972280392, %rdx
	cmpq	%rdx, 8(%rdi)
	jne	.L222
	cmpq	$0, 24(%rdi)
	jne	.L222
	movq	16(%rdi), %rax
	testq	%rax, %rax
	setne	%al
	movzbl	%al, %eax
	ret
	.size	pool_validation_native_serial_valid, .-pool_validation_native_serial_valid
	.p2align 4
	.globl	pool_validation_native_serial_init
	.type	pool_validation_native_serial_init, @function
pool_validation_native_serial_init:
	endbr64
	testq	%rdi, %rdi
	je	.L237
	movq	%rdi, %rdx
	andl	$7, %edx
	jne	.L237
	subq	$24, %rsp
	movq	%rdx, (%rsp)
	movq	%rdi, 8(%rsp)
	call	pool_validation_native_serial_valid@PLT
	movq	(%rsp), %rdx
	testl	%eax, %eax
	jne	.L231
	movq	8(%rsp), %rdi
	cmpq	$0, (%rdi)
	jne	.L234
	cmpq	$0, 8(%rdi)
	jne	.L234
	cmpq	$0, 24(%rdi)
	jne	.L234
	movq	16(%rdi), %rax
	testq	%rax, %rax
	jne	.L234
	movabsq	$3552304723972280392, %rax
	movq	%rdi, (%rdi)
	movq	%rax, 8(%rdi)
	movq	$1, 16(%rdi)
.L231:
	movq	%rdx, %rax
	addq	$24, %rsp
	ret
	.p2align 4,,10
	.p2align 3
.L234:
	movl	$4294967295, %edx
	addq	$24, %rsp
	movq	%rdx, %rax
	ret
	.p2align 4,,10
	.p2align 3
.L237:
	movl	$4294967295, %edx
	movq	%rdx, %rax
	ret
	.size	pool_validation_native_serial_init, .-pool_validation_native_serial_init
	.p2align 4
	.globl	runtime_pool_validation_native_error_copy
	.type	runtime_pool_validation_native_error_copy, @function
runtime_pool_validation_native_error_copy:
	endbr64
	movl	$22, %eax
	testq	%rdi, %rdi
	je	.L245
	cmpq	$0, 8(%rdi)
	jne	.L260
	movq	16(%rdi), %r9
	testq	%r9, %r9
	jne	.L260
	cmpq	$0, (%rdi)
	jne	.L248
	cmpq	$2, %rsi
	ja	.L248
	testq	%rdx, %rdx
	movq	%rdi, %r8
	sete	%dil
	testq	%rsi, %rsi
	sete	%r10b
	orb	%r10b, %dil
	je	.L251
	testq	%rcx, %rcx
	jne	.L260
.L261:
	movq	%rsi, (%r8)
	xorl	%eax, %eax
	movq	%rcx, 16(%r8)
.L260:
	ret
	.p2align 4,,10
	.p2align 3
.L251:
	testq	%rcx, %rcx
	je	.L261
	subq	$56, %rsp
	movq	%rcx, %rdi
	movq	%rsi, 24(%rsp)
	movq	%r8, 16(%rsp)
	movq	%rcx, 8(%rsp)
	movq	%r9, 32(%rsp)
	movq	%rdx, 40(%rsp)
	call	pn_malloc
	movq	16(%rsp), %r8
	movq	8(%rsp), %rcx
	testq	%rax, %rax
	movq	24(%rsp), %rsi
	movq	32(%rsp), %r9
	movq	%rax, 8(%r8)
	movq	40(%rsp), %rdx
	je	.L250
	.p2align 5
	.p2align 4
	.p2align 3
.L244:
	movzbl	(%rdx,%r9), %edi
	movb	%dil, (%rax,%r9)
	addq	$1, %r9
	cmpq	%r9, %rcx
	jne	.L244
	movq	%rsi, (%r8)
	xorl	%eax, %eax
	movq	%rcx, 16(%r8)
.L240:
	addq	$56, %rsp
	ret
	.p2align 4,,10
	.p2align 3
.L248:
	movl	$22, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L245:
	ret
.L250:
	movl	$12, %eax
	jmp	.L240
	.size	runtime_pool_validation_native_error_copy, .-runtime_pool_validation_native_error_copy
	.p2align 4
	.globl	runtime_pool_validation_native_event_free
	.type	runtime_pool_validation_native_event_free, @function
runtime_pool_validation_native_event_free:
	endbr64
	testq	%rdi, %rdi
	je	.L274
	movq	%rdi, %rax
	movq	(%rdi), %rdi
	testq	%rdi, %rdi
	je	.L275
	subq	$8, %rsp
	pxor	%xmm0, %xmm0
	movq	%rax, (%rsp)
	call	pn_free.part.0
	movq	(%rsp), %rax
	movups	%xmm0, (%rax)
	addq	$8, %rsp
	ret
	.p2align 4,,10
	.p2align 3
.L274:
	ret
	.p2align 4,,10
	.p2align 3
.L275:
	pxor	%xmm0, %xmm0
	movups	%xmm0, (%rax)
	ret
	.size	runtime_pool_validation_native_event_free, .-runtime_pool_validation_native_event_free
	.p2align 4
	.type	worker_loop, @function
worker_loop:
	endbr64
	pushq	%r13
	pxor	%xmm0, %xmm0
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$120, %rsp
	movq	48(%rdi), %rbp
	movaps	%xmm0, (%rsp)
	movq	$0, 16(%rsp)
	movdqa	(%rsp), %xmm0
	movaps	%xmm0, 48(%rsp)
	movq	16(%rsp), %rax
	movq	%rax, 64(%rsp)
	movq	%rdi, 48(%rsp)
	movq	%rbp, %rdi
	call	pthread_mutex_lock
	movb	$1, 64(%rsp)
	.p2align 4
	.p2align 3
.L279:
	movq	136(%rbp), %rbx
	testq	%rbx, %rbx
	je	.L313
.L280:
	movq	8(%rbx), %rax
	movq	%rax, 136(%rbp)
	testq	%rax, %rax
	je	.L314
.L282:
	movq	$0, 8(%rbx)
	pxor	%xmm0, %xmm0
	xorl	%ecx, %ecx
	xorl	%edx, %edx
	movq	%rbx, %rdi
	leaq	32(%rsp), %r9
	xorl	%r8d, %r8d
	movl	$2, %esi
	movq	%rbx, 56(%rsp)
	movaps	%xmm0, 32(%rsp)
	call	transition
	leaq	32(%rsp), %rdi
	testl	%eax, %eax
	je	.L315
.L312:
	call	runtime_pool_validation_native_event_free@PLT
	subq	$1, 168(%rbx)
	movq	$0, 56(%rsp)
	jne	.L279
	movq	56(%rbx), %rax
	testq	%rax, %rax
	je	.L289
	movq	24(%rbx), %rdi
	call	*%rax
.L289:
	movq	64(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L290
	movq	80(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L290:
	movq	96(%rbx), %rdi
	pxor	%xmm0, %xmm0
	movups	%xmm0, 64(%rbx)
	movups	%xmm0, 80(%rbx)
	testq	%rdi, %rdi
	je	.L291
	movq	112(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L291:
	movq	-32(%rbx), %rdi
	pxor	%xmm0, %xmm0
	movups	%xmm0, 96(%rbx)
	movups	%xmm0, 112(%rbx)
	testq	%rdi, %rdi
	je	.L279
	movq	-16(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	136(%rbp), %rbx
	testq	%rbx, %rbx
	jne	.L280
.L313:
	cmpb	$0, 164(%rbp)
	je	.L281
	subq	$1, 112(%rbp)
	leaq	4(%rbp), %rdi
	lock addl	$1, 4(%rbp)
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$202, %eax
	movl	$129, %esi
	movl	$2147483647, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rbp, %rdi
	movb	$0, 64(%rsp)
	call	pthread_mutex_unlock
	addq	$120, %rsp
	xorl	%eax, %eax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	ret
	.p2align 4,,10
	.p2align 3
.L314:
	movq	$0, 144(%rbp)
	jmp	.L282
	.p2align 4,,10
	.p2align 3
.L315:
	movq	32(%rsp), %rax
	cmpq	$3, 16(%rax)
	jne	.L312
	call	runtime_pool_validation_native_event_free@PLT
	pxor	%xmm0, %xmm0
	movq	%rbp, %rdi
	movq	$0, 96(%rsp)
	movaps	%xmm0, 80(%rsp)
	movb	$0, 64(%rsp)
	call	pthread_mutex_unlock
	movq	32(%rbx), %rsi
	leaq	80(%rsp), %rdx
	movq	%rbx, %rdi
	call	child_call
	movq	%rbp, %rdi
	movl	%eax, %r13d
	call	pthread_mutex_lock
	movb	$1, 64(%rsp)
	testl	%r13d, %r13d
	je	.L316
.L286:
	movq	88(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L287
	call	pn_free.part.0
.L287:
	leaq	32(%rsp), %rdi
	jmp	.L312
	.p2align 4,,10
	.p2align 3
.L281:
	addq	$1, 120(%rbp)
	leaq	8(%rbp), %rdi
	movq	%rbp, %rsi
	call	pthread_cond_wait
	subq	$1, 120(%rbp)
	jmp	.L279
	.p2align 4,,10
	.p2align 3
.L316:
	movq	96(%rsp), %r8
	movq	88(%rsp), %rcx
	leaq	32(%rsp), %r9
	movq	%rbx, %rdi
	movq	80(%rsp), %rdx
	movl	$3, %esi
	call	transition
	jmp	.L286
	.size	worker_loop, .-worker_loop
	.p2align 4
	.globl	runtime_pool_validation_native_create
	.type	runtime_pool_validation_native_create, @function
runtime_pool_validation_native_create:
	endbr64
	pushq	%r14
	pushq	%rbx
	subq	$40, %rsp
	testq	%rsi, %rsi
	je	.L320
	testq	%rdi, %rdi
	je	.L320
	testb	$7, %sil
	jne	.L320
	movq	(%rsi), %rax
	cmpq	$1, %rax
	ja	.L320
	movq	%rdi, %r14
	movq	%rdx, %rdi
	movq	%rsi, (%rsp)
	movq	%rdx, %rbx
	call	pool_validation_native_serial_valid@PLT
	testl	%eax, %eax
	je	.L320
	movq	16(%rbx), %rdx
	movq	(%rsp), %rcx
	leaq	16(%rbx), %rsi
.L322:
	leaq	-1(%rdx), %rax
	cmpq	$-3, %rax
	ja	.L320
	leaq	1(%rdx), %rdi
	movq	%rdx, %rax
	lock cmpxchgq	%rdi, (%rsi)
	movq	%rax, %rdx
	jne	.L322
	movl	$168, %edi
	movq	%rcx, 8(%rsp)
	movq	%rax, (%rsp)
	call	pn_malloc
	movq	%rax, %rbx
	testq	%rax, %rax
	je	.L320
	movq	(%rsp), %rdx
	movq	8(%rsp), %rcx
	xorl	%edi, %edi
	movq	%r14, 88(%rax)
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$526336, %esi
	movq	%rdx, 96(%rax)
	movq	%rdi, %rdx
	movq	%rcx, 16(%rax)
	movq	$512, 104(%rax)
	movl	$0, (%rax)
	movl	$0, 4(%rax)
	movl	$0, 8(%rax)
	movl	$290, %eax
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movl	%eax, 160(%rbx)
	testl	%eax, %eax
	js	.L323
	pxor	%xmm0, %xmm0
	leaq	16(%rsp), %rdx
	xorl	%esi, %esi
	movq	%rbx, %rdi
	movq	%rdx, 8(%rsp)
	movaps	%xmm0, 16(%rsp)
	call	temporary
	movq	8(%rsp), %rdi
	movl	%eax, (%rsp)
	call	runtime_pool_validation_native_event_free@PLT
	movl	(%rsp), %eax
	testl	%eax, %eax
	je	.L317
	xorl	%esi, %esi
	movslq	160(%rbx), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rsi, %rdx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L323:
	movl	(%rbx), %eax
	movq	%rbx, %rdi
	call	pn_free.part.0
	.p2align 4
	.p2align 3
.L320:
	xorl	%ebx, %ebx
.L317:
	addq	$40, %rsp
	movq	%rbx, %rax
	popq	%rbx
	popq	%r14
	ret
	.size	runtime_pool_validation_native_create, .-runtime_pool_validation_native_create
	.p2align 4
	.globl	runtime_pool_validation_native_destroy
	.type	runtime_pool_validation_native_destroy, @function
runtime_pool_validation_native_destroy:
	endbr64
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$24, %rsp
	testq	%rdi, %rdi
	je	.L349
	movq	%rdi, %r12
	movq	%rsp, %rbx
	call	pthread_mutex_lock
	pxor	%xmm0, %xmm0
	movq	%rsp, %rdx
	movq	%r12, %rdi
	movl	$11, %esi
	movaps	%xmm0, (%rsp)
	call	temporary
	movl	%eax, %r14d
	testl	%eax, %eax
	je	.L339
	movq	%rsp, %rdi
	call	runtime_pool_validation_native_event_free@PLT
.L340:
	movq	%r12, %rdi
	call	pthread_mutex_unlock
.L337:
	addq	$24, %rsp
	movl	%r14d, %eax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L339:
	movq	(%rsp), %rax
	cmpq	$0, 16(%rax)
	jne	.L341
	cmpq	$0, 128(%r12)
	je	.L361
.L341:
	movq	%rbx, %rdi
	movl	$16, %r14d
	call	runtime_pool_validation_native_event_free@PLT
	jmp	.L340
.L361:
	cmpq	$0, 136(%r12)
	jne	.L341
	movq	%rsp, %rdi
	call	runtime_pool_validation_native_event_free@PLT
	leaq	8(%r12), %rdi
	movb	$1, 164(%r12)
	lock addl	$1, 8(%r12)
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$202, %eax
	movl	$129, %esi
	movl	$2147483647, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%r12, %rdi
	movl	$202, %ebp
	call	pthread_mutex_unlock
	movq	152(%r12), %rbx
	pxor	%xmm0, %xmm0
	testq	%rbx, %rbx
	je	.L344
	.p2align 4
	.p2align 3
.L343:
	leaq	40(%rbx), %rdi
	jmp	.L346
	.p2align 4,,10
	.p2align 3
.L362:
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	xorl	%esi, %esi
	movq	%rbp, %rax
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L346:
	movslq	(%rdi), %rdx
	testl	%edx, %edx
	jne	.L362
	movq	8(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L347
	movq	24(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	xorl	%edx, %edx
	movl	$11, %eax
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L347:
	movq	-32(%rbx), %rdi
	movq	(%rbx), %r15
	movups	%xmm0, 8(%rbx)
	movups	%xmm0, 24(%rbx)
	testq	%rdi, %rdi
	je	.L348
	movq	-16(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	xorl	%edx, %edx
	movl	$11, %eax
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L348:
	testq	%r15, %r15
	je	.L344
	movq	%r15, %rbx
	jmp	.L343
	.p2align 4,,10
	.p2align 3
.L344:
	xorl	%esi, %esi
	movslq	160(%r12), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rsi, %rdx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movl	(%r12), %eax
	movq	%r12, %rdi
	call	pn_free.part.0
	jmp	.L337
.L349:
	movl	$22, %r14d
	jmp	.L337
	.size	runtime_pool_validation_native_destroy, .-runtime_pool_validation_native_destroy
	.p2align 4
	.globl	runtime_pool_validation_native_submit
	.type	runtime_pool_validation_native_submit, @function
runtime_pool_validation_native_submit:
	endbr64
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$24, %rsp
	testq	%rdi, %rdi
	je	.L383
	testq	%rsi, %rsi
	je	.L383
	testq	%r8, %r8
	je	.L383
	testq	%r9, %r9
	je	.L383
	cmpq	$0, 8(%rsi)
	je	.L383
	cmpq	$0, 16(%rsi)
	je	.L383
	cmpq	$0, 24(%rsi)
	je	.L383
	pxor	%xmm0, %xmm0
	movq	%rdi, %rbx
	movl	$184, %edi
	movq	%rsi, (%rsp)
	movups	%xmm0, (%r9)
	movq	%r9, %r13
	movq	%rcx, %r15
	movq	%rdx, %r14
	movups	%xmm0, (%r8)
	movq	%r8, 8(%rsp)
	call	pn_malloc
	movq	%rax, %r12
	testq	%rax, %rax
	je	.L384
	movq	%rbx, 16(%rax)
	leaq	64(%rax), %rdi
	movl	$4294967295, %edx
	movl	$512, %esi
	movq	$1, 168(%rax)
	call	pc_map_grow
	testq	%rax, %rax
	je	.L365
	movl	%eax, %ebp
	negl	%ebp
	je	.L365
.L366:
	movq	%r12, %rdi
	call	ticket_release
	jmp	.L363
	.p2align 4,,10
	.p2align 3
.L383:
	movl	$22, %ebp
.L363:
	addq	$24, %rsp
	movl	%ebp, %eax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L365:
	leaq	96(%r12), %rdi
	movl	$4294967295, %edx
	movl	$512, %esi
	call	pc_map_grow
	testq	%rax, %rax
	jne	.L411
.L367:
	movq	16(%rbx), %rax
	movq	%r14, 136(%r12)
	movq	%rbx, %rdi
	movq	%r15, 144(%r12)
	movq	%rax, 128(%r12)
	movq	96(%rbx), %rax
	movq	%rax, 152(%r12)
	call	pthread_mutex_lock
	cmpb	$0, 164(%rbx)
	jne	.L385
	movq	%r13, %r9
	xorl	%r8d, %r8d
	xorl	%ecx, %ecx
	xorl	%edx, %edx
	movl	$1, %esi
	movq	%r12, %rdi
	call	transition
	movl	%eax, %ebp
	testl	%eax, %eax
	jne	.L368
	movq	(%rsp), %rax
	movq	8(%rsp), %rcx
	movdqu	(%rax), %xmm0
	movups	%xmm0, 24(%r12)
	movdqu	16(%rax), %xmm0
	movups	%xmm0, 40(%r12)
	movq	32(%rax), %rax
	movq	%rax, 56(%r12)
	movq	0(%r13), %rax
	movq	32(%rax), %rdx
	movq	%rdx, 160(%r12)
	movdqu	152(%r12), %xmm0
	movups	%xmm0, (%rcx)
	testb	$8, 24(%rax)
	je	.L368
	movq	128(%rbx), %rax
	movq	%rax, (%r12)
	movq	%r12, 128(%rbx)
	addq	$1, 168(%r12)
	movb	$1, 176(%r12)
	cmpq	$0, 120(%rbx)
	jne	.L369
	movq	104(%rbx), %rax
	cmpq	%rax, 112(%rbx)
	jnb	.L369
	movl	$56, %edi
	call	pn_malloc
	movq	%rax, %r15
	testq	%rax, %rax
	je	.L370
	pxor	%xmm0, %xmm0
	leaq	40(%rax), %rcx
	movq	%rbx, 48(%rax)
	leaq	8(%rax), %rdi
	movups	%xmm0, 8(%rax)
	leaq	48(%rax), %rdx
	movups	%xmm0, 24(%rax)
	movq	%rcx, %rax
.L371:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L371
	movl	$8388608, %edx
	movl	$8388608, %esi
	movq	%rcx, (%rsp)
	call	pc_map_grow
	movq	(%rsp), %rcx
	testq	%rax, %rax
	movq	%rax, %r14
	jne	.L410
	movq	32(%r15), %rdi
	movq	%r15, %rdx
	addq	16(%r15), %rdi
	leaq	worker_loop(%rip), %rsi
	call	pool_core_raw_clone
	movq	%rax, (%rsp)
	testq	%rax, %rax
	js	.L412
.L374:
	movq	152(%rbx), %rax
	movq	%rax, (%r15)
	addq	$1, 112(%rbx)
	movq	%r15, 152(%rbx)
.L369:
	movq	144(%rbx), %rax
	testq	%rax, %rax
	je	.L376
	movq	%r12, 8(%rax)
.L377:
	leaq	8(%rbx), %rdi
	movq	%r12, 144(%rbx)
	lock addl	$1, 8(%rbx)
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$202, %eax
	movl	$129, %esi
	movl	$1, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L378
	.p2align 4,,10
	.p2align 3
.L411:
	movl	%eax, %ebp
	negl	%ebp
	jne	.L366
	jmp	.L367
	.p2align 4,,10
	.p2align 3
.L385:
	movl	$108, %ebp
.L368:
	movq	%r12, %rdi
	call	ticket_release
.L378:
	movq	%rbx, %rdi
	call	pthread_mutex_unlock
	jmp	.L363
	.p2align 4,,10
	.p2align 3
.L384:
	movl	$12, %ebp
	jmp	.L363
.L412:
	movq	8(%r15), %rdi
	testq	%rdi, %rdi
	je	.L375
	movq	24(%r15), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	%r14, %rdx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L375:
	pxor	%xmm0, %xmm0
	movl	(%rsp), %eax
	movups	%xmm0, 8(%r15)
	movups	%xmm0, 24(%r15)
.L410:
	negl	%eax
	testl	%eax, %eax
	je	.L374
	movq	%r15, %rdi
	call	pn_free.part.0
.L370:
	movq	%r13, %rdi
	call	runtime_pool_validation_native_event_free@PLT
	movq	%r12, %rdi
	movq	%r13, %r9
	movl	$2, %edx
	movl	$47, %r8d
	leaq	error.3(%rip), %rcx
	movl	$13, %esi
	call	transition
	movq	%r12, %rdi
	movl	%eax, %ebp
	call	ticket_release
	jmp	.L378
.L376:
	movq	%r12, 136(%rbx)
	jmp	.L377
	.size	runtime_pool_validation_native_submit, .-runtime_pool_validation_native_submit
	.p2align 4
	.globl	runtime_pool_validation_native_poll
	.type	runtime_pool_validation_native_poll, @function
runtime_pool_validation_native_poll:
	endbr64
	movq	%rcx, %r8
	movl	$5, %ecx
	jmp	ticket_operation
	.size	runtime_pool_validation_native_poll, .-runtime_pool_validation_native_poll
	.p2align 4
	.globl	runtime_pool_validation_native_drop
	.type	runtime_pool_validation_native_drop, @function
runtime_pool_validation_native_drop:
	endbr64
	movq	%rcx, %r8
	movl	$4, %ecx
	jmp	ticket_operation
	.size	runtime_pool_validation_native_drop, .-runtime_pool_validation_native_drop
	.p2align 4
	.globl	runtime_pool_validation_native_check_current
	.type	runtime_pool_validation_native_check_current, @function
runtime_pool_validation_native_check_current:
	endbr64
	movq	%rcx, %r8
	movl	$18, %ecx
	jmp	ticket_operation
	.size	runtime_pool_validation_native_check_current, .-runtime_pool_validation_native_check_current
	.p2align 4
	.globl	runtime_pool_validation_native_wait
	.type	runtime_pool_validation_native_wait, @function
runtime_pool_validation_native_wait:
	endbr64
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$24, %rsp
	testq	%rdi, %rdi
	je	.L426
	testq	%rcx, %rcx
	je	.L426
	pxor	%xmm0, %xmm0
	movq	%rcx, %r13
	movq	%rdx, %r15
	movq	%rsi, %r14
	movups	%xmm0, (%rcx)
	movq	%rdi, %r12
	call	pthread_mutex_lock
	.p2align 4
	.p2align 3
.L418:
	movq	%r14, %rsi
	movq	%r15, %rdx
	movq	%r12, %rdi
	call	lookup
	movq	%rax, %rbx
	testq	%rax, %rax
	je	.L427
	addq	$1, 168(%rax)
	xorl	%r8d, %r8d
	xorl	%ecx, %ecx
	xorl	%edx, %edx
	movq	%r13, %r9
	movl	$5, %esi
	movq	%rax, %rdi
	call	transition
	subq	$1, 168(%rbx)
	movl	%eax, %ebp
	jne	.L420
	movq	56(%rbx), %rax
	testq	%rax, %rax
	je	.L421
	movq	24(%rbx), %rdi
	call	*%rax
.L421:
	movq	64(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L422
	movq	80(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L422:
	movq	96(%rbx), %rdi
	pxor	%xmm0, %xmm0
	movups	%xmm0, 64(%rbx)
	movups	%xmm0, 80(%rbx)
	testq	%rdi, %rdi
	je	.L423
	movq	112(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-core-verification-20261206-recovery-2c241863-v1/core-images-v1/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L423:
	pxor	%xmm0, %xmm0
	movq	%rbx, %rdi
	movups	%xmm0, 96(%rbx)
	movups	%xmm0, 112(%rbx)
	call	pn_free.part.0
.L420:
	testl	%ebp, %ebp
	jne	.L419
	movq	0(%r13), %rax
	cmpq	$2, 16(%rax)
	jne	.L419
	movq	80(%rax), %rbp
	movq	%r13, %rdi
	movq	72(%rax), %rbx
	call	runtime_pool_validation_native_event_free@PLT
	testq	%rbp, %rbp
	jne	.L424
	movq	%rbx, %rdx
	leaq	4(%r12), %rdi
	movq	%r12, %rsi
	movabsq	$19342813113834067, %rax
	shrq	$9, %rdx
	mulq	%rdx
	shrq	$11, %rdx
	movq	%rdx, (%rsp)
	imulq	$1000000000, %rdx, %rdx
	subq	%rdx, %rbx
	movq	%rsp, %rdx
	movq	%rbx, 8(%rsp)
	call	pthread_cond_timedwait
	jmp	.L418
	.p2align 4,,10
	.p2align 3
.L424:
	leaq	4(%r12), %rdi
	movq	%r12, %rsi
	call	pthread_cond_wait
	jmp	.L418
.L427:
	movl	$2, %ebp
.L419:
	movq	%r12, %rdi
	call	pthread_mutex_unlock
.L416:
	addq	$24, %rsp
	movl	%ebp, %eax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
.L426:
	movl	$22, %ebp
	jmp	.L416
	.size	runtime_pool_validation_native_wait, .-runtime_pool_validation_native_wait
	.p2align 4
	.globl	runtime_pool_validation_native_finish
	.type	runtime_pool_validation_native_finish, @function
runtime_pool_validation_native_finish:
	endbr64
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$72, %rsp
	testq	%rdi, %rdi
	je	.L453
	testq	%rcx, %rcx
	je	.L453
	pxor	%xmm0, %xmm0
	movq	%rdx, %r12
	movq	%rsi, %r13
	movq	%rdi, %rbp
	movups	%xmm0, (%rcx)
	movq	%rcx, %rbx
	call	pthread_mutex_lock
	movq	%r12, %rdx
	movq	%r13, %rsi
	movq	%rbp, %rdi
	call	lookup
	movq	%rax, %r12
	testq	%rax, %rax
	je	.L467
	addq	$1, 168(%rax)
	xorl	%edx, %edx
	xorl	%r8d, %r8d
	xorl	%ecx, %ecx
	movq	%rax, %rdi
	movq	%rbx, %r9
	movl	$14, %esi
	call	transition
	movl	$15, %edx
	movq	%rbp, %rdi
	movq	%r12, 16(%rsp)
	movl	%eax, %r15d
	movl	%eax, 12(%rsp)
	movq	%rdx, 24(%rsp)
	call	pthread_mutex_unlock
	testl	%r15d, %r15d
	jne	.L443
	leaq	32(%rsp), %r13
	leaq	40(%rsp), %r14
	.p2align 4
	.p2align 3
.L452:
	movq	(%rbx), %rax
	leaq	16(%rax), %rdx
	movq	%r13, %rax
	.p2align 5
	.p2align 4
	.p2align 3
.L444:
	movzbl	(%rdx), %ecx
	addq	$1, %rax
	addq	$1, %rdx
	movb	%cl, -1(%rax)
	cmpq	%r14, %rax
	jne	.L444
	movq	32(%rsp), %r15
	leaq	-4(%r15), %rax
	cmpq	$2, %rax
	ja	.L443
	movq	%rbx, %rdi
	call	runtime_pool_validation_native_event_free@PLT
	pxor	%xmm1, %xmm1
	movq	$0, 48(%rsp)
	movaps	%xmm1, 32(%rsp)
	cmpq	$4, %r15
	je	.L468
	cmpq	$5, %r15
	je	.L469
	movq	$17, 24(%rsp)
	movq	%rbp, %rdi
	call	pthread_mutex_lock
.L449:
	movq	24(%rsp), %rsi
	movq	48(%rsp), %r8
	movq	%rbx, %r9
	movq	%r12, %rdi
	movq	40(%rsp), %rcx
	movq	32(%rsp), %rdx
	call	transition
	movq	%rbp, %rdi
	movl	%eax, %r15d
	call	pthread_mutex_unlock
	movq	40(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L451
	call	pn_free.part.0
.L451:
	testl	%r15d, %r15d
	je	.L452
	movl	%r15d, 12(%rsp)
	jmp	.L443
	.p2align 4,,10
	.p2align 3
.L468:
	movq	40(%r12), %rsi
	movq	%r13, %rdx
	movq	%r12, %rdi
	movq	$15, 24(%rsp)
	call	child_call
	movl	%eax, %r15d
.L447:
	movq	%rbp, %rdi
	call	pthread_mutex_lock
	testl	%r15d, %r15d
	je	.L449
	movq	%rbp, %rdi
	call	pthread_mutex_unlock
	movq	40(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L450
	call	pn_free.part.0
.L450:
	movl	$12, 12(%rsp)
.L443:
	movq	%rbp, %rdi
	call	pthread_mutex_lock
	movq	%r12, %rdi
	call	ticket_release
	movq	%rbp, %rdi
	call	pthread_mutex_unlock
.L441:
	movl	12(%rsp), %eax
	addq	$72, %rsp
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L469:
	movq	48(%r12), %rsi
	movq	%r13, %rdx
	movq	%r12, %rdi
	movq	$16, 24(%rsp)
	call	child_call
	movl	%eax, %r15d
	jmp	.L447
.L453:
	movl	$22, 12(%rsp)
	jmp	.L441
.L467:
	call	pthread_mutex_unlock
	movl	$2, 12(%rsp)
	jmp	.L441
	.size	runtime_pool_validation_native_finish, .-runtime_pool_validation_native_finish
	.p2align 4
	.globl	runtime_pool_validation_native_freeze
	.type	runtime_pool_validation_native_freeze, @function
runtime_pool_validation_native_freeze:
	endbr64
	pushq	%rbp
	pushq	%rbx
	subq	$8, %rsp
	testq	%rdi, %rdi
	je	.L472
	testq	%rsi, %rsi
	je	.L472
	pxor	%xmm0, %xmm0
	movq	%rsi, %rbp
	movq	%rdi, %rbx
	movups	%xmm0, (%rsi)
	call	pthread_mutex_lock
	movq	%rbp, %rdx
	movq	%rbx, %rdi
	movl	$10, %esi
	call	temporary
	movq	%rbx, %rdi
	movl	%eax, %ebp
	call	pthread_mutex_unlock
	addq	$8, %rsp
	movl	%ebp, %eax
	popq	%rbx
	popq	%rbp
	ret
	.p2align 4,,10
	.p2align 3
.L472:
	movl	$22, %ebp
	addq	$8, %rsp
	movl	%ebp, %eax
	popq	%rbx
	popq	%rbp
	ret
	.size	runtime_pool_validation_native_freeze, .-runtime_pool_validation_native_freeze
	.p2align 4
	.globl	runtime_pool_validation_native_snapshot
	.type	runtime_pool_validation_native_snapshot, @function
runtime_pool_validation_native_snapshot:
	endbr64
	pushq	%rbp
	pushq	%rbx
	subq	$8, %rsp
	testq	%rdi, %rdi
	je	.L476
	testq	%rsi, %rsi
	je	.L476
	pxor	%xmm0, %xmm0
	movq	%rsi, %rbp
	movq	%rdi, %rbx
	movups	%xmm0, (%rsi)
	call	pthread_mutex_lock
	movq	%rbp, %rdx
	movq	%rbx, %rdi
	movl	$12, %esi
	call	temporary
	movq	%rbx, %rdi
	movl	%eax, %ebp
	call	pthread_mutex_unlock
	addq	$8, %rsp
	movl	%ebp, %eax
	popq	%rbx
	popq	%rbp
	ret
	.p2align 4,,10
	.p2align 3
.L476:
	movl	$22, %ebp
	addq	$8, %rsp
	movl	%ebp, %eax
	popq	%rbx
	popq	%rbp
	ret
	.size	runtime_pool_validation_native_snapshot, .-runtime_pool_validation_native_snapshot
	.p2align 4
	.globl	runtime_pool_validation_native_drain
	.type	runtime_pool_validation_native_drain, @function
runtime_pool_validation_native_drain:
	endbr64
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$8, %rsp
	testq	%rdi, %rdi
	je	.L482
	testq	%rsi, %rsi
	je	.L482
	pxor	%xmm0, %xmm0
	movq	%rsi, %rbp
	movq	%rdi, %r12
	movups	%xmm0, (%rsi)
	call	pthread_mutex_lock
	jmp	.L481
	.p2align 4,,10
	.p2align 3
.L484:
	movq	0(%rbp), %rax
	cmpq	$2, 16(%rax)
	jne	.L480
	movq	%rbp, %rdi
	call	runtime_pool_validation_native_event_free@PLT
	movq	%r12, %rsi
	leaq	4(%r12), %rdi
	call	pthread_cond_wait
.L481:
	movq	%rbp, %rdx
	movl	$11, %esi
	movq	%r12, %rdi
	call	temporary
	movl	%eax, %ebx
	testl	%eax, %eax
	je	.L484
.L480:
	movq	%r12, %rdi
	call	pthread_mutex_unlock
	addq	$8, %rsp
	movl	%ebx, %eax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	ret
.L482:
	addq	$8, %rsp
	movl	$22, %ebx
	movl	%ebx, %eax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	ret
	.size	runtime_pool_validation_native_drain, .-runtime_pool_validation_native_drain
	.p2align 4
	.globl	runtime_pool_validation_native_wake_descriptor
	.type	runtime_pool_validation_native_wake_descriptor, @function
runtime_pool_validation_native_wake_descriptor:
	endbr64
	testq	%rdi, %rdi
	je	.L487
	movl	160(%rdi), %eax
	ret
.L487:
	movl	$-1, %eax
	ret
	.size	runtime_pool_validation_native_wake_descriptor, .-runtime_pool_validation_native_wake_descriptor
	.section	.rodata
	.align 32
	.type	text.1, @object
	.size	text.1, 60
text.1:
	.string	"native validation executor returned an invalid child result"
	.align 32
	.type	error.3, @object
	.size	error.3, 48
error.3:
	.string	"blocking validation worker could not be created"
	.hidden	pool_core_raw_clone
	.section	.note.GNU-stack,"",@progbits
	.section	.note.gnu.property,"a"
	.align 8
	.long	1f - 0f
	.long	4f - 1f
	.long	5
0:
	.string	"GNU"
1:
	.align 8
	.long	0xc0000002
	.long	3f - 2f
2:
	.long	0x3
3:
	.align 8
4:
