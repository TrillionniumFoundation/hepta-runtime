	.file	"pool_command_spawn_native_bridge.c"
	.text
#APP
	.text
.hidden pool_command_spawn_sigreturn
.type pool_command_spawn_sigreturn,@function
pool_command_spawn_sigreturn:
mov $15,%rax
syscall
ud2
.size pool_command_spawn_sigreturn,.-pool_command_spawn_sigreturn

#NO_APP
	.p2align 4
	.type	cs_valid, @function
cs_valid:
	xorl	%eax, %eax
	testq	%rdi, %rdi
	je	.L1
	cmpq	(%rdi), %rdi
	je	.L11
.L1:
	ret
	.p2align 4,,10
	.p2align 3
.L11:
	movabsq	$3553426242962211656, %rdx
	cmpq	%rdx, 8(%rdi)
	jne	.L1
	cmpq	%rdi, 24(%rdi)
	jne	.L1
	cmpq	$0, 176(%rdi)
	je	.L1
	cmpq	$0, 192(%rdi)
	je	.L1
	movq	200(%rdi), %rax
	subq	$1, %rax
	cmpq	$1, %rax
	setbe	%al
	movzbl	%al, %eax
	ret
	.size	cs_valid, .-cs_valid
	.p2align 4
	.type	cs_exit, @function
cs_exit:
	xorl	%esi, %esi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$231, %eax
	movq	%rsi, %rdx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
	.p2align 4
	.p2align 3
#NO_APP
.L13:
#APP
# 122 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_command_spawn_native_bridge.c" 1
	ud2
# 0 "" 2
#NO_APP
	jmp	.L13
	.size	cs_exit, .-cs_exit
	.p2align 4
	.type	cs_map_grow, @function
cs_map_grow:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	cmpq	%rsi, 24(%rdi)
	jnb	.L22
	movq	$-12288, %rax
	movq	%rsi, %r12
	cmpq	%rax, %rdx
	cmova	%rax, %rdx
	cmpq	%rsi, %rdx
	jb	.L22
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
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %r13
	movq	%rax, %r14
	cmpq	$-4096, %rax
	ja	.L14
	leaq	4096(%rax), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	movq	%rbp, %rsi
	movl	$10, %eax
	movl	$3, %edx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, -8(%rsp)
	testq	%rax, %rax
	jne	.L36
	movq	8(%rbx), %rcx
	subq	%r12, %rbp
	leaq	4096(%r13,%rbp), %rbp
	testq	%rcx, %rcx
	je	.L17
	movq	24(%rbx), %rsi
	testq	%rsi, %rsi
	je	.L17
	xorl	%eax, %eax
	.p2align 5
	.p2align 4
	.p2align 3
.L18:
	movzbl	(%rcx,%rax), %edx
	movb	%dl, 0(%rbp,%rax)
	addq	$1, %rax
	cmpq	%rax, %rsi
	jne	.L18
.L17:
	movq	(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L19
	movq	16(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L19:
	movq	%rbx, %rax
	leaq	32(%rbx), %rdx
	.p2align 4
	.p2align 4
	.p2align 3
.L20:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L20
	movq	%r13, (%rbx)
	xorl	%r14d, %r14d
	movq	%rbp, 8(%rbx)
	movq	%r15, 16(%rbx)
	movq	%r12, 24(%rbx)
.L14:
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
.L36:
	movl	$11, %eax
	movq	%r13, %rdi
	movq	%r15, %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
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
.L22:
	movq	$-22, %r14
	jmp	.L14
	.size	cs_map_grow, .-cs_map_grow
	.p2align 4
	.globl	runtime_pool_command_spawn_new_native
	.type	runtime_pool_command_spawn_new_native, @function
runtime_pool_command_spawn_new_native:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$136, %rsp
	cmpq	$0, 200(%rsp)
	je	.L40
	movq	200(%rsp), %rax
	movq	%rsi, %r13
	movq	$0, (%rax)
	leaq	-1(%rsi), %rax
	cmpq	$1, %rax
	ja	.L40
	movq	%rdi, %r12
	testq	%rdi, %rdi
	je	.L40
	movq	%rdx, %r14
	leaq	-1(%r8), %rax
	movq	%r8, %rbp
	movabsq	$576460752303423482, %rdx
	cmpq	%rax, %rdx
	jb	.L40
	movq	%rcx, %rax
	movq	%rcx, %rbx
	shrq	$3, %rax
	cmpq	%r8, %rax
	jb	.L40
	testq	%r14, %r14
	je	.L40
	cmpq	$0, 192(%rsp)
	movq	%r9, %r15
	setne	%dl
	testq	%r9, %r9
	sete	%al
	testb	%al, %dl
	jne	.L40
	movabsq	$9223372036854775743, %rax
	cmpq	%rcx, %rax
	jb	.L40
	subq	%rcx, %rax
	cmpq	192(%rsp), %rax
	jb	.L40
	xorl	%edi, %edi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$39, %eax
	movq	%rdi, %rsi
	movq	%rdi, %rdx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, 8(%rsp)
	subq	$1, %rax
	cmpq	$2147483646, %rax
	ja	.L40
	pxor	%xmm0, %xmm0
	leaq	64(%rsp), %rdi
	movl	$344, %edx
	movl	$344, %esi
	movq	%r15, 48(%rsp)
	movq	%rbp, %r15
	movq	$0, 88(%rsp)
	movq	$0, 64(%rsp)
	movq	$0, 72(%rsp)
	movq	$0, 80(%rsp)
	movaps	%xmm0, 96(%rsp)
	movaps	%xmm0, 112(%rsp)
	call	cs_map_grow
	testq	%rax, %rax
	jne	.L56
	movq	64(%rsp), %rax
	movq	72(%rsp), %rbp
	movdqa	64(%rsp), %xmm0
	movq	%rax, 16(%rsp)
	movq	80(%rsp), %rax
	movups	%xmm0, 16(%rbp)
	movdqa	80(%rsp), %xmm0
	movq	%rax, 56(%rsp)
	movabsq	$3553426242962211656, %rax
	movq	%rax, 8(%rbp)
	movq	192(%rsp), %rax
	movq	%rbp, 0(%rbp)
	movq	%r12, 176(%rbp)
	leaq	64(%rax,%rbx), %rsi
	leaq	48(%rbp), %rax
	movq	%r13, 200(%rbp)
	movq	%rsi, %rdx
	movq	%rax, %rdi
	movq	%r15, 192(%rbp)
	movups	%xmm0, 32(%rbp)
	movq	%rax, 32(%rsp)
	call	cs_map_grow
	testq	%rax, %rax
	leaq	112(%rbp), %rax
	movq	%rax, 24(%rsp)
	jne	.L108
	movl	$128, %edx
	movl	$128, %esi
	movq	%rax, %rdi
	call	cs_map_grow
	testq	%rax, %rax
	jne	.L108
	leaq	4(%r15), %rsi
	leaq	144(%rbp), %r12
	salq	$4, %rsi
	movq	%r12, %rdi
	movq	%rsi, %rdx
	call	cs_map_grow
	testq	%rax, %rax
	leaq	96(%rsp), %rax
	movq	%rax, 40(%rsp)
	jne	.L42
	movl	$96, %edx
	movl	$96, %esi
	movq	%rax, %rdi
	call	cs_map_grow
	testq	%rax, %rax
	jne	.L42
	movq	104(%rsp), %rax
	movdqa	96(%rsp), %xmm0
	movabsq	$3553989192915632968, %rcx
	movq	%rax, 184(%rbp)
	movups	%xmm0, 16(%rax)
	movdqa	112(%rsp), %xmm0
	movq	%rcx, 8(%rax)
	movq	56(%rbp), %rcx
	movq	%rax, (%rax)
	movups	%xmm0, 32(%rax)
	movabsq	$3544386032587984968, %rax
	movq	%rax, (%rcx)
	movq	192(%rsp), %rax
	movq	%r13, 8(%rcx)
	movq	%rax, 32(%rcx)
	movq	8(%rsp), %rax
	movq	%r15, 16(%rcx)
	movq	%rbx, 24(%rcx)
	movq	%rax, 40(%rcx)
	xorl	%eax, %eax
	.p2align 5
	.p2align 4
	.p2align 3
.L43:
	movzbl	(%r14,%rax), %edx
	movb	%dl, 64(%rcx,%rax)
	addq	$1, %rax
	cmpq	%rbx, %rax
	jb	.L43
	movq	48(%rsp), %rsi
	xorl	%eax, %eax
	addq	%rbx, %rcx
	cmpq	$0, 192(%rsp)
	je	.L46
	.p2align 5
	.p2align 4
	.p2align 3
.L44:
	movzbl	(%rsi,%rax), %edx
	movb	%dl, 64(%rcx,%rax)
	addq	$1, %rax
	cmpq	%rax, 192(%rsp)
	jne	.L44
.L46:
	movq	64(%rbp), %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	leaq	-8192(%rax), %rsi
	movq	48(%rbp), %rax
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L42
	movq	200(%rsp), %rax
	movq	%rbp, (%rax)
	xorl	%eax, %eax
	jmp	.L37
	.p2align 4,,10
	.p2align 3
.L40:
	movl	$4294967295, %eax
.L37:
	addq	$136, %rsp
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L108:
	leaq	96(%rsp), %rax
	leaq	144(%rbp), %r12
	movq	%rax, 40(%rsp)
.L42:
	movq	48(%rbp), %rdi
	testq	%rdi, %rdi
	je	.L47
	movq	64(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L47:
	movq	32(%rsp), %rax
	leaq	80(%rbp), %rdx
	.p2align 4
	.p2align 4
	.p2align 3
.L48:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L48
	movq	112(%rbp), %rdi
	testq	%rdi, %rdi
	je	.L49
	movq	128(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L49:
	movq	24(%rsp), %rax
	movq	%r12, %rdx
	movq	%r12, %rbx
	subq	%rax, %rdx
	andl	$1, %edx
	je	.L50
	movb	$0, (%rax)
	leaq	113(%rbp), %rax
	cmpq	%rax, %r12
	je	.L103
	.p2align 4
	.p2align 4
	.p2align 3
.L50:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rax, %r12
	jne	.L50
.L103:
	movq	144(%rbp), %rdi
	testq	%rdi, %rdi
	je	.L51
	movq	160(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L51:
	addq	$176, %rbp
	movq	%rbp, %rax
	subq	%r12, %rax
	testb	$1, %al
	je	.L52
	leaq	1(%r12), %rbx
	movb	$0, (%r12)
	cmpq	%rbx, %rbp
	je	.L102
	.p2align 4
	.p2align 4
	.p2align 3
.L52:
	movb	$0, (%rbx)
	addq	$2, %rbx
	movb	$0, -1(%rbx)
	cmpq	%rbx, %rbp
	jne	.L52
.L102:
	movq	96(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L53
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	112(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L53:
	movq	40(%rsp), %rax
.L54:
	movb	$0, (%rax)
	leaq	128(%rsp), %rcx
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rcx, %rax
	jne	.L54
	movq	16(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L56
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
	movq	56(%rsp), %rsi
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L56:
	movl	$4294967292, %eax
	jmp	.L37
	.size	runtime_pool_command_spawn_new_native, .-runtime_pool_command_spawn_new_native
	.p2align 4
	.globl	runtime_pool_command_spawn_run_native
	.type	runtime_pool_command_spawn_run_native, @function
runtime_pool_command_spawn_run_native:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	movq	%rdi, %rbx
	subq	$248, %rsp
	call	cs_valid
	testl	%eax, %eax
	je	.L216
	leaq	336(%rdi), %rdx
	xorl	%eax, %eax
	movl	$1, %ecx
	lock cmpxchgl	%ecx, (%rdx)
	jne	.L217
	cmpq	$0, 304(%rdi)
	jne	.L113
	cmpq	$0, 320(%rdi)
	jne	.L113
	cmpq	$0, 296(%rdi)
	jne	.L311
	movabsq	$3544386062652756040, %r14
	movl	$4294967248, %r13d
	.p2align 4
	.p2align 3
.L114:
	movq	136(%rbx), %rcx
	movq	120(%rbx), %rdx
	movq	72(%rbx), %rsi
	movq	56(%rbx), %rdi
	movq	104(%rbx), %r9
	movq	88(%rbx), %r8
	call	*176(%rbx)
	cmpq	%r13, %rax
	je	.L383
	movl	$4294967280, %edx
	cmpq	%rdx, %rax
	jne	.L120
	movq	$1, 312(%rbx)
	movq	104(%rbx), %rax
	cmpq	$2047, %rax
	jbe	.L123
	movq	88(%rbx), %rdx
	leaq	112(%rsp), %r15
	movq	%r15, %rcx
	leaq	256(%rdx), %r8
	movq	%r8, %rsi
	.p2align 5
	.p2align 4
	.p2align 3
.L122:
	movzbl	(%rsi), %edi
	addq	$1, %rcx
	addq	$1, %rsi
	movb	%dil, -1(%rcx)
	leaq	240(%rsp), %rdi
	cmpq	%rdi, %rcx
	jne	.L122
	cmpq	%r14, 112(%rsp)
	jne	.L123
	cmpq	$0, 120(%rsp)
	je	.L123
	movq	128(%rsp), %r9
	leaq	-1(%r9), %rcx
	cmpq	$15, %rcx
	ja	.L123
	leaq	88(%r15), %rsi
	movq	%r15, %rcx
	.p2align 5
	.p2align 4
	.p2align 3
.L126:
	movq	40(%rcx), %rbp
	testq	%rbp, %rbp
	jne	.L123
	addq	$8, %rcx
	cmpq	%rcx, %rsi
	jne	.L126
	movzwl	144(%rsp), %ecx
	movq	$-1, 56(%rsp)
	movl	$0, 52(%rsp)
	movq	136(%rsp), %rdi
	movq	$0, 64(%rsp)
	movq	144(%rsp), %r12
	rolw	$8, %cx
	movq	$0, 72(%rsp)
	cmpq	$1, %r9
	je	.L384
	cmpq	$2, %r9
	je	.L385
	cmpq	$3, %r9
	je	.L386
	cmpq	$4, %r9
	je	.L387
	cmpq	$5, %r9
	je	.L388
	movq	288(%rbx), %r11
	movq	%r11, %rsi
	cmpq	$6, %r9
	je	.L389
	cmpq	$7, %r9
	je	.L390
	cmpq	$8, %r9
	je	.L391
	cmpq	$9, %r9
	je	.L392
	cmpq	$10, %r9
	je	.L393
	cmpq	$11, %r9
	je	.L394
	cmpq	$12, %r9
	je	.L395
	cmpq	$13, %r9
	je	.L396
	cmpq	$14, %r9
	je	.L397
	cmpq	$15, %r9
	je	.L398
	testq	%r11, %r11
	je	.L137
	leaq	-768(%rdi), %rax
	cmpq	$77, %rax
	ja	.L134
	movl	$846, %eax
	subq	%rdi, %rax
	cmpq	%rax, %r12
	jne	.L134
	leaq	(%rdx,%rdi), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %eax
	movl	$2, %edi
	movq	%r12, %rdx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rcx
.L373:
	movq	88(%rbx), %rdx
	leaq	256(%rdx), %r8
	.p2align 5
	.p2align 4
	.p2align 3
.L192:
	movzbl	(%r15), %eax
	cmpb	%al, (%r8)
	jne	.L123
	addq	$1, %r15
	leaq	240(%rsp), %rax
	addq	$1, %r8
	cmpq	%rax, %r15
	jne	.L192
	leaq	640(%rdx), %rax
	addq	$656, %rdx
	.p2align 4
	.p2align 4
	.p2align 3
.L194:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rax, %rdx
	jne	.L194
	testq	%rbp, %rbp
	je	.L197
	movq	88(%rbx), %rax
	leaq	64(%rsp), %rdx
	addq	$640, %rax
	leaq	0(%rbp,%rax), %rdi
	.p2align 5
	.p2align 4
	.p2align 3
.L196:
	movzbl	(%rdx), %esi
	addq	$1, %rax
	addq	$1, %rdx
	movb	%sil, -1(%rax)
	cmpq	%rax, %rdi
	jne	.L196
.L197:
	movabsq	$3544385963868508232, %rdx
	movq	88(%rbx), %rax
	movq	%rdx, 256(%rax)
	movq	88(%rbx), %rax
	movq	%rcx, 336(%rax)
	movq	88(%rbx), %rax
	movq	%rbp, 344(%rax)
	jmp	.L114
	.p2align 4,,10
	.p2align 3
.L113:
	movq	288(%rbx), %rsi
	movl	$4294967295, %ebp
.L112:
	testq	%rsi, %rsi
	jne	.L213
.L212:
	movl	$0, 336(%rbx)
.L109:
	addq	$248, %rsp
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
.L216:
	movl	$4294967295, %ebp
	jmp	.L109
.L311:
	movq	288(%rdi), %rsi
	movl	$128, %ebp
	jmp	.L112
	.p2align 4,,10
	.p2align 3
.L123:
	movq	288(%rbx), %rsi
.L379:
	movl	$4294967295, %ebp
.L117:
	cmpq	$0, 296(%rbx)
	jne	.L112
.L214:
	movq	$1, 304(%rbx)
	jmp	.L112
	.p2align 4,,10
	.p2align 3
.L383:
	cmpq	$0, 312(%rbx)
	jne	.L123
	movabsq	$3616443635283937096, %rdx
	movq	120(%rbx), %rax
	cmpq	%rdx, (%rax)
	jne	.L123
	cmpq	$1, 8(%rax)
	jne	.L123
	cmpq	$0, 24(%rax)
	jne	.L123
	movq	16(%rax), %rsi
	cmpq	%rsi, 104(%rbx)
	jnb	.L123
	testq	%rsi, %rsi
	js	.L123
	movabsq	$9223372036854775807, %rdx
	leaq	80(%rbx), %rdi
	call	cs_map_grow
	testq	%rax, %rax
	je	.L114
.L380:
	movq	288(%rbx), %rsi
	movl	$4294967292, %ebp
	jmp	.L117
.L384:
	movq	288(%rbx), %rsi
	testq	%rsi, %rsi
	jne	.L379
	movq	%rdi, %rax
	andq	$-3, %rax
	cmpq	$1, %rax
	jne	.L379
	xorl	%eax, %eax
	cmpq	$1, %rdi
	setne	%al
	cmpq	%r12, %rax
	jne	.L379
	leaq	26(%rdi), %rax
	movq	(%rbx,%rax,8), %rbp
	movq	%rax, (%rsp)
	testq	%rbp, %rbp
	jne	.L379
	movl	$108, %r9d
	leaq	524288(%r12), %rdx
	leaq	80(%rsp), %rsi
	xorl	%r8d, %r8d
	movabsq	$7815273878500238383, %rax
	movw	%r9w, 88(%rsp)
	movl	$438, %r10d
	xorl	%r9d, %r9d
	movq	%rax, 80(%rsp)
	movq	$-100, %rdi
	movl	$257, %eax
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rcx
	testq	%rax, %rax
	js	.L373
	cmpq	$2147483647, %rax
	ja	.L123
	movq	(%rsp), %rdx
	leaq	1(%rax), %rax
	movq	%rax, (%rbx,%rdx,8)
	jmp	.L373
.L385:
	movq	288(%rbx), %r11
	movq	%r11, %rax
	testq	%r11, %r11
	jne	.L134
	testq	$-3, %rdi
	je	.L135
	cmpq	$4, %rdi
	jne	.L137
.L136:
	cmpq	%rax, %r12
	jne	.L137
	leaq	(%rbx,%rdi,8), %rax
	movq	%rax, (%rsp)
	cmpq	$0, 208(%rax)
	jne	.L137
	movq	216(%rax), %rbp
	testq	%rbp, %rbp
	jne	.L137
	leaq	56(%rsp), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$293, %eax
	movl	$524288, %esi
	movq	%rbp, %rdx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rcx
	testq	%rax, %rax
	jne	.L373
	movslq	56(%rsp), %rax
	testl	%eax, %eax
	js	.L123
	movslq	60(%rsp), %rdx
	testl	%edx, %edx
	js	.L123
	cmpl	%edx, %eax
	je	.L123
	addq	$1, %rax
	addq	$1, %rdx
	testq	%r12, %r12
	movq	%rax, %rsi
	cmove	%rdx, %rax
	cmove	%rsi, %rdx
	movq	(%rsp), %rsi
	movq	%rdx, 208(%rsi)
	movq	%rax, 216(%rsi)
.L374:
	movq	%rdx, 64(%rsp)
	movq	88(%rbx), %rdx
	movl	$16, %ebp
	movq	%rax, 72(%rsp)
	leaq	256(%rdx), %r8
	jmp	.L192
.L387:
	movq	288(%rbx), %rsi
	orq	%r12, %rdi
	orq	%rsi, %rdi
	movq	%rsi, %r11
	jne	.L379
	movq	272(%rbx), %rbp
	testq	%rbp, %rbp
	jne	.L137
	cmpq	$0, 256(%rbx)
	je	.L137
	cmpq	$0, 264(%rbx)
	je	.L137
	cmpq	$0, 328(%rbx)
	jne	.L152
	movq	72(%rdx), %r10
	movq	%r10, 8(%rsp)
	cmpq	192(%rbx), %r10
	jne	.L137
	movq	64(%rdx), %r12
	cmpq	%r12, %rax
	jb	.L137
	leaq	1(%r10), %rsi
	movq	%rsi, (%rsp)
	leaq	0(,%rsi,8), %rcx
	movq	%rax, %rsi
	subq	%r12, %rsi
	cmpq	%rcx, %rsi
	jb	.L137
	movq	88(%rdx), %r8
	movq	%r8, 16(%rsp)
	cmpq	%r8, %rax
	jb	.L137
	movq	%rax, %rdi
	leaq	8(%rcx), %rsi
	movq	80(%rdx), %r9
	subq	%r8, %rdi
	cmpq	%rsi, %rdi
	jb	.L137
	cmpq	%r9, %rax
	jnb	.L399
.L137:
	cmpq	$0, 296(%rbx)
	je	.L381
.L215:
	movl	$4294967295, %ebp
	jmp	.L212
	.p2align 4,,10
	.p2align 3
.L134:
	cmpq	$0, 296(%rbx)
	jne	.L213
.L381:
	movq	%r11, %rsi
	movl	$4294967295, %ebp
	jmp	.L214
.L386:
	movq	288(%rbx), %rsi
	orq	%r12, %rdi
	orq	%rsi, %rdi
	movq	%rsi, %r11
	jne	.L379
	cmpq	$0, 256(%rbx)
	jne	.L137
	movq	264(%rbx), %rbp
	testq	%rbp, %rbp
	jne	.L137
	leaq	56(%rsp), %r10
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$53, %eax
	movl	$1, %edi
	movl	$524293, %esi
	movq	%rbp, %rdx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rcx
	testq	%rax, %rax
	jne	.L373
	movslq	56(%rsp), %rdx
	testl	%edx, %edx
	js	.L123
	movslq	60(%rsp), %rax
	testl	%eax, %eax
	js	.L123
	cmpl	%eax, %edx
	je	.L123
	addq	$1, %rdx
	addq	$1, %rax
	movq	%rdx, 256(%rbx)
	movq	%rax, 264(%rbx)
	jmp	.L374
.L120:
	movq	288(%rbx), %r11
	movq	%r11, %rsi
	cmpq	$128, %rax
	je	.L400
	movl	$4294967292, %edx
	cmpq	%rdx, %rax
	leaq	3(%rdx), %rdx
	cmove	%rax, %rdx
	movq	%rdx, %rbp
	jmp	.L117
.L135:
	xorl	%eax, %eax
	testq	%rdi, %rdi
	sete	%al
	jmp	.L136
.L388:
	cmpq	$7, %rdi
	ja	.L123
	leaq	-1(%r12), %rax
	cmpq	$2147483647, %rax
	ja	.L123
	cmpq	208(%rbx,%rdi,8), %r12
	jne	.L123
	movq	512(%rdx,%rdi,8), %rbp
	testq	%rbp, %rbp
	jne	.L123
	movq	208(%rbx,%rdi,8), %rax
	xorl	%ecx, %ecx
	testq	%rax, %rax
	je	.L192
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	%rbp, %rsi
	movq	$0, 208(%rbx,%rdi,8)
	leaq	-1(%rax), %rdi
	movl	$3, %eax
.L375:
	movq	%rbp, %rdx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	88(%rbx), %rdx
	movq	%rax, %rcx
	leaq	256(%rdx), %r8
	jmp	.L192
.L400:
	testq	%r11, %r11
	jne	.L134
	cmpq	$127, 136(%rbx)
	jbe	.L137
	movabsq	$3544386036882952264, %rdx
	movq	120(%rbx), %rax
	cmpq	%rdx, (%rax)
	jne	.L137
	movq	8(%rax), %r8
	cmpq	$3, %r8
	ja	.L137
	movq	16(%rax), %rdx
	cmpq	$4095, %rdx
	ja	.L137
	cmpq	$0, 56(%rax)
	jne	.L137
	cmpq	$0, 64(%rax)
	jne	.L137
	movq	80(%rax), %rsi
	cmpq	$4, %rsi
	ja	.L137
	movq	88(%rax), %rdi
	cmpq	$1, %rdi
	ja	.L137
	movq	280(%rbx), %rcx
	cmpq	%rcx, %rdi
	jne	.L137
	movl	$96, %ebp
.L200:
	movq	(%rax,%rbp), %rdi
	testq	%rdi, %rdi
	jne	.L199
	addq	$8, %rbp
	cmpq	$128, %rbp
	jne	.L200
	testq	%r8, %r8
	jne	.L201
	orq	%rsi, %rdx
	orq	%rcx, %rdx
	jne	.L137
	movq	272(%rbx), %rdx
	testq	%rdx, %rdx
	je	.L137
	cmpq	24(%rax), %rdx
	jne	.L137
	movq	208(%rbx), %rcx
	cmpq	%rcx, 32(%rax)
	jne	.L137
	movq	224(%rbx), %rsi
	cmpq	%rsi, 40(%rax)
	jne	.L137
	movq	240(%rbx), %rdx
	cmpq	%rdx, 48(%rax)
	jne	.L137
	cmpq	$0, 216(%rbx)
	jne	.L137
	cmpq	$0, 232(%rbx)
	jne	.L137
	cmpq	$0, 248(%rbx)
	jne	.L137
	cmpq	$0, 256(%rbx)
	jne	.L137
	cmpq	$0, 264(%rbx)
	jne	.L137
	cmpq	$1, 200(%rbx)
	je	.L401
	orq	%rsi, %rcx
	jne	.L137
.L376:
	subq	$1, %rdx
	cmpq	$2147483647, %rdx
	ja	.L137
.L203:
	movq	128(%rbx), %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	leaq	-8192(%rax), %rsi
	movq	112(%rbx), %rax
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L380
	movq	$1, 296(%rbx)
	movq	288(%rbx), %rsi
	jmp	.L112
.L389:
	testq	%r11, %r11
	je	.L137
	cmpq	$2, %r12
	ja	.L134
	leaq	(%r12,%r12), %rax
	leaq	1(%rax), %rdx
	cmpq	%rdx, %rdi
	jne	.L134
	movq	216(%rbx,%rax,8), %rdi
	subq	$1, %rdi
	cmpq	$2147483647, %rdi
	ja	.L134
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$33, %eax
	movq	%r12, %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	88(%rbx), %rdx
	movq	%rax, %rcx
	leaq	256(%rdx), %r8
	jmp	.L192
.L390:
	testq	%r11, %r11
	je	.L379
	orq	%r12, %rdi
	movq	%rdi, %rbp
	jne	.L379
	leaq	pool_command_spawn_sigreturn(%rip), %rax
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	$0, 80(%rsp)
	movq	%rax, 96(%rsp)
	movl	$13, %eax
	leaq	80(%rsp), %rsi
	movl	$8, %r10d
	movq	$335544320, 88(%rsp)
	movq	%rax, %rdi
	movq	$4096, 104(%rsp)
	jmp	.L375
.L410:
	movq	40(%rsp), %r10
	xorl	%r8d, %r8d
	xorl	%r12d, %r12d
	leaq	(%rdi,%r10), %rsi
	movq	%rsi, 8(%rsp)
	movq	%r8, (%rsi)
.L160:
	movq	88(%rbx), %rsi
	movq	16(%rsp), %r10
	leaq	(%rsi,%r12,8), %r8
	movq	184(%rsi), %r9
	movq	(%r8,%r10), %r8
	cmpq	$2047, %r8
	setbe	31(%rsp)
	cmpq	%r9, %r8
	setnb	%r10b
	orb	31(%rsp), %r10b
	jne	.L137
	cmpq	%r9, %rax
	jb	.L137
	movq	%r8, %r10
	jmp	.L159
.L402:
	addq	$1, %r10
	cmpq	%r9, %r10
	jnb	.L137
.L159:
	cmpb	$0, (%rsi,%r10)
	jne	.L402
	movq	8(%rsp), %r10
	addq	%r8, %rsi
	movq	%rsi, 8(%r10,%r12,8)
	addq	$1, %r12
	cmpq	(%rsp), %r12
	jb	.L160
	movq	(%rsp), %r8
	movq	32(%rsp), %r9
	movq	%rdi, 8(%rsp)
	addq	%rdx, %r8
	xorl	%edx, %edx
	movq	%rdx, 8(%rdi,%r8,8)
	leaq	(%rdi,%r8,8), %r12
.L163:
	movq	88(%rbx), %rdx
	leaq	(%rdx,%r9), %rsi
	movq	184(%rdx), %rdi
	movq	(%rsi,%rcx), %rsi
	cmpq	$2047, %rsi
	setbe	(%rsp)
	cmpq	%rdi, %rsi
	setnb	%r10b
	orb	(%rsp), %r10b
	jne	.L137
	cmpq	%rdi, %rax
	jb	.L137
	movq	%rsi, %r10
	jmp	.L162
.L403:
	addq	$1, %r10
	cmpq	%rdi, %r10
	jnb	.L137
.L162:
	cmpb	$0, (%rdx,%r10)
	jne	.L403
	addq	%rsi, %rdx
	movq	%rdx, 16(%r12,%rcx)
	addq	$8, %rcx
	cmpq	$32, %rcx
	jne	.L163
	movq	8(%rsp), %rdi
	xorl	%eax, %eax
	movq	%rax, 48(%rdi,%r8,8)
	movq	$1, 328(%rbx)
.L152:
	xorl	%edi, %edi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$57, %eax
	movq	%rdi, %rsi
	movq	%rdi, %rdx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rcx
	testq	%rax, %rax
	jne	.L164
	movq	$1, 288(%rbx)
	movq	88(%rbx), %rdx
	leaq	256(%rdx), %r8
	jmp	.L192
.L391:
	testq	%r11, %r11
	je	.L137
	orq	%r12, %rdi
	movq	%rdi, %rbp
	jne	.L134
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$157, %eax
	movl	$1, %edi
	movl	$9, %esi
	jmp	.L375
.L392:
	testq	%r11, %r11
	je	.L137
	orq	%r12, %rdi
	movq	%rdi, %rbp
	jne	.L134
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$110, %eax
	movq	%rdi, %rsi
	jmp	.L375
.L164:
	jle	.L373
	cmpq	$2147483647, %rax
	ja	.L123
	movq	88(%rbx), %rdx
	movq	%rax, 272(%rbx)
	leaq	256(%rdx), %r8
	jmp	.L192
.L393:
	testq	%r11, %r11
	je	.L137
	cmpq	$1, %rdi
	ja	.L134
	testq	%r12, %r12
	jne	.L134
	cmpq	$0, 328(%rbx)
	je	.L134
	movq	192(%rbx), %rax
	testq	%rdi, %rdi
	movq	152(%rbx), %rdx
	leaq	8(,%rax,8), %rcx
	cmovne	%rcx, %rdi
	salq	$4, %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	leaq	(%rdx,%rdi), %rsi
	leaq	24(%rdx,%rax), %rdx
	movl	$59, %eax
	movq	(%rsi), %rdi
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	88(%rbx), %rdx
	movq	%rax, %rcx
	leaq	256(%rdx), %r8
	jmp	.L192
.L395:
	testq	%r11, %r11
	jne	.L134
	cmpq	272(%rbx), %rdi
	jne	.L137
	testq	%rdi, %rdi
	je	.L137
	testq	%r12, %r12
	jne	.L137
	movq	280(%rbx), %rbp
	testq	%rbp, %rbp
	jne	.L137
	leaq	52(%rsp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$61, %eax
	movq	%rbp, %rdx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rcx
	testq	%rax, %rax
	jle	.L373
	cmpq	%rax, 272(%rbx)
	jne	.L123
	movslq	52(%rsp), %rax
	movq	88(%rbx), %rdx
	movl	$8, %ebp
	movq	$1, 280(%rbx)
	movq	%rax, 64(%rsp)
	leaq	256(%rdx), %r8
	jmp	.L192
	.p2align 4,,10
	.p2align 3
.L394:
	testq	%r11, %r11
	jne	.L134
	cmpq	$6, %rdi
	jne	.L137
	testq	%r12, %r12
	jne	.L137
	movq	256(%rbx), %rax
	leaq	-1(%rax), %rdi
	cmpq	$2147483647, %rdi
	ja	.L137
	cmpq	$0, 272(%rbx)
	je	.L137
	leaq	64(%rsp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$45, %eax
	movl	$8, %edx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rcx
	testq	%rax, %rax
	js	.L404
	cmpq	$8, %rax
	jg	.L123
	movq	88(%rbx), %rdx
	movq	%rax, %rbp
	leaq	256(%rdx), %r8
	jmp	.L192
.L397:
	movq	%r12, %rdx
	testq	%r11, %r11
	je	.L137
	cmpq	$1, %rdi
	je	.L220
	cmpq	$127, %rdi
	jne	.L134
.L220:
	testq	%rdx, %rdx
	jne	.L134
.L382:
	call	cs_exit
.L213:
	movl	$127, %edi
	call	cs_exit
.L217:
	movl	$4294967289, %ebp
	jmp	.L109
.L199:
	cmpq	$0, 296(%rbx)
	jne	.L215
	movq	$1, 304(%rbx)
	jmp	.L215
.L401:
	subq	$1, %rcx
	cmpq	$2147483647, %rcx
	ja	.L137
	subq	$1, %rsi
	cmpq	$2147483647, %rsi
	ja	.L137
	jmp	.L376
	.p2align 5
.L201:
	cmpq	$0, 208(%rbx,%rdi,8)
	jne	.L199
	addq	$1, %rdi
	cmpq	$8, %rdi
	jne	.L201
	cmpq	$0, 24(%rax)
	jne	.L137
	cmpq	$0, 32(%rax)
	jne	.L137
	cmpq	$0, 40(%rax)
	jne	.L137
	cmpq	$0, 48(%rax)
	jne	.L137
	cmpq	$1, %r8
	je	.L405
	cmpq	$2, %r8
	je	.L406
	cmpq	$0, 272(%rbx)
	je	.L137
	cmpq	$1, %rsi
	je	.L407
	cmpq	$2, %rsi
	je	.L408
	testq	%rdx, %rdx
	setne	%al
	cmpq	$3, %rsi
	je	.L409
	cmpq	$4, %rsi
	sete	%dl
	testb	%al, %dl
	je	.L137
	andb	$1, %cl
	jne	.L137
	jmp	.L203
.L398:
	testq	%r11, %r11
	je	.L137
	movq	%r12, %rdx
	orq	%rdi, %rdx
	jne	.L134
	leaq	80(%rsp), %rsi
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$14, %eax
	movq	$32, 80(%rsp)
	movl	$8, %r10d
	movl	$1, %edi
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	xorl	%r10d, %r10d
	movl	$39, %eax
	movq	%rdx, %rdi
	movq	%rdx, %rsi
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rbx
	movl	$186, %eax
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movl	$6, %edx
	movq	%rax, %rsi
	movq	%rbx, %rdi
	movl	$234, %eax
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movl	$134, %edi
	jmp	.L382
.L396:
	testq	%r11, %r11
	je	.L379
	subq	$1, %r12
	cmpq	$4094, %r12
	ja	.L379
	cmpq	$7, %rdi
	jne	.L379
	movq	264(%rbx), %rax
	leaq	-1(%rax), %rdi
	cmpq	$2147483647, %rdi
	ja	.L379
	movw	$0, 80(%rsp)
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movw	%cx, 82(%rsp)
	leaq	80(%rsp), %rsi
	movl	$1, %eax
	movl	$8, %edx
	movl	$1480937294, 84(%rsp)
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	88(%rbx), %rdx
	movq	%rax, %rcx
	leaq	256(%rdx), %r8
	jmp	.L192
.L404:
	movq	88(%rbx), %rdx
	xorl	%ebp, %ebp
	leaq	256(%rdx), %r8
	jmp	.L192
.L399:
	movq	%rax, %rsi
	subq	%r9, %rsi
	cmpq	$39, %rsi
	jbe	.L137
	salq	$3, %r10
	leaq	(%rdx,%r12), %rsi
	cmpq	$0, (%rsi,%r10)
	jne	.L137
	leaq	(%rdx,%r8), %rsi
	cmpq	$0, (%rsi,%rcx)
	jne	.L137
	movq	32(%rdx,%r9), %rcx
	testq	%rcx, %rcx
	jne	.L137
	movq	%r9, 32(%rsp)
	movq	152(%rbx), %rdi
	xorl	%edx, %edx
	movq	%r10, 40(%rsp)
.L154:
	cmpq	%rdx, 8(%rsp)
	je	.L410
	movq	88(%rbx), %rsi
	leaq	(%rsi,%rdx,8), %r8
	movq	184(%rsi), %r9
	movq	(%r8,%r12), %r8
	cmpq	$2047, %r8
	setbe	31(%rsp)
	cmpq	%r9, %r8
	setnb	%r10b
	orb	31(%rsp), %r10b
	jne	.L137
	cmpq	%r9, %rax
	jb	.L137
	movq	%r8, %r10
	jmp	.L156
.L411:
	addq	$1, %r10
	cmpq	%r9, %r10
	jnb	.L137
.L156:
	cmpb	$0, (%rsi,%r10)
	jne	.L411
	addq	%r8, %rsi
	movq	%rsi, (%rdi,%rdx,8)
	addq	$1, %rdx
	jmp	.L154
.L409:
	andb	$1, %cl
	je	.L137
	testb	%al, %al
	je	.L137
	jmp	.L203
.L408:
	testq	%rdx, %rdx
	jne	.L137
.L377:
	andb	$1, %cl
	jne	.L203
	jmp	.L137
.L406:
	testq	%rdx, %rdx
	je	.L137
	testq	%rsi, %rsi
	jne	.L137
	cmpq	$0, 272(%rbx)
	jne	.L377
	jmp	.L203
.L405:
	orq	%rsi, %rdx
	jne	.L137
	orq	272(%rbx), %rcx
	jne	.L137
	jmp	.L203
.L407:
	orq	%rcx, %rdx
	jne	.L137
	jmp	.L203
	.size	runtime_pool_command_spawn_run_native, .-runtime_pool_command_spawn_run_native
	.p2align 4
	.globl	runtime_pool_command_spawn_result_native
	.type	runtime_pool_command_spawn_result_native, @function
runtime_pool_command_spawn_result_native:
	testq	%rsi, %rsi
	je	.L413
	movq	$0, (%rsi)
	testq	%rdx, %rdx
	je	.L418
	movq	$0, (%rdx)
	testq	%rdi, %rdi
	je	.L418
	cmpq	(%rdi), %rdi
	je	.L422
.L418:
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L413:
	testq	%rdx, %rdx
	je	.L418
	movq	$0, (%rdx)
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L422:
	movabsq	$3553426242962211656, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L418
	cmpq	24(%rdi), %rdi
	jne	.L418
	cmpq	$0, 176(%rdi)
	je	.L418
	cmpq	$0, 192(%rdi)
	je	.L418
	movq	200(%rdi), %rax
	subq	$1, %rax
	cmpq	$1, %rax
	ja	.L418
	cmpq	$0, 296(%rdi)
	je	.L418
	cmpq	$0, 304(%rdi)
	jne	.L418
	cmpq	$0, 320(%rdi)
	jne	.L418
	movl	336(%rdi), %eax
	testl	%eax, %eax
	jne	.L418
	movq	120(%rdi), %rax
	movq	%rax, (%rsi)
	movl	$128, %eax
	movq	$128, (%rdx)
	ret
	.size	runtime_pool_command_spawn_result_native, .-runtime_pool_command_spawn_result_native
	.p2align 4
	.globl	runtime_pool_command_spawn_take_native
	.type	runtime_pool_command_spawn_take_native, @function
runtime_pool_command_spawn_take_native:
	movq	%rdi, %rdx
	testq	%rsi, %rsi
	je	.L426
	movq	$0, (%rsi)
	testq	%rdi, %rdi
	je	.L426
	cmpq	(%rdi), %rdi
	je	.L437
.L426:
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L437:
	movabsq	$3553426242962211656, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L426
	cmpq	24(%rdi), %rdi
	jne	.L426
	cmpq	$0, 176(%rdi)
	je	.L426
	cmpq	$0, 192(%rdi)
	je	.L426
	movq	200(%rdi), %rax
	subq	$1, %rax
	cmpq	$1, %rax
	ja	.L426
	leaq	336(%rdi), %rcx
	xorl	%eax, %eax
	movl	$1, %edi
	lock cmpxchgl	%edi, (%rcx)
	jne	.L428
	movl	$4294967295, %eax
	cmpq	$0, 296(%rdx)
	je	.L427
	cmpq	$0, 304(%rdx)
	jne	.L427
	cmpq	$0, 320(%rdx)
	jne	.L427
	movq	120(%rdx), %rax
	movq	8(%rax), %rax
	testq	%rax, %rax
	jne	.L433
	movq	184(%rdx), %rcx
	testq	%rcx, %rcx
	je	.L433
	movq	272(%rdx), %rdi
	movq	%rdi, 48(%rcx)
	movq	208(%rdx), %rdi
	movq	%rdi, 56(%rcx)
	movq	224(%rdx), %rdi
	movq	%rdi, 64(%rcx)
	movq	240(%rdx), %rdi
	movq	%rdi, 72(%rcx)
	movq	$0, 208(%rdx)
	movq	$0, 224(%rdx)
	movq	$0, 240(%rdx)
	movq	$0, 184(%rdx)
	movq	$1, 320(%rdx)
	movq	%rcx, (%rsi)
.L427:
	movl	$0, 336(%rdx)
	ret
	.p2align 4,,10
	.p2align 3
.L433:
	movl	$4294967295, %eax
	jmp	.L427
.L428:
	movl	$4294967289, %eax
	ret
	.size	runtime_pool_command_spawn_take_native, .-runtime_pool_command_spawn_take_native
	.p2align 4
	.globl	runtime_pool_command_spawn_free_native
	.type	runtime_pool_command_spawn_free_native, @function
runtime_pool_command_spawn_free_native:
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$32, %rsp
	call	cs_valid
	testl	%eax, %eax
	movl	$4294967295, %eax
	je	.L438
	movq	%rdi, %rbp
	leaq	336(%rdi), %rdx
	xorl	%eax, %eax
	movl	$1, %ecx
	lock cmpxchgl	%ecx, (%rdx)
	jne	.L442
	cmpq	$0, 304(%rdi)
	je	.L441
	cmpq	$0, 272(%rdi)
	jne	.L513
.L441:
	leaq	208(%rbp), %rbx
	leaq	272(%rbp), %r12
	.p2align 4
	.p2align 3
.L444:
	movq	(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L443
	xorl	%esi, %esi
	movq	$0, (%rbx)
	subq	$1, %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rsi, %rdx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L443:
	addq	$8, %rbx
	cmpq	%r12, %rbx
	jne	.L444
	movq	184(%rbp), %rax
	testq	%rax, %rax
	je	.L445
	movdqu	16(%rax), %xmm0
	movq	%xmm0, %rdi
	movaps	%xmm0, (%rsp)
	movdqu	32(%rax), %xmm0
	movaps	%xmm0, 16(%rsp)
	testq	%rdi, %rdi
	je	.L446
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	16(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L446:
	movq	%rsp, %rax
.L447:
	movb	$0, (%rax)
	leaq	32(%rsp), %rcx
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rcx, %rax
	jne	.L447
.L445:
	movq	48(%rbp), %rdi
	movq	16(%rbp), %r13
	movq	32(%rbp), %r14
	testq	%rdi, %rdi
	je	.L448
	movq	64(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L448:
	leaq	48(%rbp), %rax
	leaq	80(%rbp), %rbx
	.p2align 4
	.p2align 4
	.p2align 3
.L449:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rbx, %rax
	jne	.L449
	movq	80(%rbp), %rdi
	testq	%rdi, %rdi
	je	.L450
	movq	96(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L450:
	leaq	112(%rbp), %r12
	movq	%r12, %rax
	subq	%rbx, %rax
	testb	$1, %al
	je	.L451
	movb	$0, (%rbx)
	addq	$1, %rbx
	cmpq	%r12, %rbx
	je	.L511
	.p2align 4
	.p2align 4
	.p2align 3
.L451:
	movb	$0, (%rbx)
	addq	$2, %rbx
	movb	$0, -1(%rbx)
	cmpq	%r12, %rbx
	jne	.L451
.L511:
	movq	112(%rbp), %rdi
	testq	%rdi, %rdi
	je	.L452
	movq	128(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L452:
	leaq	144(%rbp), %rbx
	movq	%rbx, %rax
	subq	%r12, %rax
	testb	$1, %al
	je	.L453
	movb	$0, (%r12)
	addq	$1, %r12
	cmpq	%rbx, %r12
	je	.L510
	.p2align 5
	.p2align 4
	.p2align 3
.L453:
	movb	$0, (%r12)
	addq	$2, %r12
	movb	$0, -1(%r12)
	cmpq	%rbx, %r12
	jne	.L453
.L510:
	movq	144(%rbp), %rdi
	testq	%rdi, %rdi
	je	.L454
	movq	160(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L454:
	addq	$176, %rbp
	movq	%rbp, %rax
	subq	%rbx, %rax
	testb	$1, %al
	je	.L455
	movb	$0, (%rbx)
	addq	$1, %rbx
	cmpq	%rbp, %rbx
	je	.L509
	.p2align 4
	.p2align 4
	.p2align 3
.L455:
	movb	$0, (%rbx)
	addq	$2, %rbx
	movb	$0, -1(%rbx)
	cmpq	%rbp, %rbx
	jne	.L455
.L509:
	testq	%r13, %r13
	je	.L456
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
	movq	%r13, %rdi
	movq	%r14, %rsi
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L456:
	xorl	%eax, %eax
.L438:
	addq	$32, %rsp
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	ret
	.p2align 4,,10
	.p2align 3
.L513:
	cmpq	$0, 280(%rdi)
	jne	.L441
	movl	$0, 336(%rdi)
.L442:
	movl	$4294967289, %eax
	jmp	.L438
	.size	runtime_pool_command_spawn_free_native, .-runtime_pool_command_spawn_free_native
	.p2align 4
	.globl	runtime_pool_std_spawn_consume_native
	.type	runtime_pool_std_spawn_consume_native, @function
runtime_pool_std_spawn_consume_native:
	movq	%rdi, %rdx
	movl	$4294967295, %ecx
	testq	%rdi, %rdi
	je	.L514
	testq	%rsi, %rsi
	je	.L514
	cmpq	(%rdi), %rdi
	je	.L534
.L514:
	movq	%rcx, %rax
	ret
	.p2align 4,,10
	.p2align 3
.L534:
	movabsq	$3553989192915632968, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L514
	cmpq	24(%rdi), %rdi
	jne	.L514
	movq	48(%rdi), %rax
	subq	$1, %rax
	cmpq	$2147483646, %rax
	ja	.L514
	cmpq	$1, 80(%rdi)
	ja	.L514
	leaq	88(%rdi), %rcx
	xorl	%eax, %eax
	movl	$1, %edi
	lock cmpxchgl	%edi, (%rcx)
	jne	.L524
	movq	80(%rdx), %rcx
	testq	%rcx, %rcx
	jne	.L525
	movq	%rsi, %rax
	leaq	64(%rsi), %rdi
	.p2align 4
	.p2align 4
	.p2align 3
.L517:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdi, %rax
	jne	.L517
	movq	48(%rdx), %rax
	movq	%rax, (%rsi)
	movq	56(%rdx), %rax
	subq	$1, %rax
	movq	%rax, 8(%rsi)
	movq	64(%rdx), %rax
	subq	$1, %rax
	movq	%rax, 16(%rsi)
	movq	72(%rdx), %rax
	subq	$1, %rax
	movq	%rax, 24(%rsi)
	movq	$0, 56(%rdx)
	movq	$0, 64(%rdx)
	movq	$0, 72(%rdx)
	movq	$1, 80(%rdx)
.L516:
	movq	%rcx, %rax
	movl	$0, 88(%rdx)
	ret
	.p2align 4,,10
	.p2align 3
.L525:
	movl	$4294967295, %ecx
	jmp	.L516
.L524:
	movl	$4294967289, %ecx
	jmp	.L514
	.size	runtime_pool_std_spawn_consume_native, .-runtime_pool_std_spawn_consume_native
	.p2align 4
	.globl	runtime_pool_std_spawn_drop_native
	.type	runtime_pool_std_spawn_drop_native, @function
runtime_pool_std_spawn_drop_native:
	movl	$4294967295, %eax
	testq	%rdi, %rdi
	je	.L556
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	movq	%rdi, %rbp
	pushq	%rbx
	cmpq	%rdi, (%rdi)
	je	.L559
.L535:
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	ret
	.p2align 4,,10
	.p2align 3
.L559:
	movabsq	$3553989192915632968, %rdx
	cmpq	%rdx, 8(%rdi)
	jne	.L535
	cmpq	24(%rdi), %rdi
	jne	.L535
	movq	48(%rdi), %rcx
	leaq	-1(%rcx), %rdx
	cmpq	$2147483646, %rdx
	ja	.L535
	cmpq	$1, 80(%rdi)
	ja	.L535
	xorl	%eax, %eax
	movl	$1, %edx
	lock cmpxchgl	%edx, 88(%rdi)
	jne	.L546
	leaq	56(%rdi), %rbx
	leaq	80(%rdi), %r12
.L538:
	movq	(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L537
	xorl	%esi, %esi
	movq	$0, (%rbx)
	subq	$1, %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rsi, %rdx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L537:
	addq	$8, %rbx
	cmpq	%rbx, %r12
	jne	.L538
	movq	16(%rbp), %rdi
	testq	%rdi, %rdi
	je	.L539
	movq	32(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qq/hia-pool-spawn-registry-20261206-2c241863-v1/source-v6/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L539:
	popq	%rbx
	xorl	%eax, %eax
	popq	%rbp
	popq	%r12
	popq	%r13
	ret
	.p2align 4,,10
	.p2align 3
.L556:
	ret
.L546:
	movl	$4294967289, %eax
	jmp	.L535
	.size	runtime_pool_std_spawn_drop_native, .-runtime_pool_std_spawn_drop_native
	.hidden	pool_command_spawn_sigreturn
	.section	.note.GNU-stack,"",@progbits
