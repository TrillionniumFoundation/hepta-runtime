	.file	"pool_profile_capability_native_bridge.c"
	.text
	.p2align 4
	.type	profile_images, @function
profile_images:
	xorl	%eax, %eax
	testq	%rdi, %rdi
	je	.L1
	cmpq	$0, (%rdi)
	je	.L1
	cmpq	$0, 8(%rdi)
	je	.L1
	cmpq	$0, 16(%rdi)
	je	.L1
	cmpq	$0, 24(%rdi)
	je	.L1
	cmpq	$0, 32(%rdi)
	je	.L1
	cmpq	$0, 40(%rdi)
	je	.L1
	cmpq	$0, 48(%rdi)
	je	.L1
	cmpq	$0, 56(%rdi)
	je	.L1
	cmpq	$0, 64(%rdi)
	je	.L1
	xorl	%eax, %eax
	cmpq	$0, 72(%rdi)
	setne	%al
.L1:
	ret
	.size	profile_images, .-profile_images
	.p2align 4
	.type	profile_map, @function
profile_map:
	movq	(%rdi), %rax
	xorl	%edx, %edx
	testq	%rax, %rax
	je	.L15
	testl	$4095, %eax
	jne	.L15
	movq	16(%rdi), %rcx
	cmpq	$12287, %rcx
	jbe	.L15
	testl	$4095, %ecx
	jne	.L15
	movq	%rcx, %rsi
	addq	%rax, %rsi
	jc	.L15
	movq	24(%rdi), %rsi
	leaq	-8192(%rcx), %r8
	cmpq	%rsi, %r8
	jb	.L15
	subq	$4096, %rcx
	xorl	%edx, %edx
	subq	%rsi, %rcx
	addq	%rcx, %rax
	cmpq	%rax, 8(%rdi)
	sete	%dl
.L15:
	movl	%edx, %eax
	ret
	.size	profile_map, .-profile_map
	.p2align 4
	.type	profile_valid, @function
profile_valid:
	xorl	%eax, %eax
	testq	%rdi, %rdi
	je	.L60
	movabsq	$3544418957757730888, %rdx
	cmpq	%rdx, (%rdi)
	je	.L63
.L60:
	ret
	.p2align 4,,10
	.p2align 3
.L63:
	cmpq	8(%rdi), %rdi
	jne	.L60
	subq	$8, %rsp
	movq	%rdi, %r9
	leaq	16(%rdi), %rdi
	call	profile_map
	testl	%eax, %eax
	je	.L26
	xorl	%eax, %eax
	cmpq	%r9, 24(%r9)
	jne	.L26
	cmpq	$248, 40(%r9)
	jne	.L26
	leaq	48(%r9), %rdi
	call	profile_map
	testl	%eax, %eax
	je	.L26
	movq	72(%r9), %rax
	movl	$4294901760, %ecx
	leaq	-37748736(%rax), %rdx
	xorl	%eax, %eax
	cmpq	%rdx, %rcx
	jb	.L26
	movabsq	$3544424455315869768, %rcx
	movq	56(%r9), %rdx
	cmpq	%rcx, (%rdx)
	jne	.L26
	cmpq	$1, 40(%rdx)
	jne	.L26
	cmpq	$1, 48(%rdx)
	jne	.L26
	cmpq	$0, 64(%rdx)
	jne	.L26
	leaq	80(%r9), %rdi
	call	profile_map
	testl	%eax, %eax
	je	.L26
	movq	112(%r9), %rdx
	xorl	%eax, %eax
	cmpq	$255, %rdx
	jbe	.L26
	cmpq	%rdx, 104(%r9)
	jb	.L26
	movabsq	$3544421156780986440, %rcx
	movq	88(%r9), %rdx
	cmpq	%rcx, (%rdx)
	jne	.L26
	cmpq	$0, 8(%rdx)
	jne	.L26
	leaq	120(%r9), %rdi
	call	profile_images
	testl	%eax, %eax
	je	.L26
	xorl	%eax, %eax
	cmpq	$0, 200(%r9)
	je	.L26
	cmpq	$0, 216(%r9)
	je	.L26
	cmpq	$0, 224(%r9)
	je	.L26
	cmpq	$0, 232(%r9)
	je	.L26
	movq	240(%r9), %rdi
	call	hia_runtime_statx_native_validate
	testl	%eax, %eax
	sete	%al
	movzbl	%al, %eax
.L26:
	addq	$8, %rsp
	ret
	.size	profile_valid, .-profile_valid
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
	jnb	.L70
	movq	%rsi, %r12
	cmpq	%rsi, %rdx
	jb	.L70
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
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %r13
	movq	%rax, %r14
	cmpq	$-4096, %rax
	ja	.L64
	leaq	4096(%rax), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	movq	%rbx, %rsi
	movl	$10, %eax
	movl	$3, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, -8(%rsp)
	testq	%rax, %rax
	jne	.L82
	movq	8(%rbp), %rcx
	subq	%r12, %rbx
	leaq	4096(%r13,%rbx), %rbx
	testq	%rcx, %rcx
	je	.L67
	movq	24(%rbp), %rsi
	testq	%rsi, %rsi
	je	.L67
	xorl	%eax, %eax
	.p2align 4
	.p2align 4
	.p2align 3
.L68:
	movzbl	(%rcx,%rax), %edx
	movb	%dl, (%rbx,%rax)
	addq	$1, %rax
	cmpq	%rax, %rsi
	jne	.L68
.L67:
	movq	0(%rbp), %rdi
	testq	%rdi, %rdi
	je	.L69
	movq	16(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L69:
	movq	%r13, 0(%rbp)
	xorl	%r14d, %r14d
	movq	%rbx, 8(%rbp)
	movq	%r15, 16(%rbp)
	movq	%r12, 24(%rbp)
.L64:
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
.L82:
	movl	$11, %eax
	movq	%r13, %rdi
	movq	%r15, %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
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
.L70:
	movq	$-22, %r14
	jmp	.L64
	.size	pc_map_grow, .-pc_map_grow
	.p2align 4
	.type	profile_query_copy.part.0, @function
profile_query_copy.part.0:
	pushq	%r13
	movq	%rsi, %xmm1
	movabsq	$3544422273303925320, %rax
	pushq	%r12
	movq	%rax, %xmm0
	movq	%rcx, %r12
	pushq	%rbp
	punpcklqdq	%xmm1, %xmm0
	movq	%rdx, %rbp
	movl	$24, %edx
	pushq	%rbx
	movq	%rdi, %rbx
	subq	$56, %rsp
	movq	(%rdi), %rdi
	movq	%rsp, %rcx
	leaq	16(%rsp), %rsi
	leaq	8(%rsp), %r8
	movq	$0, 32(%rsp)
	movq	$0, (%rsp)
	movq	$0, 8(%rsp)
	movaps	%xmm0, 16(%rsp)
	call	runtime_pool_profile_installed_config_query@PLT
	cmpl	$31, %eax
	jbe	.L95
	movq	8(%rsp), %rsi
	movl	%eax, %eax
	cmpq	%rsi, %rax
	jne	.L95
	movl	$4294901760, %edx
	cmpq	%rsi, %rdx
	jnb	.L109
.L95:
	movl	$4294967295, %r13d
.L84:
	movq	8(%rbx), %rdi
	call	*24(%rbx)
	testq	%rax, %rax
	jne	.L91
.L90:
	movq	0(%rbp), %rdi
	movq	$0, (%r12)
	testq	%rdi, %rdi
	je	.L92
	movq	16(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L92:
	pxor	%xmm0, %xmm0
	movups	%xmm0, 0(%rbp)
	movups	%xmm0, 16(%rbp)
.L83:
	addq	$56, %rsp
	movq	%r13, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	ret
	.p2align 4,,10
	.p2align 3
.L109:
	movq	(%rsp), %rax
	testq	%rax, %rax
	je	.L95
	addq	%rsi, %rax
	jc	.L95
	movq	%rbp, %rdi
	call	pc_map_grow
	movq	%rax, %r13
	testq	%rax, %rax
	jne	.L84
	movq	8(%rsp), %rdx
	testq	%rdx, %rdx
	je	.L87
	movq	(%rsp), %rsi
	movq	8(%rbp), %rcx
	.p2align 5
	.p2align 4
	.p2align 3
.L88:
	movzbl	(%rsi,%r13), %eax
	movb	%al, (%rcx,%r13)
	addq	$1, %r13
	cmpq	%r13, %rdx
	jne	.L88
	movq	8(%rsp), %rdx
.L87:
	movq	%rdx, (%r12)
	movq	8(%rbx), %rdi
	call	*24(%rbx)
	movq	%rax, %r13
	testq	%rax, %rax
	je	.L83
	.p2align 4
	.p2align 3
.L91:
	movl	$4294967295, %r13d
	jmp	.L90
	.size	profile_query_copy.part.0, .-profile_query_copy.part.0
	.p2align 4
	.type	profile_pure, @function
profile_pure:
	pushq	%r15
	pxor	%xmm0, %xmm0
	movq	%rdi, %r15
	pushq	%r14
	movq	%r9, %r14
	pushq	%r13
	movq	%r8, %r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$72, %rsp
	movq	136(%rsp), %rbx
	movq	%rsi, 8(%rsp)
	movq	%rcx, %rsi
	movq	%rdx, 16(%rsp)
	movq	%r8, %rdx
	movq	%rbx, %rdi
	movaps	%xmm0, 32(%rsp)
	movaps	%xmm0, 48(%rsp)
	call	pc_map_grow
	movq	%rax, %rbp
	testq	%rax, %rax
	je	.L152
.L111:
	movq	(%rbx), %rdi
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 32(%rsp)
	movaps	%xmm0, 48(%rsp)
	testq	%rdi, %rdi
	je	.L138
	movq	16(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L138:
	pxor	%xmm0, %xmm0
	movups	%xmm0, (%rbx)
	movups	%xmm0, 16(%rbx)
.L110:
	addq	$72, %rsp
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
.L152:
	movq	128(%rsp), %rdx
	leaq	32(%rsp), %rdi
	movq	%r14, %rsi
	movq	%rax, %r12
	movq	%rdi, 24(%rsp)
	call	pc_map_grow
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L153
.L112:
	movq	24(%rbx), %rcx
	movq	8(%rbx), %rdx
	movq	56(%rsp), %r9
	movq	40(%rsp), %r8
	movq	16(%rsp), %rsi
	movq	8(%rsp), %rdi
	call	*%r15
	movl	$4294967248, %ecx
	cmpq	%rcx, %rax
	jne	.L114
	cmpq	$31, 24(%rbx)
	jbe	.L118
	movabsq	$3616443635283937096, %rcx
	movq	8(%rbx), %rax
	cmpq	%rcx, (%rax)
	jne	.L118
	cmpq	$0, 24(%rax)
	jne	.L118
	movq	8(%rax), %rdx
	movq	16(%rax), %rsi
	cmpq	$1, %rdx
	je	.L154
	cmpq	$2, %rdx
	jne	.L121
	movq	%r13, %rdx
	movq	%rbx, %rdi
	call	pc_map_grow
	movq	%rax, %rbp
.L120:
	testq	%rbp, %rbp
	je	.L112
	movq	32(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L111
	movq	48(%rsp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L111
	.p2align 4,,10
	.p2align 3
.L153:
	movq	32(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L111
	movq	48(%rsp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	%r12, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L111
.L154:
	movq	128(%rsp), %rdx
	movq	24(%rsp), %rdi
	call	pc_map_grow
	movq	%rax, %rbp
	jmp	.L120
.L118:
	movq	32(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L117
.L116:
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	48(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L117:
	movl	$4294967295, %ebp
	jmp	.L111
.L114:
	movq	32(%rsp), %rdi
	cmpq	%rax, %r13
	jb	.L124
	cmpq	%rax, 24(%rbx)
	jb	.L124
	movl	$4294901760, %edx
	cmpq	%rdx, %rax
	je	.L124
	movq	144(%rsp), %rdx
	movq	%rax, (%rdx)
	testq	%rdi, %rdi
	je	.L133
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	48(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L133:
	xorl	%ebp, %ebp
	jmp	.L110
	.p2align 4,,10
	.p2align 3
.L124:
	testq	%rdi, %rdi
	jne	.L116
	jmp	.L117
.L121:
	movq	32(%rsp), %rdi
	cmpq	$3, %rdx
	jne	.L124
	testq	%rsi, %rsi
	jne	.L124
	testq	%rdi, %rdi
	je	.L137
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	48(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L137:
	movq	$-12, %rbp
	jmp	.L111
	.size	profile_pure, .-profile_pure
	.p2align 4
	.type	pc_result_free, @function
pc_result_free:
	testq	%rdi, %rdi
	je	.L162
	pushq	%rbx
	movq	96(%rdi), %rax
	movq	%rdi, %rbx
	testq	%rax, %rax
	je	.L184
	cmpq	%rdi, %rax
	movl	$4294967295, %eax
	jne	.L155
	movabsq	$3544424519723664200, %rdx
	cmpq	%rdx, 104(%rdi)
	jne	.L155
	movq	64(%rdi), %rdi
	testq	%rdi, %rdi
	je	.L155
	testl	$4095, %edi
	jne	.L155
	movq	80(%rbx), %rsi
	cmpq	$12287, %rsi
	jbe	.L155
	testl	$4095, %esi
	jne	.L155
	movq	%rsi, %rcx
	addq	%rdi, %rcx
	jc	.L155
	movq	88(%rbx), %rcx
	leaq	-8192(%rsi), %rdx
	cmpq	%rcx, %rdx
	jb	.L155
	leaq	-4096(%rsi), %rdx
	movq	72(%rbx), %r8
	subq	%rcx, %rdx
	addq	%rdi, %rdx
	cmpq	%rdx, %r8
	jne	.L155
	cmpq	(%rbx), %r8
	jne	.L155
	cmpq	8(%rbx), %rcx
	jb	.L155
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	xorl	%edx, %edx
	movl	$11, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	pxor	%xmm0, %xmm0
	leaq	112(%rbx), %rax
	addq	$16, %rbx
	movups	%xmm0, 48(%rbx)
	movups	%xmm0, 64(%rbx)
	movups	%xmm0, -16(%rbx)
.L161:
	movups	%xmm0, (%rbx)
	addq	$32, %rbx
	movups	%xmm0, -16(%rbx)
	cmpq	%rax, %rbx
	jne	.L161
.L158:
	xorl	%eax, %eax
.L155:
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L184:
	movl	$4294967295, %eax
	cmpq	$0, 104(%rdi)
	jne	.L155
	cmpq	$0, (%rdi)
	jne	.L155
	cmpq	$0, 64(%rdi)
	je	.L158
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L162:
	movl	$4294967295, %eax
	ret
	.size	pc_result_free, .-pc_result_free
	.p2align 4
	.type	profile_effect, @function
profile_effect:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$408, %rsp
	movq	88(%rdi), %r8
	cmpq	$37748735, %r8
	jbe	.L259
	movq	72(%rdi), %rsi
	leaq	272(%rsp), %rdx
	leaq	256(%rsi), %rax
	leaq	384(%rsi), %rcx
	.p2align 5
	.p2align 4
	.p2align 3
.L188:
	movdqu	(%rax), %xmm0
	addq	$16, %rax
	addq	$16, %rdx
	movaps	%xmm0, -16(%rdx)
	cmpq	%rax, %rcx
	jne	.L188
	movabsq	$3544429952874008648, %rax
	cmpq	%rax, 272(%rsp)
	jne	.L259
	movq	144(%rdi), %rax
	cmpq	$-1, %rax
	je	.L259
	addq	$1, %rax
	cmpq	%rax, 280(%rsp)
	jne	.L259
	movq	296(%rsp), %rax
	orq	304(%rsp), %rax
	orq	312(%rsp), %rax
	jne	.L259
	movq	320(%rsp), %r9
	cmpq	%r9, %r8
	jnb	.L312
	.p2align 4
	.p2align 3
.L259:
	movl	$4294967295, %ebx
.L185:
	addq	$408, %rsp
	movq	%rbx, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
.L312:
	movq	%r8, %rax
	movq	328(%rsp), %r10
	subq	%r9, %rax
	cmpq	%r10, %rax
	jb	.L259
	leaq	352(%rsp), %rdx
.L190:
	movq	(%rdx), %rax
	testq	%rax, %rax
	jne	.L259
	addq	$8, %rdx
	leaq	400(%rsp), %rbx
	cmpq	%rdx, %rbx
	jne	.L190
	movq	288(%rsp), %rbx
	movq	%rdi, %r14
	cmpq	$5, %rbx
	je	.L313
	movq	336(%rsp), %rdx
	cmpq	%rdx, %r8
	jb	.L259
	movq	344(%rsp), %r11
	subq	%rdx, %r8
	cmpq	%r11, %r8
	jb	.L259
	leaq	160(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movl	$14, %ecx
	movq	$0, 32(%rsp)
	movq	%rdi, %r13
	movaps	%xmm0, 48(%rsp)
	rep stosq
	movaps	%xmm0, 64(%rsp)
	cmpq	$10, %rbx
	ja	.L259
	leaq	.L194(%rip), %rcx
	movslq	(%rcx,%rbx,4), %rax
	addq	%rcx, %rax
	notrack jmp	*%rax
	.section	.rodata
	.align 4
	.align 4
.L194:
	.long	.L259-.L194
	.long	.L202-.L194
	.long	.L201-.L194
	.long	.L200-.L194
	.long	.L199-.L194
	.long	.L259-.L194
	.long	.L198-.L194
	.long	.L197-.L194
	.long	.L196-.L194
	.long	.L195-.L194
	.long	.L193-.L194
	.text
.L193:
	cmpq	$33554432, %r9
	jne	.L259
	cmpq	$16, %r10
	jne	.L259
	cmpq	$602112, %rdx
	jne	.L259
	cmpq	$4096, %r11
	jne	.L259
	movq	96(%r14), %rax
	pxor	%xmm0, %xmm0
	addq	$33554432, %rsi
	movl	$8, %r9d
	movaps	%xmm0, 48(%rsp)
	movl	$4096, %r8d
	movl	$4096, %ecx
	movq	64(%rax), %rdi
	xorl	%eax, %eax
	movq	%rax, 64(%rsp)
	pushq	%rdx
	movl	$16, %edx
	leaq	40(%rsp), %rax
	pushq	%rax
	leaq	64(%rsp), %rax
	pushq	%rax
	pushq	$8
.L309:
	call	profile_pure
	movq	80(%rsp), %rbp
	movq	88(%rsp), %r15
	movq	96(%rsp), %r12
	movq	%rax, %rbx
	addq	$32, %rsp
	xorl	%eax, %eax
.L205:
	testq	%rbx, %rbx
	jne	.L222
	movq	160(%rsp), %rdx
	testq	%rdx, %rdx
	je	.L244
.L219:
	movq	216(%rsp), %r8
	testq	%r8, %r8
	jne	.L260
	movq	168(%rsp), %rcx
	movq	176(%rsp), %rsi
	addq	%rsi, 168(%r14)
	movq	%rcx, 32(%rsp)
	testl	%eax, %eax
	je	.L247
	movdqu	176(%r14), %xmm6
	movdqu	192(%r14), %xmm4
	movdqu	200(%rsp), %xmm0
	movdqu	184(%rsp), %xmm1
	movaps	%xmm6, (%rsp)
	paddq	%xmm4, %xmm0
	paddq	%xmm6, %xmm1
	movups	%xmm1, 176(%r14)
	movups	%xmm0, 192(%r14)
.L247:
	movq	%rdx, %r15
.L262:
	cmpq	%rcx, 344(%rsp)
	jb	.L260
.L242:
	movq	88(%r14), %rax
	cmpq	$5, 288(%rsp)
	je	.L249
.L251:
	movq	336(%rsp), %rdx
	movl	$4294967295, %ebx
	cmpq	%rdx, %rax
	jb	.L222
	subq	%rdx, %rax
	movl	$4294967295, %ebx
	cmpq	%rcx, %rax
	jb	.L222
	testq	%rcx, %rcx
	je	.L255
	testq	%r15, %r15
	je	.L255
	xorl	%eax, %eax
	addq	72(%r14), %rdx
.L254:
	movzbl	(%r15,%rax), %esi
	movb	%sil, (%rdx,%rax)
	addq	$1, %rax
	cmpq	%rcx, %rax
	jb	.L254
.L255:
	movabsq	$3544404664106569800, %rsi
	movq	72(%r14), %rax
	xorl	%ebx, %ebx
	movq	%r8, 336(%rax)
	movq	72(%r14), %rax
	movq	%rcx, 344(%rax)
	movq	72(%r14), %rax
	movq	%rsi, 256(%rax)
	movq	280(%rsp), %rax
	addq	$1, 168(%r14)
	movq	%rax, 144(%r14)
.L222:
	cmpq	$0, 160(%rsp)
	jne	.L246
.L248:
	movq	%rbp, %rdi
	testq	%rbp, %rbp
	je	.L185
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	%r12, %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L185
.L195:
	orq	%r9, %r10
	movq	%r10, %r12
	jne	.L259
	cmpq	$606208, %rdx
	jne	.L259
	cmpq	$24, %r11
	jne	.L259
	pxor	%xmm0, %xmm0
	xorl	%ecx, %ecx
	leaq	80(%rsp), %rsi
	xorl	%r10d, %r10d
	movaps	%xmm0, 112(%rsp)
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$228, %eax
	movq	%rcx, 128(%rsp)
	movl	$1, %edi
	movq	%r12, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %r8
	movq	200(%r14), %rax
	movq	%rax, (%rsp)
	leaq	1(%rax), %rcx
	testq	%r8, %r8
	jne	.L238
	movq	80(%rsp), %rax
	testq	%rax, %rax
	js	.L271
	movq	88(%rsp), %rsi
	cmpq	$999999999, %rsi
	ja	.L271
	movl	$1000000000, %edx
	movq	%rsi, %rdi
	movq	%rcx, 200(%r14)
	mulq	%rdx
	sarq	$63, %rdi
	addq	%rsi, %rax
	adcq	%rdi, %rdx
	movq	%rax, 112(%rsp)
	xorl	%eax, %eax
	movq	%rdx, 120(%rsp)
	movq	128(%r14), %rdx
	testq	%rdx, %rdx
	je	.L239
	movq	(%rdx), %rax
.L239:
	movq	%rax, 128(%rsp)
	movq	336(%rsp), %rdx
	xorl	%eax, %eax
	addq	72(%r14), %rdx
.L240:
	movzbl	112(%rsp,%rax), %ecx
	movb	%cl, (%rdx,%rax)
	addq	$1, %rax
	cmpq	$24, %rax
	jne	.L240
	movq	$24, 32(%rsp)
	xorl	%r8d, %r8d
	jmp	.L261
	.p2align 4,,10
	.p2align 3
.L196:
	leaq	-64(%r10), %rax
	cmpq	$266240, %rax
	ja	.L259
	cmpq	$33554432, %r9
	jne	.L259
	cmpq	$602112, %rdx
	jne	.L259
	cmpq	$4096, %r11
	jne	.L259
	movq	96(%r14), %rax
	xorl	%r8d, %r8d
	pxor	%xmm0, %xmm0
	movl	$4096, %ecx
	movq	%r8, 64(%rsp)
	addq	$33554432, %rsi
	movl	$4096, %r8d
	movq	%r10, %rdx
	movq	48(%rax), %rdi
	movaps	%xmm0, 48(%rsp)
	pushq	%r9
	movl	$8, %r9d
	leaq	40(%rsp), %rax
	pushq	%rax
	leaq	64(%rsp), %rax
	pushq	%rax
	pushq	$8
	jmp	.L309
.L200:
	leaq	-32(%r10), %rax
	cmpq	$3180032, %rax
	ja	.L259
	cmpq	$33554432, %r9
	jne	.L259
	cmpq	$12582912, %rdx
	jne	.L259
	cmpq	$3180032, %r11
	jne	.L259
	movq	96(%r14), %rax
	leaq	112(%rsp), %rdi
	movq	%r13, %r8
	movq	%r10, %rcx
	leaq	33554432(%rsi), %rdx
	movq	120(%r14), %rsi
	movq	64(%rax), %xmm0
	movq	24(%rax), %xmm1
	movhps	72(%rax), %xmm0
	movhps	48(%rax), %xmm1
	movaps	%xmm0, 128(%rsp)
	movaps	%xmm1, 112(%rsp)
	call	runtime_pool_system_resolution_run_native@PLT
.L310:
	movq	%rax, %rbx
	xorl	%r12d, %r12d
	xorl	%r15d, %r15d
	xorl	%ebp, %ebp
	xorl	%eax, %eax
	jmp	.L205
.L201:
	leaq	-24(%r10), %rax
	cmpq	$262144, %rax
	ja	.L259
	cmpq	$33554432, %r9
	jne	.L259
	cmpq	$1048576, %rdx
	jne	.L259
	cmpq	$2097152, %r11
	jne	.L259
	movq	96(%r14), %rax
	pxor	%xmm0, %xmm0
	movl	$2097152, %ecx
	movq	%r10, %rdx
	movaps	%xmm0, 48(%rsp)
	addq	$33554432, %rsi
	movl	$2621448, %r9d
	movl	$2097152, %r8d
	movq	8(%rax), %rdi
	xorl	%eax, %eax
	movq	%rax, 64(%rsp)
	pushq	%rax
	leaq	40(%rsp), %rax
	pushq	%rax
	leaq	64(%rsp), %rax
	pushq	%rax
	pushq	$2621448
	jmp	.L309
.L202:
	leaq	-192(%r10), %rax
	cmpq	$4096, %rax
	ja	.L259
	cmpq	$33554432, %r9
	jne	.L259
	cmpq	$12582912, %rdx
	jne	.L259
	cmpq	$16777392, %r11
	jne	.L259
	movq	96(%r14), %rax
	leaq	33554432(%rsi), %rdx
	movq	%r13, %r9
	xorl	%ebp, %ebp
	movq	120(%r14), %rsi
	leaq	112(%rsp), %rdi
	movq	%r10, %rcx
	xorl	%r12d, %r12d
	movdqu	48(%rax), %xmm1
	movdqu	16(%rax), %xmm0
	xorl	%r15d, %r15d
	movdqu	64(%rax), %xmm3
	movq	128(%r14), %r8
	movdqa	%xmm1, %xmm2
	punpcklqdq	%xmm1, %xmm0
	movaps	%xmm0, 112(%rsp)
	shufpd	$1, %xmm3, %xmm2
	movaps	%xmm2, 128(%rsp)
	movq	72(%rax), %rax
	movq	%rax, 144(%rsp)
	call	runtime_pool_profile_file_run_native@PLT
	movq	%rax, %rbx
	movl	$1, %eax
	jmp	.L205
.L198:
	leaq	-64(%r10), %rax
	cmpq	$4096, %rax
	ja	.L259
	cmpq	$33554432, %r9
	jne	.L259
	cmpq	$12582912, %rdx
	jne	.L259
	cmpq	$4240, %r11
	jne	.L259
	movq	96(%r14), %rax
	leaq	112(%rsp), %rdi
	movq	%r13, %r8
	movq	%r10, %rcx
	leaq	33554432(%rsi), %rdx
	movq	120(%r14), %rsi
	movdqu	48(%rax), %xmm2
	movdqu	32(%rax), %xmm0
	movdqu	64(%rax), %xmm1
	punpcklqdq	%xmm2, %xmm0
	movaps	%xmm0, 112(%rsp)
	movaps	%xmm1, 128(%rsp)
	call	runtime_pool_profile_directory_run_native@PLT
	jmp	.L310
.L199:
	orq	%r10, %r9
	jne	.L259
	cmpq	$12582912, %rdx
	jne	.L259
	cmpq	$262176, %r11
	jne	.L259
	movabsq	$5211884408034317139, %rax
	movq	112(%r14), %rcx
	movq	%rax, 112(%rsp)
	movabsq	$17252726045105992, %rax
	movq	%rax, 119(%rsp)
.L208:
	movq	(%rcx), %rax
	testq	%rax, %rax
	je	.L264
	movq	%rax, %rdx
	leaq	112(%rsp), %rsi
	leaq	14(%rax), %rdi
.L214:
	movzbl	(%rsi), %ebx
	cmpb	%bl, (%rdx)
	jne	.L314
	addq	$1, %rdx
	addq	$1, %rsi
	cmpq	%rdi, %rdx
	jne	.L214
	movq	%rdx, %r8
	cmpb	$0, 14(%rax)
	jne	.L212
	jmp	.L213
	.p2align 5
	.p2align 4,,10
	.p2align 3
.L216:
	cmpq	$262144, %r9
	je	.L215
.L212:
	addq	$1, %r9
	cmpb	$0, 14(%rax,%r9)
	jne	.L216
	jmp	.L213
.L197:
	orq	%r10, %r9
	jne	.L259
	cmpq	$12582912, %rdx
	jne	.L259
	cmpq	$2097184, %r11
	jne	.L259
	movq	104(%r14), %r8
	movq	%r8, (%rsp)
	movq	8(%r8), %rdi
	call	*16(%r8)
	movq	%rax, %rbx
	testq	%rax, %rax
	jne	.L223
	movq	(%rsp), %rdi
	pxor	%xmm0, %xmm0
	xorl	%r10d, %r10d
	leaq	32(%rsp), %rcx
	leaq	48(%rsp), %rdx
	movl	$3, %esi
	movq	%r10, 64(%rsp)
	movaps	%xmm0, 48(%rsp)
	call	profile_query_copy.part.0
	movq	48(%rsp), %rbp
	movq	56(%rsp), %r15
	movq	%rax, %rbx
	movq	64(%rsp), %r12
	xorl	%eax, %eax
	jmp	.L205
	.p2align 4,,10
	.p2align 3
.L313:
	leaq	160(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movl	$14, %ecx
	orq	%r10, %r9
	movq	%rdi, %r13
	movaps	%xmm0, 48(%rsp)
	rep stosq
	movaps	%xmm0, 64(%rsp)
	movq	$0, 32(%rsp)
	jne	.L259
	cmpq	$37748736, 336(%rsp)
	jne	.L259
	movl	$4294901760, %eax
	cmpq	%rax, 344(%rsp)
	jne	.L259
	xorl	%eax, %eax
	leaq	112(%rsp), %rsi
	leaq	80(%rsp), %rdi
	movq	104(%r14), %r8
	movl	$8, %ecx
	movq	%rdi, (%rsp)
	xorl	%r12d, %r12d
	rep stosl
	movq	%rsi, %rdi
	movl	$8, %ecx
	movq	%rsi, 16(%rsp)
	rep stosl
	movq	%r12, 40(%rsp)
	movq	8(%r8), %rdi
	movq	%r8, 24(%rsp)
	call	*16(%r8)
	movq	%rax, %rbx
	testq	%rax, %rax
	jne	.L223
	movq	(%rsp), %rdx
	movq	24(%rsp), %rdi
	leaq	40(%rsp), %rcx
	movl	$16, %esi
	call	profile_query_copy.part.0
	movq	%rax, %rbx
	testq	%rax, %rax
	jne	.L223
	movq	40(%rsp), %rcx
	movl	$4294901728, %eax
	cmpq	%rcx, %rax
	jb	.L267
	movq	16(%rsp), %rdi
	leaq	32(%rcx), %rsi
	movl	$4294901760, %edx
	movq	%rcx, 24(%rsp)
	call	pc_map_grow
	testq	%rax, %rax
	jne	.L268
	movq	120(%rsp), %rdx
	movdqa	.LC0(%rip), %xmm0
	xorl	%ebp, %ebp
	movq	24(%rsp), %rcx
	movq	%rbp, 24(%rdx)
	movq	%rcx, 16(%rdx)
	movups	%xmm0, (%rdx)
	movq	88(%rsp), %rsi
	jmp	.L227
.L228:
	movzbl	(%rsi,%rax), %edi
	movb	%dil, 32(%rdx,%rax)
	addq	$1, %rax
.L227:
	cmpq	%rax, %rcx
	jne	.L228
	movq	80(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L229
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	96(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L229:
	xorl	%eax, %eax
.L230:
	movq	(%rsp), %rsi
	movb	$0, (%rsi,%rax)
	addq	$1, %rax
	cmpq	$32, %rax
	jne	.L230
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	movq	128(%rsp), %rax
	leaq	-8192(%rax), %rsi
	movq	112(%rsp), %rax
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, (%rsp)
	testq	%rax, %rax
	jne	.L269
	movq	40(%rsp), %rax
	pxor	%xmm0, %xmm0
	xorl	%r11d, %r11d
	movl	$32768, %r9d
	movq	%r11, 64(%rsp)
	movl	$4294901760, %r8d
	movl	$64, %ecx
	leaq	32(%rax), %rdx
	movq	96(%r14), %rax
	movaps	%xmm0, 48(%rsp)
	movq	40(%rax), %rdi
	pushq	%rbx
	leaq	40(%rsp), %rax
	pushq	%rax
	leaq	64(%rsp), %rax
	pushq	%rax
	pushq	$32768
	movq	152(%rsp), %rsi
	call	profile_pure
	movq	80(%rsp), %rbp
	movq	88(%rsp), %r15
	movq	%rax, 32(%rsp)
	movq	96(%rsp), %rbx
	addq	$32, %rsp
	jmp	.L226
.L260:
	movl	$4294967295, %ebx
.L246:
	movq	%r13, %rdi
	call	pc_result_free
	testq	%rax, %rax
	je	.L248
	movl	$4294967295, %ebx
	jmp	.L248
.L271:
	movq	$-75, %r8
.L238:
	movq	%rcx, 200(%r14)
.L261:
	movq	160(%rsp), %rax
	movq	%rax, %r15
	testq	%rax, %rax
	je	.L315
	movq	216(%rsp), %rax
	movq	%rax, %r12
	testq	%rax, %rax
	jne	.L316
	movq	168(%rsp), %rcx
	movq	176(%rsp), %rax
	xorl	%ebp, %ebp
	addq	%rax, 168(%r14)
	movq	%rcx, 32(%rsp)
	jmp	.L262
.L244:
	movq	32(%rsp), %rcx
	movl	$4294967295, %ebx
	cmpq	%rcx, 344(%rsp)
	jb	.L248
.L311:
	xorl	%r8d, %r8d
	jmp	.L242
.L249:
	leaq	-37748736(%rax), %rdx
	cmpq	%rcx, %rdx
	jnb	.L251
	movl	$66111, %edx
	leaq	37748736(%rcx), %rsi
	leaq	64(%r14), %rdi
	movq	%r8, 16(%rsp)
	salq	$16, %rdx
	movq	%rcx, (%rsp)
	call	pc_map_grow
	movq	%rax, %rbx
	testq	%rax, %rax
	jne	.L222
	movq	88(%r14), %rax
	movq	(%rsp), %rcx
	movq	16(%rsp), %r8
	jmp	.L251
.L316:
	movq	%r13, %rdi
	call	pc_result_free
	jmp	.L259
.L315:
	movq	32(%rsp), %rcx
	xorl	%ebp, %ebp
	cmpq	%rcx, 344(%rsp)
	jnb	.L242
	jmp	.L259
.L314:
	addq	$8, %rcx
	jmp	.L208
.L264:
	xorl	%r8d, %r8d
.L213:
	leaq	32(%r9), %rcx
	xorl	%eax, %eax
	pxor	%xmm0, %xmm0
	movl	$262176, %edx
	leaq	48(%rsp), %rdi
	movq	%rcx, %rsi
	movq	%r8, 24(%rsp)
	movq	%r9, 16(%rsp)
	movq	%rax, 64(%rsp)
	movq	%rcx, (%rsp)
	movaps	%xmm0, 48(%rsp)
	call	pc_map_grow
	movq	48(%rsp), %rbp
	movq	64(%rsp), %r12
	movq	%rax, %rbx
	testq	%rax, %rax
	jne	.L222
	movq	56(%rsp), %rax
	movq	24(%rsp), %r8
	movabsq	$3544427800910843976, %rsi
	movq	16(%rsp), %r9
	movq	(%rsp), %rcx
	movq	%rsi, (%rax)
	movq	%rax, %rbx
	movq	%rax, %r15
	xorl	%eax, %eax
	testq	%r8, %r8
	movq	%r9, 16(%rbx)
	setne	%al
	movq	%rax, 8(%rbx)
	xorl	%eax, %eax
	testq	%r9, %r9
	movq	%rax, 24(%rbx)
	je	.L221
	xorl	%eax, %eax
.L218:
	movzbl	(%r8,%rax), %edx
	movb	%dl, 32(%r15,%rax)
	addq	$1, %rax
	cmpq	%rax, %r9
	jne	.L218
.L221:
	movq	160(%rsp), %rdx
	movq	%rcx, 32(%rsp)
	xorl	%eax, %eax
	testq	%rdx, %rdx
	jne	.L219
	jmp	.L311
.L215:
	movl	$4294967295, %ebx
.L223:
	cmpq	$0, 160(%rsp)
	je	.L185
	movq	%r13, %rdi
	call	pc_result_free
	testq	%rax, %rax
	jne	.L259
	jmp	.L185
.L268:
	movq	%rax, (%rsp)
	xorl	%r15d, %r15d
	xorl	%ebp, %ebp
.L226:
	movq	80(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L231
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	96(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L231:
	movq	112(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 80(%rsp)
	movaps	%xmm0, 96(%rsp)
	testq	%rdi, %rdi
	je	.L232
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	128(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L232:
	movq	%rbx, %r12
	xorl	%eax, %eax
	movq	(%rsp), %rbx
	jmp	.L205
.L267:
	movq	$-12, (%rsp)
	xorl	%r15d, %r15d
	xorl	%ebp, %ebp
	jmp	.L226
.L269:
	xorl	%ebx, %ebx
	xorl	%r15d, %r15d
	xorl	%ebp, %ebp
	jmp	.L226
	.size	profile_effect, .-profile_effect
	.p2align 4
	.type	profile_run, @function
profile_run:
	pushq	%r13
	movabsq	$3616443635283937096, %r13
	pushq	%r12
	movl	$4294967248, %r12d
	pushq	%rbp
	movl	$4294967280, %ebp
	pushq	%rbx
	movq	%rdi, %rbx
	subq	$8, %rsp
.L318:
	movq	96(%rbx), %rax
	movq	40(%rbx), %rdx
	movq	56(%rbx), %rcx
	movq	136(%rbx), %rsi
	movq	8(%rbx), %rdi
	movq	88(%rbx), %r9
	movq	72(%rbx), %r8
	call	*(%rax)
	movq	%rax, %rdx
	cmpq	%rbp, %rax
	je	.L341
	cmpq	%r12, %rax
	jne	.L322
	cmpq	$31, 56(%rbx)
	jbe	.L329
	movq	40(%rbx), %rax
	cmpq	%r13, (%rax)
	jne	.L329
	cmpq	$0, 24(%rax)
	jne	.L329
	movq	8(%rax), %rdx
	movq	16(%rax), %rsi
	cmpq	$1, %rdx
	je	.L342
	cmpq	$2, %rdx
	jne	.L325
	leaq	32(%rbx), %rdi
	movl	$4294901760, %edx
	call	pc_map_grow
.L324:
	testq	%rax, %rax
	je	.L318
.L317:
	addq	$8, %rsp
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	ret
	.p2align 4,,10
	.p2align 3
.L341:
	movq	%rbx, %rdi
	call	profile_effect
	testq	%rax, %rax
	je	.L318
	addq	$8, %rsp
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	ret
	.p2align 4,,10
	.p2align 3
.L342:
	movabsq	$4332650496, %rdx
	leaq	64(%rbx), %rdi
	call	pc_map_grow
	jmp	.L324
	.p2align 4,,10
	.p2align 3
.L325:
	cmpq	$3, %rdx
	jne	.L329
	movq	$-12, %rax
	testq	%rsi, %rsi
	je	.L317
	.p2align 4
	.p2align 3
.L329:
	movl	$4294967295, %eax
	jmp	.L317
	.p2align 4,,10
	.p2align 3
.L322:
	movl	$4294967295, %eax
	cmpq	$255, %rdx
	jbe	.L317
	movq	56(%rbx), %rcx
	movl	$4294901760, %esi
	cmpq	%rsi, %rcx
	cmova	%rsi, %rcx
	cmpq	%rdx, %rcx
	jb	.L317
	movabsq	$3544421156780986440, %rsi
	movq	40(%rbx), %rcx
	cmpq	%rsi, (%rcx)
	jne	.L317
	cmpq	$1, 8(%rcx)
	ja	.L317
	movq	%rdx, 160(%rbx)
	xorl	%eax, %eax
	jmp	.L317
	.size	profile_run, .-profile_run
	.p2align 4
	.type	profile_verify, @function
profile_verify:
	pushq	%r15
	movq	%rcx, %r15
	pushq	%r14
	movq	%rdx, %r14
	pushq	%r13
	movq	%rsi, %r13
	pushq	%r12
	movq	%rdi, %r12
	pushq	%rbp
	movq	%r9, %rbp
	pushq	%rbx
	subq	$296, %rsp
	movq	%r8, 8(%rsp)
	call	profile_valid
	testq	%rbp, %rbp
	je	.L363
	testb	$1, %al
	je	.L363
	leaq	112(%rbp), %rdx
	movq	%rbp, %rax
	jmp	.L345
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L386:
	addq	$1, %rax
	cmpq	%rax, %rdx
	je	.L385
.L345:
	cmpb	$0, (%rax)
	je	.L386
.L363:
	movl	$4294967295, %ebx
.L343:
	addq	$296, %rsp
	movq	%rbx, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
	.p2align 4,,10
	.p2align 3
.L385:
	leaq	-1(%r13), %rax
	movl	$4294967295, %ebx
	cmpq	$2, %rax
	ja	.L343
	cmpq	$1, %r13
	jne	.L347
	movq	%r14, %rax
	orq	%r15, %rax
	jne	.L343
.L347:
	xorl	%eax, %eax
	leaq	16(%rsp), %rdi
	movl	$33, %ecx
	movdqu	232(%r12), %xmm0
	rep stosq
	leaq	120(%r12), %rax
	leaq	16(%rsp), %rdi
	movl	$262208, %edx
	movq	%rax, 112(%rsp)
	leaq	200(%r12), %rax
	movl	$64, %esi
	movq	%rax, 120(%rsp)
	movq	8(%rsp), %rax
	movaps	%xmm0, 128(%rsp)
	movq	%rax, 144(%rsp)
	movq	%rdi, 8(%rsp)
	call	pc_map_grow
	movq	%rax, %rbx
	testq	%rax, %rax
	jne	.L348
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$107, %eax
	movq	%rbx, %rdi
	movq	%rbx, %rsi
	movq	%rbx, %rdx
	movq	$64, 152(%rsp)
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rcx
	shrq	$32, %rcx
	jne	.L353
	movq	24(%rsp), %rdx
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movdqa	.LC3(%rip), %xmm0
	movq	%rax, 24(%rdx)
	movq	32(%rsp), %rax
	movq	%r13, 16(%rdx)
	leaq	-8192(%rax), %rsi
	movq	16(%rsp), %rax
	movq	$0, 32(%rdx)
	movq	%r14, 40(%rdx)
	movq	%r15, 48(%rdx)
	leaq	4096(%rax), %rdi
	movl	$10, %eax
	movq	$0, 56(%rdx)
	movups	%xmm0, (%rdx)
	movl	$1, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rbx
	testq	%rax, %rax
	jne	.L348
	leaq	80(%rsp), %rdi
	movl	$37748736, %esi
	movabsq	$4332650496, %rdx
	call	pc_map_grow
	movq	%rax, %rbx
	testq	%rax, %rax
	jne	.L348
	leaq	48(%rsp), %rdi
	movl	$4294901760, %edx
	movl	$256, %esi
	call	pc_map_grow
	movq	%rax, %rbx
	testq	%rax, %rax
	jne	.L348
	movq	56(%r12), %rsi
	movq	88(%rsp), %rdx
	xorl	%eax, %eax
	.p2align 5
	.p2align 4
	.p2align 3
.L350:
	movzbl	(%rsi,%rax), %ecx
	movb	%cl, (%rdx,%rax)
	addq	$1, %rax
	cmpq	$512, %rax
	jne	.L350
	movq	56(%r12), %rsi
	xorl	%eax, %eax
	.p2align 5
	.p2align 4
	.p2align 3
.L351:
	movzbl	270336(%rsi,%rax), %ecx
	movb	%cl, 270336(%rdx,%rax)
	addq	$1, %rax
	cmpq	$1200, %rax
	jne	.L351
	movq	56(%r12), %rsi
	xorl	%eax, %eax
	.p2align 5
	.p2align 4
	.p2align 3
.L352:
	movzbl	274432(%rsi,%rax), %ecx
	movb	%cl, 274432(%rdx,%rax)
	addq	$1, %rax
	cmpq	$24576, %rax
	jne	.L352
	movq	56(%r12), %rsi
	movq	144(%rsi), %rcx
	leaq	-416(%rcx), %rax
	cmpq	$2096736, %rax
	ja	.L353
	movq	72(%r12), %rax
	cmpq	$1048575, %rax
	jbe	.L353
	subq	$1048576, %rax
	cmpq	%rcx, %rax
	jb	.L353
	xorl	%eax, %eax
.L354:
	movzbl	1048576(%rsi,%rax), %edi
	movb	%dil, 1048576(%rdx,%rax)
	addq	$1, %rax
	cmpq	%rax, %rcx
	jne	.L354
	movq	56(%r12), %rsi
	movq	160(%rsi), %rcx
	leaq	-64(%rcx), %rax
	cmpq	$3179968, %rax
	ja	.L353
	movq	72(%r12), %rax
	cmpq	$4194303, %rax
	jbe	.L353
	subq	$4194304, %rax
	cmpq	%rcx, %rax
	jb	.L353
	xorl	%eax, %eax
.L355:
	movzbl	4194304(%rsi,%rax), %edi
	movb	%dil, 4194304(%rdx,%rax)
	addq	$1, %rax
	cmpq	%rax, %rcx
	jne	.L355
	movq	56(%r12), %rsi
	movq	168(%rsi), %rcx
	leaq	-64(%rcx), %rax
	cmpq	$3179968, %rax
	ja	.L353
	movq	72(%r12), %rax
	cmpq	$8388607, %rax
	jbe	.L353
	subq	$8388608, %rax
	cmpq	%rcx, %rax
	jb	.L353
.L356:
	movzbl	8388608(%rsi,%rbx), %eax
	movb	%al, 8388608(%rdx,%rbx)
	addq	$1, %rbx
	cmpq	%rbx, %rcx
	jne	.L356
	movq	16(%rdx), %rax
	movq	8(%rsp), %rdi
	movq	%rax, 160(%rsp)
	call	profile_run
	movq	%rax, %rbx
	testq	%rax, %rax
	jne	.L348
	movdqu	168(%rsp), %xmm0
	movq	56(%rsp), %rax
	movq	%rbp, 96(%rbp)
	movups	%xmm0, 0(%rbp)
	movdqu	184(%rsp), %xmm0
	movq	%rax, 0(%rbp)
	movabsq	$3544424519723664200, %rax
	movups	%xmm0, 16(%rbp)
	movdqu	200(%rsp), %xmm0
	movq	%rax, 104(%rbp)
	movups	%xmm0, 32(%rbp)
	movdqu	216(%rsp), %xmm0
	movups	%xmm0, 48(%rbp)
	movdqa	48(%rsp), %xmm0
	movups	%xmm0, 64(%rbp)
	movdqa	64(%rsp), %xmm0
	movups	%xmm0, 80(%rbp)
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 48(%rsp)
	movaps	%xmm0, 64(%rsp)
	.p2align 4
	.p2align 3
.L348:
	movq	16(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L358
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	32(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L358:
	movq	48(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 16(%rsp)
	movaps	%xmm0, 32(%rsp)
	testq	%rdi, %rdi
	je	.L359
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	64(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L359:
	movq	80(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 48(%rsp)
	movaps	%xmm0, 64(%rsp)
	testq	%rdi, %rdi
	je	.L343
	movq	96(%rsp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L343
	.p2align 4,,10
	.p2align 3
.L353:
	movl	$4294967295, %ebx
	jmp	.L348
	.size	profile_verify, .-profile_verify
	.p2align 4
	.type	profile_create, @function
profile_create:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$392, %rsp
	cmpq	$0, 448(%rsp)
	je	.L390
	movq	448(%rsp), %rax
	cmpq	$0, (%rax)
	jne	.L390
	cmpq	$0, 456(%rsp)
	je	.L390
	movq	456(%rsp), %rax
	movq	%rdi, %rbx
	movq	%rdx, %rdi
	leaq	112(%rax), %rdx
	jmp	.L391
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L459:
	addq	$1, %rax
	cmpq	%rax, %rdx
	je	.L458
.L391:
	cmpb	$0, (%rax)
	je	.L459
.L390:
	movl	$4294967295, %ebp
.L387:
	addq	$392, %rsp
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
.L458:
	movq	%rdi, %r12
	movq	%rbx, %rdi
	movq	%r8, 8(%rsp)
	movq	%r9, %r13
	movq	%rcx, 16(%rsp)
	movq	%rsi, %r14
	call	profile_images
	testq	%rsi, %rsi
	je	.L390
	testb	$1, %al
	je	.L390
	cmpq	$0, (%r14)
	je	.L390
	cmpq	$0, 16(%r14)
	je	.L390
	cmpq	$0, 24(%r14)
	je	.L390
	testq	%r12, %r12
	je	.L390
	movq	8(%rsp), %rcx
	testq	%rcx, %rcx
	sete	%dl
	testq	%r13, %r13
	setne	%al
	testb	%al, %dl
	jne	.L390
	cmpq	$262144, %r13
	ja	.L390
	addq	%r13, %rcx
	jc	.L390
	movq	16(%rsp), %r15
	movq	%r15, %rdi
	call	hia_runtime_statx_native_validate
	testl	%eax, %eax
	jne	.L390
	xorl	%eax, %eax
	leaq	112(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movl	$33, %ecx
	rep stosq
	leaq	64(%r13), %rcx
	leaq	112(%rsp), %rdi
	movl	$262208, %edx
	movq	%rcx, %rsi
	movq	%r15, 232(%rsp)
	movq	%rdi, %r15
	movq	%rbx, 208(%rsp)
	movq	%r14, 216(%rsp)
	movq	%r12, 224(%rsp)
	movq	%rcx, 24(%rsp)
	movaps	%xmm0, 48(%rsp)
	movaps	%xmm0, 64(%rsp)
	movaps	%xmm0, 80(%rsp)
	movaps	%xmm0, 96(%rsp)
	call	pc_map_grow
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L395
	movq	24(%rsp), %rcx
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$107, %eax
	movq	%rbp, %rdi
	movq	%rbp, %rsi
	movq	%rbp, %rdx
	movq	%rcx, 248(%rsp)
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movl	$4294967295, %edx
	cmpq	%rax, %rdx
	jb	.L460
	movq	120(%rsp), %rdx
	movdqa	.LC4(%rip), %xmm0
	movq	$0, 16(%rdx)
	movq	%rax, 24(%rdx)
	movq	%r13, 32(%rdx)
	movq	$0, 40(%rdx)
	movq	$0, 48(%rdx)
	movq	$0, 56(%rdx)
	movups	%xmm0, (%rdx)
	testq	%r13, %r13
	je	.L401
	movq	8(%rsp), %rcx
	movq	%r13, %rsi
	.p2align 5
	.p2align 4
	.p2align 3
.L398:
	movzbl	(%rcx,%rbp), %eax
	movb	%al, 64(%rdx,%rbp)
	addq	$1, %rbp
	cmpq	%rbp, %rsi
	jne	.L398
.L401:
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	movq	128(%rsp), %rax
	leaq	-8192(%rax), %rsi
	movq	112(%rsp), %rax
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L456
	movabsq	$4332650496, %rdx
	movl	$37752832, %esi
	leaq	176(%rsp), %rdi
	call	pc_map_grow
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L456
	leaq	144(%rsp), %rdi
	movl	$4294901760, %edx
	movl	$256, %esi
	call	pc_map_grow
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L456
	movq	%r15, %rdi
	call	profile_run
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L456
	movq	152(%rsp), %rcx
	cmpq	$0, 8(%rcx)
	je	.L461
.L405:
	movq	456(%rsp), %rax
	movdqu	264(%rsp), %xmm0
	movabsq	$3544424519723664200, %rbx
	movups	%xmm0, (%rax)
	movdqu	280(%rsp), %xmm0
	movq	%rcx, (%rax)
	movups	%xmm0, 16(%rax)
	movdqu	296(%rsp), %xmm0
	movq	%rax, 96(%rax)
	movups	%xmm0, 32(%rax)
	movdqu	312(%rsp), %xmm0
	movq	%rbx, 104(%rax)
	movups	%xmm0, 48(%rax)
	movdqa	144(%rsp), %xmm0
	movups	%xmm0, 64(%rax)
	movdqa	160(%rsp), %xmm0
	movups	%xmm0, 80(%rax)
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 144(%rsp)
	movaps	%xmm0, 160(%rsp)
.L456:
	movq	48(%rsp), %r15
.L397:
	movq	%r15, %rdi
	testq	%r15, %r15
	je	.L395
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	64(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L395:
	movq	80(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 48(%rsp)
	movaps	%xmm0, 64(%rsp)
	testq	%rdi, %rdi
	je	.L419
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	96(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L419:
	movq	112(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 80(%rsp)
	movaps	%xmm0, 96(%rsp)
	testq	%rdi, %rdi
	je	.L420
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	128(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L420:
	movq	144(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 112(%rsp)
	movaps	%xmm0, 128(%rsp)
	testq	%rdi, %rdi
	je	.L421
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	160(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L421:
	movq	176(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 144(%rsp)
	movaps	%xmm0, 160(%rsp)
	testq	%rdi, %rdi
	je	.L387
	movq	192(%rsp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%edx, %edx
	xorl	%r9d, %r9d
	movl	$11, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L387
.L460:
	movq	48(%rsp), %r15
	movq	%rdx, %rbp
	jmp	.L397
.L461:
	leaq	48(%rsp), %rdi
	movl	$248, %edx
	movl	$248, %esi
	movq	%rcx, 8(%rsp)
	movq	%rdi, 32(%rsp)
	call	pc_map_grow
	movq	8(%rsp), %rcx
	testq	%rax, %rax
	jne	.L457
	leaq	80(%rsp), %rdi
	movl	$4294901760, %edx
	movq	%rcx, 40(%rsp)
	movq	272(%rsp), %rsi
	movq	%rdi, 24(%rsp)
	movq	%rsi, 8(%rsp)
	call	pc_map_grow
	movq	8(%rsp), %rsi
	movq	40(%rsp), %rcx
	testq	%rax, %rax
	jne	.L457
	movq	88(%rsp), %rdx
	testq	%rsi, %rsi
	je	.L412
.L411:
	movzbl	(%rcx,%rax), %edi
	movb	%dil, (%rdx,%rax)
	addq	$1, %rax
	cmpq	%rax, %rsi
	jne	.L411
.L412:
	movq	96(%rsp), %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	leaq	-8192(%rax), %rsi
	movq	80(%rsp), %rax
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L457
	movq	192(%rsp), %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	leaq	-8192(%rax), %rsi
	movq	176(%rsp), %rax
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	48(%rsp), %r15
	testq	%rax, %rax
	jne	.L425
	movq	56(%rsp), %r11
	movdqa	48(%rsp), %xmm0
	movabsq	$3544418957757730888, %rsi
	movl	$20, %ecx
	movq	272(%rsp), %rax
	movups	%xmm0, 16(%r11)
	movdqa	64(%rsp), %xmm0
	leaq	120(%r11), %rdi
	movq	%rsi, (%r11)
	movq	%rbx, %rsi
	movq	16(%rsp), %rbx
	movups	%xmm0, 32(%r11)
	movdqa	176(%rsp), %xmm0
	movq	%r11, 8(%r11)
	movups	%xmm0, 48(%r11)
	movdqa	192(%rsp), %xmm0
	movq	%rax, 112(%r11)
	movups	%xmm0, 64(%r11)
	movdqa	80(%rsp), %xmm0
	movq	%r11, 8(%rsp)
	movups	%xmm0, 80(%r11)
	movdqa	96(%rsp), %xmm0
	movups	%xmm0, 96(%r11)
	movdqu	(%r14), %xmm0
	rep movsl
	movq	%r11, %rdi
	movups	%xmm0, 200(%r11)
	movdqu	16(%r14), %xmm0
	movq	%r12, 232(%r11)
	movq	%rbx, 240(%r11)
	movups	%xmm0, 216(%r11)
	call	profile_valid
	testl	%eax, %eax
	je	.L426
	movq	64(%rsp), %rbx
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	leaq	4096(%r15), %rdi
	movl	$10, %eax
	movl	$1, %edx
	leaq	-8192(%rbx), %rsi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rdx
	testq	%rax, %rax
	jne	.L457
	movq	448(%rsp), %rax
	movq	8(%rsp), %rbx
	movq	%rbx, (%rax)
	xorl	%eax, %eax
.L414:
	movq	32(%rsp), %rbx
	movb	$0, (%rbx,%rax)
	addq	$1, %rax
	cmpq	$32, %rax
	jne	.L414
	xorl	%eax, %eax
.L415:
	movq	24(%rsp), %rbx
	movb	$0, (%rbx,%rax)
	addq	$1, %rax
	cmpq	$32, %rax
	jne	.L415
.L416:
	movb	$0, 176(%rsp,%rdx)
	addq	$1, %rdx
	cmpq	$32, %rdx
	jne	.L416
	movq	152(%rsp), %rcx
	jmp	.L405
.L457:
	movq	48(%rsp), %r15
	movq	%rax, %rbp
	jmp	.L397
.L426:
	movl	$4294967295, %ebp
	jmp	.L397
.L425:
	movq	%rax, %rbp
	jmp	.L397
	.size	profile_create, .-profile_create
	.p2align 4
	.globl	runtime_pool_profile_create_native
	.type	runtime_pool_profile_create_native, @function
runtime_pool_profile_create_native:
	endbr64
	jmp	profile_create
	.size	runtime_pool_profile_create_native, .-runtime_pool_profile_create_native
	.p2align 4
	.globl	runtime_pool_profile_verify_native
	.type	runtime_pool_profile_verify_native, @function
runtime_pool_profile_verify_native:
	endbr64
	jmp	profile_verify
	.size	runtime_pool_profile_verify_native, .-runtime_pool_profile_verify_native
	.p2align 4
	.globl	runtime_pool_profile_view_native
	.type	runtime_pool_profile_view_native, @function
runtime_pool_profile_view_native:
	endbr64
	testq	%rsi, %rsi
	je	.L465
	movq	$0, (%rsi)
	testq	%rdx, %rdx
	je	.L479
	pushq	%r14
	movq	%rsi, %r14
	pushq	%rbx
	movq	%rdi, %rbx
	subq	$24, %rsp
	movq	$0, (%rdx)
	movq	%rdx, 8(%rsp)
	call	profile_valid
	movq	8(%rsp), %rdx
	testl	%eax, %eax
	je	.L481
	movq	88(%rbx), %rax
	movq	%rax, (%r14)
	movq	112(%rbx), %rax
	movq	%rax, (%rdx)
	addq	$24, %rsp
	xorl	%eax, %eax
	popq	%rbx
	popq	%r14
	ret
	.p2align 4,,10
	.p2align 3
.L465:
	testq	%rdx, %rdx
	je	.L479
	movq	$0, (%rdx)
.L479:
	movl	$4294967295, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L481:
	addq	$24, %rsp
	movl	$4294967295, %eax
	popq	%rbx
	popq	%r14
	ret
	.size	runtime_pool_profile_view_native, .-runtime_pool_profile_view_native
	.p2align 4
	.globl	runtime_pool_profile_free_native
	.type	runtime_pool_profile_free_native, @function
runtime_pool_profile_free_native:
	endbr64
	testq	%rdi, %rdi
	je	.L503
	pushq	%r14
	pushq	%rbx
	movq	%rdi, %rbx
	subq	$72, %rsp
	call	profile_valid
	testl	%eax, %eax
	movl	$4294967295, %eax
	je	.L482
	movdqu	48(%rbx), %xmm0
	movq	16(%rbx), %r14
	movq	%xmm0, %rdi
	movaps	%xmm0, (%rsp)
	movdqu	64(%rbx), %xmm0
	movaps	%xmm0, 16(%rsp)
	movdqu	80(%rbx), %xmm0
	movaps	%xmm0, 32(%rsp)
	movdqu	96(%rbx), %xmm0
	movq	32(%rbx), %rbx
	movaps	%xmm0, 48(%rsp)
	testq	%rdi, %rdi
	je	.L485
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	16(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L485:
	movq	32(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L486
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	48(%rsp), %rsi
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L486:
	movq	%r14, %rdi
	testq	%r14, %r14
	je	.L483
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
	movq	%rbx, %rsi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L483:
	xorl	%eax, %eax
.L482:
	addq	$72, %rsp
	popq	%rbx
	popq	%r14
	ret
	.p2align 4,,10
	.p2align 3
.L503:
	xorl	%eax, %eax
	ret
	.size	runtime_pool_profile_free_native, .-runtime_pool_profile_free_native
	.p2align 4
	.globl	runtime_pool_profile_result_free_native
	.type	runtime_pool_profile_result_free_native, @function
runtime_pool_profile_result_free_native:
	endbr64
	jmp	pc_result_free
	.size	runtime_pool_profile_result_free_native, .-runtime_pool_profile_result_free_native
	.section	.rodata.cst16,"aM",@progbits,16
	.align 16
.LC0:
	.quad	3544422311909085256
	.quad	0
	.align 16
.LC3:
	.quad	3544422256292614216
	.quad	2
	.align 16
.LC4:
	.quad	3544422256292614216
	.quad	1
	.hidden	hia_runtime_statx_native_validate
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
