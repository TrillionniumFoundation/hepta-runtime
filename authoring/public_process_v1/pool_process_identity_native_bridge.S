	.file	"pool_process_identity_native_bridge.c"
	.text
	.p2align 4
	.type	pi_cstring, @function
pi_cstring:
	xorl	%eax, %eax
	testq	%rsi, %rsi
	je	.L1
	cmpb	$0, -1(%rdi,%rsi)
	jne	.L1
	leaq	-1(%rdi,%rsi), %rax
	jmp	.L3
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L4:
	addq	$1, %rdi
	cmpb	$0, -1(%rdi)
	je	.L7
.L3:
	cmpq	%rax, %rdi
	jne	.L4
	movl	$1, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L7:
	xorl	%eax, %eax
.L1:
	ret
	.size	pi_cstring, .-pi_cstring
	.p2align 4
	.type	pi_map_grow.constprop.0, @function
pi_map_grow.constprop.0:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	cmpq	%rsi, 24(%rdi)
	jnb	.L17
	movq	%rsi, %r12
	testq	%rsi, %rsi
	js	.L17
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
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/identity-source-v2/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %r13
	movq	%rax, %r14
	cmpq	$-4096, %rax
	ja	.L10
	leaq	4096(%rax), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	movq	%rbp, %rsi
	movl	$10, %eax
	movl	$3, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/identity-source-v2/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, -8(%rsp)
	testq	%rax, %rax
	jne	.L31
	movq	8(%rbx), %rcx
	subq	%r12, %rbp
	leaq	4096(%r13,%rbp), %rbp
	testq	%rcx, %rcx
	je	.L13
	movq	24(%rbx), %rsi
	testq	%rsi, %rsi
	je	.L13
	xorl	%eax, %eax
	.p2align 5
	.p2align 4
	.p2align 3
.L14:
	movzbl	(%rcx,%rax), %edx
	movb	%dl, 0(%rbp,%rax)
	addq	$1, %rax
	cmpq	%rax, %rsi
	jne	.L14
.L13:
	movq	(%rbx), %rdi
	testq	%rdi, %rdi
	je	.L15
	movq	16(%rbx), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/identity-source-v2/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L15:
	movq	%rbx, %rax
	leaq	32(%rbx), %rdx
	.p2align 4
	.p2align 4
	.p2align 3
.L16:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L16
	movq	%r13, (%rbx)
	xorl	%r14d, %r14d
	movq	%rbp, 8(%rbx)
	movq	%r15, 16(%rbx)
	movq	%r12, 24(%rbx)
.L10:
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
.L31:
	movl	$11, %eax
	movq	%r13, %rdi
	movq	%r15, %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/identity-source-v2/pool_profile_native_support.h" 1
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
.L17:
	movq	$-22, %r14
	jmp	.L10
	.size	pi_map_grow.constprop.0, .-pi_map_grow.constprop.0
	.p2align 4
	.globl	runtime_pool_process_identity_native
	.type	runtime_pool_process_identity_native, @function
runtime_pool_process_identity_native:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$632, %rsp
	testq	%rdi, %rdi
	je	.L35
	cmpq	$0, (%rdi)
	je	.L35
	cmpq	$0, 8(%rdi)
	je	.L35
	movq	%rdx, %rax
	movq	%rdx, %rbp
	shrq	$32, %rax
	setne	%al
	testq	%rcx, %rcx
	sete	%dl
	orb	%dl, %al
	jne	.L35
	cmpq	$0, 16(%rdi)
	je	.L35
	leaq	112(%rcx), %rdx
	movq	%rcx, %rax
	jmp	.L36
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L233:
	addq	$1, %rax
	cmpq	%rdx, %rax
	je	.L232
.L36:
	cmpb	$0, (%rax)
	je	.L233
.L35:
	movl	$4294967295, %ebx
.L32:
	addq	$632, %rsp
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
.L232:
	movq	%rdi, %rbx
	movq	%rsi, %rdi
	movq	%rcx, 24(%rsp)
	movq	%rsi, %r12
	call	hia_runtime_statx_native_validate
	testl	%eax, %eax
	jne	.L35
	xorl	%eax, %eax
	movl	$16, %ecx
	movdqu	(%rbx), %xmm0
	movl	$128, %esi
	leaq	272(%rsp), %rdi
	movq	%rbp, 56(%rsp)
	movq	%rdi, %r13
	movaps	%xmm0, 240(%rsp)
	pxor	%xmm0, %xmm0
	rep stosq
	movq	16(%rbx), %rax
	movq	%r12, 264(%rsp)
	movq	$0, 64(%rsp)
	movq	%rax, 256(%rsp)
	movabsq	$3544386032420999240, %rax
	movq	%rax, 48(%rsp)
	leaq	80(%rsp), %rax
	movq	%rax, %rdi
	movq	%rax, 32(%rsp)
	movq	$0, 72(%rsp)
	movaps	%xmm0, 80(%rsp)
	movaps	%xmm0, 96(%rsp)
	call	pi_map_grow.constprop.0
	testq	%rax, %rax
	jne	.L123
	leaq	48(%rsp), %rax
	leaq	304(%rsp), %rbp
	xorl	%r9d, %r9d
	movq	%rax, 16(%rsp)
	movq	%rbp, %r15
	leaq	240(%rsp), %r14
	xorl	%ebp, %ebp
.L39:
	movq	104(%rsp), %r11
	movq	88(%rsp), %r12
	movq	%r9, 8(%rsp)
	movq	%rbp, %r8
	movq	16(%rsp), %rdi
	movl	$32, %esi
	movq	%r11, (%rsp)
	movq	%r11, %rcx
	movq	%r12, %rdx
	call	*240(%rsp)
	movq	(%rsp), %r11
	movq	8(%rsp), %r9
	movq	%rax, %rbx
	movl	$4294967248, %eax
	cmpq	%rax, %rbx
	je	.L234
	movl	$4294967280, %eax
	cmpq	%rax, %rbx
	jne	.L46
	cmpq	$383, %r9
	jbe	.L51
	leaq	256(%rbp), %rdx
	leaq	112(%rsp), %rax
	movq	%r14, %rsi
.L48:
	movzbl	(%rdx), %ecx
	addq	$1, %rax
	addq	$1, %rdx
	movb	%cl, -1(%rax)
	cmpq	%rsi, %rax
	jne	.L48
	movabsq	$3544386062485770312, %rax
	cmpq	%rax, 112(%rsp)
	jne	.L51
	cmpq	$0, 120(%rsp)
	je	.L51
	movq	128(%rsp), %rdx
	leaq	-1(%rdx), %rax
	cmpq	$6, %rax
	ja	.L51
	movq	152(%rsp), %rax
	orq	192(%rsp), %rax
	jne	.L51
	cmpq	$0, 200(%rsp)
	jne	.L51
	movq	208(%rsp), %rax
	orq	216(%rsp), %rax
	orq	224(%rsp), %rax
	orq	232(%rsp), %rax
	movq	%rax, 8(%rsp)
	jne	.L51
	movq	160(%rsp), %rax
	cmpq	%rax, %r9
	jb	.L51
	movq	%r9, %rcx
	movq	168(%rsp), %rsi
	subq	%rax, %rcx
	cmpq	%rsi, %rcx
	jb	.L51
	leaq	0(%rbp,%rax), %rbx
	leaq	400(%rsp), %r12
	movq	%rbx, 40(%rsp)
	movq	%r12, %rcx
.L52:
	movb	$0, (%rcx)
	leaq	624(%rsp), %rbx
	addq	$2, %rcx
	movb	$0, -1(%rcx)
	cmpq	%rcx, %rbx
	jne	.L52
	cmpq	$1, %rdx
	je	.L235
	movq	%rdx, %rcx
	andq	$-5, %rcx
	cmpq	$2, %rcx
	jne	.L60
	cmpq	$224, 184(%rsp)
	jne	.L51
	movq	136(%rsp), %rcx
	cmpq	$2, %rdx
	je	.L236
	testq	%rcx, %rcx
	jne	.L51
	cmpq	$1, 144(%rsp)
	jne	.L51
	movq	40(%rsp), %r8
	movq	%r8, %rdi
	call	pi_cstring
	testl	%eax, %eax
	je	.L51
	pushq	$224
	leaq	-1(%rsi), %r9
	movl	$-100, %ecx
	movl	$1, %edx
	pushq	%r12
.L229:
	movq	280(%rsp), %rsi
	movq	264(%rsp), %rdi
	call	runtime_statx_metadata_native
	popq	%rdx
	popq	%rcx
	movq	%rax, %rbx
	cmpq	$224, %rax
	je	.L125
	movl	$4294967292, %eax
	movq	368(%rsp), %r12
	movq	%r15, %rbp
	cmpq	%rax, %rbx
	je	.L42
.L146:
	movl	$4294967295, %ebx
	jmp	.L42
	.p2align 4,,10
	.p2align 3
.L51:
	movq	368(%rsp), %r12
	movq	%r15, %rbp
	movl	$4294967295, %ebx
.L42:
	testq	%r12, %r12
	je	.L38
.L120:
	leaq	-1(%r12), %rdi
	movq	$0, 368(%rsp)
	cmpq	$2147483647, %rdi
	ja	.L38
	xorl	%esi, %esi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rsi, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/identity-source-v2/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L38:
	movq	272(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L113
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	288(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/identity-source-v2/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L113:
	movq	%r13, %rax
	movq	%rbp, %r12
.L114:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rax, %rbp
	jne	.L114
	movq	304(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L115
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	320(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/identity-source-v2/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L115:
	leaq	96(%r14), %rbp
.L116:
	movb	$0, (%r12)
	addq	$2, %r12
	movb	$0, -1(%r12)
	cmpq	%r12, %rbp
	jne	.L116
	movq	336(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L117
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	352(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/identity-source-v2/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L117:
	leaq	128(%r14), %rax
	testb	$1, %bpl
	je	.L118
	movb	$0, 0(%rbp)
	addq	$1, %rbp
	cmpq	%rax, %rbp
	je	.L217
	.p2align 5
	.p2align 4
	.p2align 3
.L118:
	movb	$0, 0(%rbp)
	addq	$2, %rbp
	movb	$0, -1(%rbp)
	cmpq	%rax, %rbp
	jne	.L118
.L217:
	movq	80(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L32
	movq	96(%rsp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/identity-source-v2/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L32
.L123:
	movl	$4294967292, %ebx
	leaq	240(%rsp), %r14
	leaq	304(%rsp), %rbp
	jmp	.L38
.L234:
	cmpq	$31, %r11
	jbe	.L51
	movabsq	$3616443635283937096, %rax
	cmpq	%rax, (%r12)
	jne	.L51
	cmpq	$0, 24(%r12)
	jne	.L51
	movq	8(%r12), %rax
	cmpq	$1, %rax
	je	.L124
	cmpq	$2, %rax
	jne	.L51
	movq	32(%rsp), %rdi
.L44:
	movq	16(%r12), %rsi
	cmpq	%rsi, %r11
	jnb	.L51
	call	pi_map_grow.constprop.0
	testq	%rax, %rax
	je	.L237
.L89:
	movq	368(%rsp), %r12
	movq	%r15, %rbp
	movl	$4294967292, %ebx
	jmp	.L42
.L124:
	movq	%r9, %r11
	movq	%r13, %rdi
	jmp	.L44
.L237:
	movq	280(%rsp), %r8
.L45:
	movq	296(%rsp), %r9
	movq	%r8, %rbp
	jmp	.L39
.L46:
	movl	$4294967292, %eax
	movq	%r12, %rdx
	movq	%r15, %rbp
	movq	368(%rsp), %r12
	cmpq	%rax, %rbx
	je	.L42
	cmpq	$127, %r11
	jbe	.L146
	cmpq	$128, %rbx
	jne	.L146
	movabsq	$3544386036715966536, %rax
	cmpq	%rax, (%rdx)
	jne	.L146
	movq	8(%rdx), %r9
	movq	16(%rdx), %rdi
	movl	$4294967295, %ebx
	movq	24(%rdx), %rax
	cmpq	$1, %r9
	seta	%cl
	cmpq	$8, %rdi
	seta	%r8b
	orb	%r8b, %cl
	jne	.L42
	cmpq	$4095, %rax
	ja	.L42
	cmpq	40(%rdx), %rbx
	jb	.L42
	movl	$80, %ecx
.L107:
	cmpq	$0, (%rdx,%rcx)
	jne	.L146
	addq	$8, %rcx
	cmpq	$128, %rcx
	jne	.L107
	movq	64(%rdx), %r8
	movq	72(%rdx), %rcx
	testq	%r9, %r9
	jne	.L108
	orq	%rdi, %rax
	orq	%rcx, %rax
	jne	.L146
	leaq	-128(%r11), %rax
	cmpq	%r8, %rax
	jb	.L146
.L121:
	leaq	128(%r8,%rcx), %rbx
	testq	%rbx, %rbx
	je	.L146
	testq	%r12, %r12
	jne	.L55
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
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/identity-source-v2/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	368(%rsp), %rsi
	testq	%rax, %rax
	jne	.L145
	movq	24(%rsp), %rcx
	movdqa	80(%rsp), %xmm0
	leaq	112(%rsp), %rdx
	movq	376(%rsp), %rax
	movq	%rbx, 8(%rcx)
	movabsq	$3544424519723664200, %rbx
	movq	%rax, 16(%rcx)
	movq	384(%rsp), %rax
	movups	%xmm0, 64(%rcx)
	movdqa	96(%rsp), %xmm0
	movq	%rax, 24(%rcx)
	movq	392(%rsp), %rax
	movq	%rcx, 96(%rcx)
	movq	%rax, 32(%rcx)
	movq	88(%rsp), %rax
	movq	%rbx, 104(%rcx)
	movq	%rax, (%rcx)
	movq	32(%rsp), %rax
	movups	%xmm0, 80(%rcx)
.L111:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rax, %rdx
	jne	.L111
	xorl	%ebx, %ebx
	movq	%rsi, %r12
	jmp	.L42
.L125:
	movq	%r12, %rbp
.L68:
	movq	176(%rsp), %r12
	testq	%r12, %r12
	js	.L51
	movabsq	$9223372036854775807, %rax
	subq	%r12, %rax
	cmpq	%rbx, %rax
	jb	.L51
	leaq	(%r12,%rbx), %rsi
	cmpq	%rsi, 296(%rsp)
	jb	.L238
.L101:
	movq	280(%rsp), %r8
	xorl	%eax, %eax
	addq	%r8, %r12
	jmp	.L102
.L103:
	movzbl	0(%rbp,%rax), %edx
	movb	%dl, (%r12,%rax)
	addq	$1, %rax
.L102:
	cmpq	%rbx, %rax
	jne	.L103
	movq	8(%rsp), %rax
	movq	%rbx, %r12
	jmp	.L105
.L60:
	movq	136(%rsp), %r12
	cmpq	$3, %rdx
	je	.L239
	cmpq	$4, %rdx
	je	.L240
	cmpq	$5, %rdx
	je	.L241
	cmpq	$16, %rsi
	jne	.L51
	movq	144(%rsp), %rbx
	orq	%r12, %rbx
	orq	184(%rsp), %rbx
	jne	.L51
	cmpq	$65535, 328(%rsp)
	jbe	.L242
.L90:
	cmpq	$4095, 360(%rsp)
	jbe	.L243
.L91:
	movq	328(%rsp), %r9
	movq	312(%rsp), %r8
	jmp	.L92
.L93:
	movb	$0, (%r8,%rbx)
	addq	$1, %rbx
.L92:
	cmpq	%rbx, %r9
	jne	.L93
	movabsq	$3616443635283937096, %r12
.L97:
	movq	360(%rsp), %rcx
	movq	344(%rsp), %rbp
	movl	$16, %esi
	movq	%r9, %rbx
	movq	40(%rsp), %rdi
	movq	%rcx, (%rsp)
	movq	%rbp, %rdx
	call	*256(%rsp)
	movl	$4294967248, %esi
	movq	(%rsp), %rcx
	cmpq	%rsi, %rax
	jne	.L94
	cmpq	%r12, 0(%rbp)
	jne	.L131
	cmpq	$0, 24(%rbp)
	jne	.L131
	movq	8(%rbp), %rax
	cmpq	$1, %rax
	je	.L129
	cmpq	$2, %rax
	jne	.L131
	movq	%rcx, %rbx
	leaq	336(%rsp), %rdi
.L96:
	movq	16(%rbp), %rsi
	cmpq	%rsi, %rbx
	jnb	.L131
	call	pi_map_grow.constprop.0
	testq	%rax, %rax
	jne	.L132
	movq	328(%rsp), %r9
	movq	312(%rsp), %r8
	jmp	.L97
.L235:
	movq	368(%rsp), %rax
	movq	%rax, (%rsp)
	testq	%rax, %rax
	jne	.L226
	cmpq	$524288, 144(%rsp)
	jne	.L57
	movq	136(%rsp), %r12
	orq	176(%rsp), %r12
	orq	184(%rsp), %r12
	jne	.L57
	movq	40(%rsp), %rdi
	call	pi_cstring
	testl	%eax, %eax
	je	.L57
	movq	40(%rsp), %rsi
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$257, %eax
	movl	$438, %r10d
	movq	$-100, %rdi
	movl	$524288, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/identity-source-v2/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rbx
	testq	%rax, %rax
	js	.L230
	cmpq	$2147483647, %rax
	jg	.L244
	addq	$1, %rbx
	movq	280(%rsp), %r8
	movq	8(%rsp), %rax
	movq	%rbx, 368(%rsp)
.L105:
	movzbl	112(%rsp,%rax), %esi
	cmpb	%sil, 256(%r8,%rax)
	jne	.L51
	addq	$1, %rax
	cmpq	$128, %rax
	jne	.L105
	movabsq	$3544385963701522504, %rax
	movq	%rbx, 336(%r8)
	addq	$1, 376(%rsp)
	movq	%rax, 256(%r8)
	movq	%r12, 344(%r8)
	jmp	.L45
.L243:
	leaq	336(%rsp), %rdi
	movl	$4096, %esi
	call	pi_map_grow.constprop.0
	testq	%rax, %rax
	je	.L91
	jmp	.L89
.L132:
	movq	%r15, %rbp
	movl	$4294967292, %ebx
.L95:
	movq	368(%rsp), %r12
	jmp	.L42
.L129:
	movq	%r15, %rdi
	jmp	.L96
.L131:
	movq	%r15, %rbp
	movl	$4294967295, %ebx
	jmp	.L95
.L94:
	movq	%rax, %rbx
	movl	$4294967039, %eax
	cmpq	%rax, %rcx
	cmova	%rax, %rcx
	cmpq	%rbx, %rcx
	jb	.L51
	testq	%rbp, %rbp
	jne	.L68
	movq	%rbx, %r12
.L230:
	movq	280(%rsp), %r8
	movq	8(%rsp), %rax
	jmp	.L105
.L244:
	movq	(%rsp), %rsi
	movq	(%rsp), %rdx
	movq	%r15, %rbp
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rbx, %rdi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/identity-source-v2/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movl	$4294967295, %ebx
	movq	368(%rsp), %r12
	jmp	.L42
.L57:
	movq	%r15, %rbp
	movl	$4294967295, %ebx
	jmp	.L38
.L226:
	movq	(%rsp), %r12
	movq	%r15, %rbp
.L55:
	movl	$4294967295, %ebx
	jmp	.L120
.L242:
	movl	$65536, %esi
	movq	%r15, %rdi
	call	pi_map_grow.constprop.0
	testq	%rax, %rax
	je	.L90
	jmp	.L89
.L241:
	testq	%r12, %r12
	jne	.L51
	movq	144(%rsp), %rbx
	leaq	-1(%rbx), %rdx
	cmpq	$2, %rdx
	ja	.L51
	orq	%rsi, %rax
	jne	.L51
	movq	176(%rsp), %rax
	movabsq	$9223372036854771711, %rcx
	leaq	-4096(%rax), %rdx
	cmpq	%rdx, %rcx
	jb	.L51
	movq	184(%rsp), %rdx
	testq	%rdx, %rdx
	je	.L51
	addq	$4096, %rcx
	subq	%rax, %rcx
	cmpq	%rdx, %rcx
	jb	.L51
	leaq	(%rax,%rdx), %rsi
	cmpq	%rsi, %r9
	jb	.L87
.L88:
	movq	280(%rsp), %r8
	movq	8(%rsp), %rax
	xorl	%ebx, %ebx
	jmp	.L105
.L240:
	movq	368(%rsp), %rbx
	leaq	-1(%r12), %rdx
	movq	%rbx, (%rsp)
	cmpq	$2147483647, %rdx
	ja	.L80
	cmpq	%r12, %rbx
	je	.L81
.L80:
	movq	(%rsp), %r12
	movq	%r15, %rbp
	movl	$4294967295, %ebx
	jmp	.L42
.L81:
	orq	%rsi, %rax
	orq	144(%rsp), %rax
	jne	.L226
	cmpq	$0, 176(%rsp)
	jne	.L226
	movq	184(%rsp), %r12
	testq	%r12, %r12
	jne	.L226
	movq	(%rsp), %rdi
	xorl	%eax, %eax
	xorl	%esi, %esi
	xorl	%r10d, %r10d
	movq	%rax, 368(%rsp)
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	subq	$1, %rdi
	movq	%rsi, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/identity-source-v2/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rbx
	movq	280(%rsp), %r8
	movq	8(%rsp), %rax
	jmp	.L105
.L239:
	movq	368(%rsp), %rbx
	leaq	-1(%r12), %rdi
	movq	%rbx, (%rsp)
	cmpq	$2147483647, %rdi
	ja	.L80
	cmpq	%r12, %rbx
	jne	.L80
	orq	%rsi, %rax
	orq	144(%rsp), %rax
	jne	.L226
	movq	184(%rsp), %rdx
	testq	%rdx, %rdx
	js	.L226
	movq	176(%rsp), %rax
	cmpq	%rax, %r9
	jb	.L226
	subq	%rax, %r9
	cmpq	%rdx, %r9
	jb	.L226
	leaq	0(%rbp,%rax), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	xorl	%eax, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/identity-source-v2/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	addq	$1, 384(%rsp)
	movq	%rax, %rbx
	testq	%rax, %rax
	js	.L126
	cmpq	%rax, 184(%rsp)
	jb	.L51
	addq	%rax, 392(%rsp)
	movq	%rax, %r12
	movq	280(%rsp), %r8
	movq	8(%rsp), %rax
	jmp	.L105
.L87:
	movq	%r13, %rdi
	call	pi_map_grow.constprop.0
	testq	%rax, %rax
	je	.L88
	cmpq	$3, %rbx
	je	.L89
	movq	280(%rsp), %r8
	movq	8(%rsp), %rax
	movq	$-12, %rbx
	jmp	.L105
.L126:
	movq	280(%rsp), %r8
	movq	8(%rsp), %rax
	xorl	%r12d, %r12d
	jmp	.L105
.L236:
	movq	368(%rsp), %rbx
	leaq	-1(%rcx), %rdx
	movq	%rbx, (%rsp)
	cmpq	$2147483647, %rdx
	ja	.L80
	cmpq	%rbx, %rcx
	jne	.L80
	orq	%rsi, %rax
	orq	144(%rsp), %rax
	jne	.L226
	pushq	$224
	subl	$1, %ecx
	xorl	%r9d, %r9d
	xorl	%r8d, %r8d
	pushq	%r12
	xorl	%edx, %edx
	jmp	.L229
.L238:
	movq	%r13, %rdi
	call	pi_map_grow.constprop.0
	testq	%rax, %rax
	je	.L101
	jmp	.L89
.L145:
	movq	%rsi, %r12
	movl	$4294967292, %ebx
	jmp	.L42
.L108:
	testq	%rdi, %rdi
	sete	%r9b
	testq	%rcx, %rcx
	sete	%r10b
	orb	%r10b, %r9b
	jne	.L146
	testq	%r8, %r8
	jne	.L146
	subq	$1, %rdi
	sete	%dil
	testq	%rax, %rax
	setne	%al
	cmpb	%al, %dil
	jne	.L146
	movl	$32, %eax
.L110:
	cmpq	$0, (%rdx,%rax)
	jne	.L146
	addq	$8, %rax
	cmpq	$64, %rax
	jne	.L110
	leaq	-128(%r11), %rax
	movl	$4294967295, %ebx
	cmpq	%rcx, %rax
	jb	.L42
	jmp	.L121
	.size	runtime_pool_process_identity_native, .-runtime_pool_process_identity_native
	.p2align 4
	.globl	runtime_pool_process_identity_result_free_native
	.type	runtime_pool_process_identity_result_free_native, @function
runtime_pool_process_identity_result_free_native:
	testq	%rdi, %rdi
	je	.L253
	pushq	%r14
	pushq	%rbx
	movq	96(%rdi), %rax
	movq	%rdi, %rbx
	testq	%rax, %rax
	je	.L278
	cmpq	%rdi, %rax
	movq	%rdi, %r14
	movl	$4294967295, %eax
	jne	.L245
	movabsq	$3544424519723664200, %rdx
	cmpq	%rdx, 104(%rdi)
	jne	.L245
	movq	64(%rdi), %rdi
	testq	%rdi, %rdi
	je	.L245
	testl	$4095, %edi
	jne	.L245
	movq	80(%rbx), %rsi
	cmpq	$12287, %rsi
	jbe	.L245
	testl	$4095, %esi
	jne	.L245
	movq	%rsi, %rcx
	addq	%rdi, %rcx
	jc	.L245
	movq	88(%rbx), %rcx
	leaq	-8192(%rsi), %rdx
	cmpq	%rcx, %rdx
	jb	.L245
	leaq	-4096(%rsi), %rdx
	movq	72(%rbx), %r8
	subq	%rcx, %rdx
	addq	%rdi, %rdx
	cmpq	%rdx, %r8
	jne	.L245
	cmpq	(%rbx), %r8
	jne	.L245
	cmpq	8(%rbx), %rcx
	jb	.L245
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	xorl	%edx, %edx
	movl	$11, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-runtime-pool-owner-v1/identity-source-v2/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	leaq	64(%rbx), %rax
	leaq	96(%rbx), %rdx
	.p2align 4
	.p2align 4
	.p2align 3
.L251:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rdx, %rax
	jne	.L251
	leaq	112(%rbx), %rax
.L252:
	leaq	2(%r14), %rcx
	movb	$0, (%r14)
	movb	$0, 1(%r14)
	movq	%rcx, %r14
	cmpq	%rax, %rcx
	jne	.L252
.L248:
	xorl	%eax, %eax
.L245:
	popq	%rbx
	popq	%r14
	ret
	.p2align 4,,10
	.p2align 3
.L278:
	movl	$4294967295, %eax
	cmpq	$0, 104(%rdi)
	jne	.L245
	cmpq	$0, (%rdi)
	jne	.L245
	cmpq	$0, 64(%rdi)
	jne	.L245
	jmp	.L248
	.p2align 4,,10
	.p2align 3
.L253:
	movl	$4294967295, %eax
	ret
	.size	runtime_pool_process_identity_result_free_native, .-runtime_pool_process_identity_result_free_native
	.hidden	runtime_statx_metadata_native
	.hidden	hia_runtime_statx_native_validate
	.section	.note.GNU-stack,"",@progbits
