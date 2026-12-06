	.file	"pool_system_resolution_native_bridge.c"
	.text
	.p2align 4
	.type	resolution_take, @function
resolution_take:
	movq	%rdi, %rcx
	movq	%rsi, %rax
	movq	%rsi, %rdi
	testq	%rsi, %rsi
	js	.L1
	cmpq	$2147483647, %rsi
	ja	.L3
	xorl	%edx, %edx
.L5:
	movq	%rdx, %rsi
	salq	$4, %rsi
	movl	120(%rcx,%rsi), %eax
	testl	%eax, %eax
	js	.L8
.L4:
	addq	$1, %rdx
	cmpq	$4, %rdx
	jne	.L5
.L3:
	xorl	%esi, %esi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rsi, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	$-75, %rax
.L1:
	ret
	.p2align 4,,10
	.p2align 3
.L8:
	movq	176(%rcx), %rax
	cmpq	$-4097, %rax
	ja	.L4
	addq	$1, %rax
	pxor	%xmm0, %xmm0
	movq	%rax, 176(%rcx)
	movups	%xmm0, 112(%rcx,%rsi)
	movq	%rax, 112(%rcx,%rsi)
	movl	%edi, 120(%rcx,%rsi)
	ret
	.size	resolution_take, .-resolution_take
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
	jnb	.L16
	cmpq	$4194304, %rdx
	movl	$4194304, %eax
	movl	$16777216, %edx
	movq	%rsi, %r12
	cmovne	%rdx, %rax
	cmpq	%rsi, %rax
	jb	.L16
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
	ja	.L9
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
	jne	.L28
	movq	8(%rbp), %rcx
	subq	%r12, %rbx
	leaq	4096(%r13,%rbx), %rbx
	testq	%rcx, %rcx
	je	.L12
	movq	24(%rbp), %rsi
	testq	%rsi, %rsi
	je	.L12
	xorl	%eax, %eax
	.p2align 4
	.p2align 4
	.p2align 3
.L13:
	movzbl	(%rcx,%rax), %edx
	movb	%dl, (%rbx,%rax)
	addq	$1, %rax
	cmpq	%rax, %rsi
	jne	.L13
.L12:
	movq	0(%rbp), %rdi
	testq	%rdi, %rdi
	je	.L14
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
.L14:
	movq	%r13, 0(%rbp)
	xorl	%r14d, %r14d
	movq	%rbx, 8(%rbp)
	movq	%r15, 16(%rbp)
	movq	%r12, 24(%rbp)
.L9:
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
.L28:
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
.L16:
	movq	$-22, %r14
	jmp	.L9
	.size	pc_map_grow, .-pc_map_grow
	.p2align 4
	.type	resolution_run, @function
resolution_run:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$504, %rsp
	testq	%rdi, %rdi
	je	.L32
	cmpq	$0, (%rdi)
	je	.L32
	cmpq	$0, 8(%rdi)
	je	.L32
	cmpq	$0, 16(%rdi)
	je	.L32
	cmpq	$0, 24(%rdi)
	je	.L32
	testq	%rdx, %rdx
	movq	%rsi, %rbp
	movq	%r8, %rbx
	sete	%al
	testq	%r8, %r8
	sete	%sil
	orl	%esi, %eax
	cmpq	$4194304, %rcx
	seta	%sil
	orb	%sil, %al
	movl	%eax, %r15d
	jne	.L32
	movq	%rdi, %r12
	movq	%rbp, %rdi
	movq	%rcx, %r14
	movq	%rdx, %r13
	call	hia_runtime_statx_native_validate
	testl	%eax, %eax
	jne	.L32
	cmpq	$0, 96(%rbx)
	jne	.L32
	cmpq	$0, 104(%rbx)
	jne	.L32
	cmpq	$0, (%rbx)
	jne	.L32
	cmpq	$0, 64(%rbx)
	jne	.L32
	leaq	176(%rsp), %rax
	pxor	%xmm0, %xmm0
	leaq	480(%rsp), %rdx
	movq	%rax, (%rsp)
	movq	%rax, 8(%rsp)
	leaq	192(%rsp), %rax
	movaps	%xmm0, 176(%rsp)
	.p2align 4
	.p2align 4
	.p2align 3
.L33:
	movaps	%xmm0, (%rax)
	addq	$32, %rax
	movaps	%xmm0, -16(%rax)
	cmpq	%rdx, %rax
	jne	.L33
	movq	(%rsp), %rax
	leaq	8(%rax), %rdx
.L34:
	movb	$0, 304(%rax)
	addq	$2, %rax
	movb	$0, 303(%rax)
	cmpq	%rax, %rdx
	jne	.L34
	testq	%r14, %r14
	movl	$1, %esi
	movq	(%rsp), %rdi
	movl	$4194304, %edx
	cmovne	%r14, %rsi
	movq	%rbp, 280(%rsp)
	movl	$-1, 296(%rsp)
	movl	$-1, 312(%rsp)
	movl	$-1, 328(%rsp)
	movl	$-1, 344(%rsp)
	movq	%r12, 272(%rsp)
	call	pc_map_grow
	movq	%rax, %rbp
	testq	%rax, %rax
	je	.L140
.L35:
	movq	%rbp, %r15
	movq	8(%rsp), %rbp
	xorl	%ebx, %ebx
.L89:
	movslq	120(%rbp), %rdi
	testl	%edi, %edi
	js	.L88
	movl	%ebx, %eax
	pxor	%xmm0, %xmm0
	xorl	%esi, %esi
	xorl	%r10d, %r10d
	salq	$4, %rax
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	%rsi, %rdx
	movaps	%xmm0, 288(%rsp,%rax)
	movl	$3, %eax
	movl	$-1, 120(%rbp)
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L88:
	addl	$1, %ebx
	addq	$16, %rbp
	cmpl	$4, %ebx
	jne	.L89
	movq	176(%rsp), %rdi
	movq	%r15, %rbp
	testq	%rdi, %rdi
	je	.L90
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	192(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L90:
	movq	208(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 176(%rsp)
	movaps	%xmm0, 192(%rsp)
	testq	%rdi, %rdi
	je	.L91
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	224(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L91:
	movq	240(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 208(%rsp)
	movaps	%xmm0, 224(%rsp)
	testq	%rdi, %rdi
	je	.L29
	movq	256(%rsp), %rsi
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
	jmp	.L29
	.p2align 4,,10
	.p2align 3
.L32:
	movl	$4294967295, %ebp
.L29:
	addq	$504, %rsp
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
.L140:
	leaq	208(%rsp), %rax
	movl	$4194304, %edx
	movl	$32, %esi
	movq	%rax, %rdi
	movq	%rax, 16(%rsp)
	call	pc_map_grow
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L35
	leaq	240(%rsp), %rax
	movl	$16777216, %edx
	movl	$8, %esi
	movq	%rax, %rdi
	movq	%rax, 24(%rsp)
	call	pc_map_grow
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L35
	movq	184(%rsp), %rdx
	movq	%r13, %rcx
	testq	%r14, %r14
	je	.L39
	.p2align 4
	.p2align 4
	.p2align 3
.L38:
	movzbl	(%rcx,%rbp), %eax
	movb	%al, (%rdx,%rbp)
	addq	$1, %rbp
	cmpq	%rbp, %r14
	jne	.L38
.L39:
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	movq	192(%rsp), %rax
	leaq	-8192(%rax), %rsi
	movq	176(%rsp), %rax
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L35
.L137:
	movq	264(%rsp), %r9
	movq	248(%rsp), %r8
.L37:
	movq	232(%rsp), %rcx
	movq	216(%rsp), %rdx
	movq	%r14, %rsi
	movq	184(%rsp), %rdi
	call	*(%r12)
	movl	$4294967280, %ecx
	cmpq	%rcx, %rax
	je	.L141
	movl	$4294967248, %ecx
	cmpq	%rcx, %rax
	jne	.L81
	cmpq	$31, 232(%rsp)
	jbe	.L56
	movq	216(%rsp), %rax
	movabsq	$3616443635283937096, %rcx
	cmpq	%rcx, (%rax)
	jne	.L56
	cmpq	$0, 24(%rax)
	jne	.L56
	movq	8(%rax), %rdx
	movq	16(%rax), %rsi
	cmpq	$1, %rdx
	je	.L142
	cmpq	$2, %rdx
	jne	.L56
	movq	16(%rsp), %rdi
	movl	$4194304, %edx
	call	pc_map_grow
	movq	%rax, %rbp
.L83:
	testq	%rbp, %rbp
	jne	.L35
	jmp	.L137
.L141:
	movq	264(%rsp), %r9
	cmpq	$511, %r9
	jbe	.L56
	movq	248(%rsp), %r8
	leaq	48(%rsp), %rdx
	movq	%r8, %r13
	leaq	256(%r8), %rax
	leaq	384(%r8), %rcx
	.p2align 5
	.p2align 4
	.p2align 3
.L43:
	movdqu	(%rax), %xmm0
	addq	$16, %rax
	addq	$16, %rdx
	movaps	%xmm0, -16(%rdx)
	cmpq	%rax, %rcx
	jne	.L43
	movabsq	$3544386062653542472, %rax
	cmpq	%rax, 48(%rsp)
	jne	.L56
	movq	360(%rsp), %rax
	cmpq	$-1, %rax
	je	.L56
	addq	$1, %rax
	cmpq	%rax, 56(%rsp)
	jne	.L56
	leaq	128(%rsp), %rax
	leaq	176(%rsp), %rdx
.L46:
	movq	(%rax), %rbp
	testq	%rbp, %rbp
	jne	.L56
	addq	$8, %rax
	cmpq	%rdx, %rax
	jne	.L46
	movq	96(%rsp), %rax
	cmpq	%rax, %r9
	jb	.L56
	movq	%r9, %rdx
	movq	104(%rsp), %r10
	subq	%rax, %rdx
	cmpq	%r10, %rdx
	jb	.L56
	movq	112(%rsp), %rcx
	cmpq	%rcx, %r9
	jb	.L56
	movq	%r9, %rdx
	movq	120(%rsp), %rsi
	subq	%rcx, %rdx
	cmpq	%rsi, %rdx
	jb	.L56
	movq	64(%rsp), %rdx
	subq	$1, %rdx
	cmpq	$6, %rdx
	ja	.L56
	leaq	.L48(%rip), %rdi
	movslq	(%rdi,%rdx,4), %rdx
	addq	%rdi, %rdx
	notrack jmp	*%rdx
	.section	.rodata
	.align 4
	.align 4
.L48:
	.long	.L54-.L48
	.long	.L53-.L48
	.long	.L52-.L48
	.long	.L51-.L48
	.long	.L50-.L48
	.long	.L49-.L48
	.long	.L47-.L48
	.text
	.p2align 4,,10
	.p2align 3
.L142:
	movq	24(%rsp), %rdi
	movl	$16777216, %edx
	call	pc_map_grow
	movq	%rax, %rbp
	jmp	.L83
.L53:
	movq	(%rsp), %rdx
	movq	72(%rsp), %r11
	leaq	64(%rdx), %r9
.L61:
	movslq	120(%rdx), %rdi
	testl	%edi, %edi
	js	.L59
	cmpq	112(%rdx), %r11
	je	.L60
.L59:
	addq	$16, %rdx
	cmpq	%r9, %rdx
	jne	.L61
.L56:
	movl	$4294967295, %ebp
	jmp	.L35
.L81:
	leaq	-64(%rax), %rdx
	movl	$4294901695, %ecx
	cmpq	%rdx, %rcx
	jb	.L56
	cmpq	%rax, 232(%rsp)
	jb	.L56
	movq	432(%rsp), %rdx
	movq	%rax, 384(%rsp)
	xorl	%eax, %eax
.L85:
	movq	%rax, %rcx
	salq	$4, %rcx
	cmpl	$0, 296(%rsp,%rcx)
	js	.L84
	addq	$1, %rdx
	movl	$1, %r15d
.L84:
	addq	$1, %rax
	cmpq	$4, %rax
	jne	.L85
	testb	%r15b, %r15b
	je	.L86
	movq	%rdx, 432(%rsp)
.L86:
	movq	216(%rsp), %rax
	leaq	376(%rsp), %rsi
	movl	$28, %ecx
	movq	%rbx, %rdi
	movdqa	208(%rsp), %xmm0
	rep movsl
	movq	%rbx, 96(%rbx)
	movups	%xmm0, 64(%rbx)
	movdqa	224(%rsp), %xmm0
	movq	%rax, (%rbx)
	movabsq	$3544424519723664200, %rax
	movq	%rax, 104(%rbx)
	xorl	%eax, %eax
	movups	%xmm0, 80(%rbx)
.L87:
	movq	16(%rsp), %rcx
	movb	$0, (%rcx,%rax)
	addq	$1, %rax
	cmpq	$32, %rax
	jne	.L87
	xorl	%ebp, %ebp
	jmp	.L35
.L49:
	movq	72(%rsp), %rbp
	orq	80(%rsp), %rbp
	orq	88(%rsp), %rbp
	jne	.L56
	leaq	-64(%r10), %rdx
	cmpq	$33792, %rdx
	ja	.L56
	cmpq	$256, %rsi
	jne	.L56
	leaq	(%r8,%rax), %rdi
	xorl	%esi, %esi
	leaq	(%r8,%rcx), %rdx
	movl	$8, %r9d
	movq	272(%rsp), %rax
	movq	%rsi, 368(%rsp)
	movl	$256, %ecx
	movq	%r10, %rsi
	leaq	368(%rsp), %r8
	call	*8(%rax)
	cmpq	$256, %rax
	ja	.L138
.L95:
	movq	%rax, %rbp
.L138:
	movq	264(%rsp), %r9
	movq	248(%rsp), %r8
.L58:
	movq	%rax, 336(%r13)
	movabsq	$3544385963869294664, %rax
	movq	%rax, 256(%r13)
	movq	56(%rsp), %rax
	addq	$1, 392(%rsp)
	movq	%rbp, 344(%r13)
	movq	%rax, 360(%rsp)
	jmp	.L37
.L54:
	orq	%r10, %rax
	orq	%rcx, %rax
	orq	%rsi, %rax
	orq	72(%rsp), %rax
	orq	80(%rsp), %rax
	orq	88(%rsp), %rax
	movq	%rax, %rbp
	jne	.L56
	movw	$47, 46(%rsp)
	leaq	46(%rsp), %rsi
.L57:
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$257, %eax
	movq	$-100, %rdi
	movl	$524288, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	cmpq	$-4, %rax
	je	.L57
.L139:
	movq	(%rsp), %rdi
	movq	%rax, %rsi
	call	resolution_take
	movq	264(%rsp), %r9
	addq	$1, 400(%rsp)
	movq	248(%rsp), %r8
	jmp	.L58
.L47:
	movq	72(%rsp), %rbp
	orq	80(%rsp), %rbp
	orq	88(%rsp), %rbp
	jne	.L56
	cmpq	$16, %r10
	jne	.L56
	cmpq	$4096, %rsi
	jne	.L56
	leaq	(%r8,%rax), %rdi
	movq	272(%rsp), %rax
	xorl	%edx, %edx
	movl	$8, %r9d
	movq	%rdx, 368(%rsp)
	movl	$16, %esi
	leaq	(%r8,%rcx), %rdx
	leaq	368(%rsp), %r8
	movl	$4096, %ecx
	call	*16(%rax)
	cmpq	$4096, %rax
	jbe	.L95
	jmp	.L138
.L50:
	movq	(%rsp), %rdx
	movq	72(%rsp), %r11
	leaq	64(%rdx), %r9
.L77:
	movslq	120(%rdx), %rdi
	testl	%edi, %edi
	js	.L75
	cmpq	112(%rdx), %r11
	je	.L76
.L75:
	addq	$16, %rdx
	cmpq	%r9, %rdx
	jne	.L77
	jmp	.L56
.L52:
	orq	%r10, %rax
	orq	%rcx, %rax
	orq	%rsi, %rax
	orq	80(%rsp), %rax
	orq	88(%rsp), %rax
	movq	%rax, %rbp
	jne	.L56
	movq	72(%rsp), %rsi
	movq	(%rsp), %rcx
	xorl	%eax, %eax
.L67:
	movl	120(%rcx), %edx
	testl	%edx, %edx
	js	.L65
	cmpq	112(%rcx), %rsi
	je	.L143
.L65:
	addl	$1, %eax
	addq	$16, %rcx
	cmpl	$4, %eax
	jne	.L67
	movq	$-9, %rax
	jmp	.L66
.L51:
	movq	(%rsp), %rdx
	movq	72(%rsp), %r11
	leaq	64(%rdx), %r9
.L70:
	movl	120(%rdx), %edi
	testl	%edi, %edi
	js	.L68
	cmpq	112(%rdx), %r11
	je	.L69
.L68:
	addq	$16, %rdx
	cmpq	%r9, %rdx
	jne	.L70
	jmp	.L56
.L69:
	orq	%r10, %rax
	orq	80(%rsp), %rax
	orq	88(%rsp), %rax
	jne	.L56
	cmpq	$224, %rsi
	jne	.L56
	movq	272(%rsp), %rax
	leaq	(%r8,%rcx), %rbp
	xorl	%r9d, %r9d
	xorl	%r8d, %r8d
	movl	%edi, %ecx
	xorl	%edx, %edx
	movq	24(%rax), %rax
	pushq	$224
	pushq	%rbp
	movq	296(%rsp), %rsi
	movq	%rax, %rdi
	call	runtime_statx_metadata_native
	popq	%rdi
	popq	%r8
	cmpq	$224, %rax
	jne	.L56
	movabsq	$3544423398804441680, %rdx
	cmpq	%rdx, 0(%rbp)
	jne	.L56
	movq	8(%rbp), %rsi
	cmpq	$1, %rsi
	ja	.L56
	movq	24(%rbp), %rcx
	cmpq	$1, %rcx
	ja	.L56
	cmpq	$0, 200(%rbp)
	jne	.L56
	cmpq	$0, 208(%rbp)
	jne	.L56
	cmpq	$0, 216(%rbp)
	jne	.L56
	subq	$1, %rsi
	movq	16(%rbp), %rdx
	je	.L144
	testq	%rdx, %rdx
	jne	.L56
	testq	%rcx, %rcx
	je	.L145
	movq	56(%rbp), %rcx
	testl	$4294901760, %ecx
	jne	.L56
	cmpl	$0, 68(%rbp)
	jne	.L56
	cmpq	$0, 152(%rbp)
	jne	.L56
	cmpq	$0, 160(%rbp)
	jne	.L56
	cmpq	$0, 168(%rbp)
	jne	.L56
	cmpl	$0, 52(%rbp)
	jne	.L56
	cmpl	$0, 92(%rbp)
	jne	.L56
	cmpl	$0, 116(%rbp)
	jne	.L56
	cmpl	$0, 132(%rbp)
	jne	.L56
	cmpl	$0, 148(%rbp)
	jne	.L56
	cmpl	$0, 180(%rbp)
	jne	.L56
	cmpl	$0, 196(%rbp)
	jne	.L56
.L73:
	addq	$1, 408(%rsp)
	movq	264(%rsp), %r9
	movl	$224, %ebp
	movq	248(%rsp), %r8
	jmp	.L58
.L143:
	addq	$7, %rax
	pxor	%xmm0, %xmm0
	xorl	%esi, %esi
	movslq	%edx, %rdi
	salq	$4, %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movaps	%xmm0, 176(%rsp,%rax)
	movq	%rsi, %rdx
	movl	$-1, 184(%rsp,%rax)
	movl	$3, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	264(%rsp), %r9
	movq	248(%rsp), %r8
.L66:
	addq	$1, 424(%rsp)
	jmp	.L58
.L60:
	movq	80(%rsp), %rdx
	cmpq	$2752512, %rdx
	je	.L96
	cmpq	$722944, %rdx
	jne	.L56
.L96:
	orq	%rsi, %rcx
	orq	88(%rsp), %rcx
	movq	%rcx, %rbp
	jne	.L56
	leaq	-1(%r10), %rcx
	cmpq	$4096, %rcx
	ja	.L56
	leaq	(%r8,%rax), %rsi
	cmpb	$0, -1(%rsi,%r10)
	jne	.L56
	xorl	%eax, %eax
	jmp	.L63
.L64:
	cmpb	$0, -1(%rsi,%rax)
	je	.L56
.L63:
	addq	$1, %rax
	cmpq	%rax, %r10
	jne	.L64
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$257, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L139
.L76:
	orq	%r10, %rax
	orq	80(%rsp), %rax
	orq	88(%rsp), %rax
	jne	.L56
	cmpq	$4097, %rsi
	jne	.L56
	leaq	(%r8,%rcx), %rdx
	movb	$0, 46(%rsp)
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	leaq	46(%rsp), %rsi
	movl	$4097, %r10d
	movl	$267, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	js	.L79
	cmpq	%rax, 120(%rsp)
	jb	.L56
	movq	%rax, %rbp
.L79:
	movq	264(%rsp), %r9
	movq	248(%rsp), %r8
	addq	$1, 416(%rsp)
	jmp	.L58
.L145:
	cmpq	$0, 176(%rbp)
	jne	.L56
	cmpq	$0, 184(%rbp)
	jne	.L56
	cmpq	$0, 192(%rbp)
	je	.L73
	jmp	.L56
.L144:
	subq	$1, %rdx
	cmpq	$4094, %rdx
	ja	.L56
	movl	$3, %edx
	jmp	.L72
.L146:
	addq	$1, %rdx
	cmpq	$25, %rdx
	je	.L73
.L72:
	cmpq	$0, 0(%rbp,%rdx,8)
	je	.L146
	jmp	.L56
	.size	resolution_run, .-resolution_run
	.p2align 4
	.globl	runtime_pool_system_resolution_run_native
	.type	runtime_pool_system_resolution_run_native, @function
runtime_pool_system_resolution_run_native:
	endbr64
	jmp	resolution_run
	.size	runtime_pool_system_resolution_run_native, .-runtime_pool_system_resolution_run_native
	.p2align 4
	.globl	runtime_pool_system_resolution_result_free_native
	.type	runtime_pool_system_resolution_result_free_native, @function
runtime_pool_system_resolution_result_free_native:
	endbr64
	testq	%rdi, %rdi
	je	.L155
	pushq	%rbx
	movq	96(%rdi), %rax
	movq	%rdi, %rbx
	testq	%rax, %rax
	je	.L177
	cmpq	%rdi, %rax
	movl	$4294967295, %eax
	jne	.L148
	movabsq	$3544424519723664200, %rdx
	cmpq	%rdx, 104(%rdi)
	jne	.L148
	movq	64(%rdi), %rdi
	testq	%rdi, %rdi
	je	.L148
	testl	$4095, %edi
	jne	.L148
	movq	80(%rbx), %rsi
	cmpq	$12287, %rsi
	jbe	.L148
	testl	$4095, %esi
	jne	.L148
	movq	%rsi, %rcx
	addq	%rdi, %rcx
	jc	.L148
	movq	88(%rbx), %rcx
	leaq	-8192(%rsi), %rdx
	cmpq	%rcx, %rdx
	jb	.L148
	leaq	-4096(%rsi), %rdx
	movq	72(%rbx), %r8
	subq	%rcx, %rdx
	addq	%rdi, %rdx
	cmpq	%rdx, %r8
	jne	.L148
	cmpq	(%rbx), %r8
	jne	.L148
	cmpq	8(%rbx), %rcx
	jb	.L148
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
.L154:
	movups	%xmm0, (%rbx)
	addq	$32, %rbx
	movups	%xmm0, -16(%rbx)
	cmpq	%rax, %rbx
	jne	.L154
.L151:
	xorl	%eax, %eax
.L148:
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L177:
	movl	$4294967295, %eax
	cmpq	$0, 104(%rdi)
	jne	.L148
	cmpq	$0, (%rdi)
	jne	.L148
	cmpq	$0, 64(%rdi)
	je	.L151
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L155:
	movl	$4294967295, %eax
	ret
	.size	runtime_pool_system_resolution_result_free_native, .-runtime_pool_system_resolution_result_free_native
	.hidden	runtime_statx_metadata_native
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
