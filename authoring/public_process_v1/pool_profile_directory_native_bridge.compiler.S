	.file	"pool_profile_directory_native_bridge.c"
	.text
	.p2align 4
	.type	pc_cstring, @function
pc_cstring:
	xorl	%eax, %eax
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
	je	.L6
.L3:
	cmpq	%rax, %rdi
	jne	.L4
	movl	$1, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L6:
	xorl	%eax, %eax
.L1:
	ret
	.size	pc_cstring, .-pc_cstring
	.p2align 4
	.type	directory_take, @function
directory_take:
	movq	%rdi, %rcx
	movq	%rsi, %rax
	movq	%rsi, %rdi
	testq	%rsi, %rsi
	js	.L8
	cmpq	$2147483647, %rsi
	ja	.L10
	xorl	%edx, %edx
.L12:
	movq	%rdx, %rsi
	salq	$4, %rsi
	movl	120(%rcx,%rsi), %eax
	testl	%eax, %eax
	js	.L14
.L11:
	addq	$1, %rdx
	cmpq	$4, %rdx
	jne	.L12
.L10:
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
.L8:
	ret
	.p2align 4,,10
	.p2align 3
.L14:
	movq	176(%rcx), %rax
	cmpq	$-4097, %rax
	ja	.L11
	addq	$1, %rax
	pxor	%xmm0, %xmm0
	movq	%rax, 176(%rcx)
	movups	%xmm0, 112(%rcx,%rsi)
	movq	%rax, 112(%rcx,%rsi)
	movl	%edi, 120(%rcx,%rsi)
	ret
	.size	directory_take, .-directory_take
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
	jnb	.L21
	movq	%rsi, %r12
	cmpq	%rsi, %rdx
	jb	.L21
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
	ja	.L15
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
	jne	.L33
	movq	8(%rbp), %rcx
	subq	%r12, %rbx
	leaq	4096(%r13,%rbx), %rbx
	testq	%rcx, %rcx
	je	.L18
	movq	24(%rbp), %rsi
	testq	%rsi, %rsi
	je	.L18
	xorl	%eax, %eax
	.p2align 4
	.p2align 4
	.p2align 3
.L19:
	movzbl	(%rcx,%rax), %edx
	movb	%dl, (%rbx,%rax)
	addq	$1, %rax
	cmpq	%rax, %rsi
	jne	.L19
.L18:
	movq	0(%rbp), %rdi
	testq	%rdi, %rdi
	je	.L20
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
.L20:
	movq	%r13, 0(%rbp)
	xorl	%r14d, %r14d
	movq	%rbx, 8(%rbp)
	movq	%r15, 16(%rbp)
	movq	%r12, 24(%rbp)
.L15:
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
.L33:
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
.L21:
	movq	$-22, %r14
	jmp	.L15
	.size	pc_map_grow, .-pc_map_grow
	.p2align 4
	.type	directory_run, @function
directory_run:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$792, %rsp
	testq	%rdi, %rdi
	je	.L37
	cmpq	$0, (%rdi)
	je	.L37
	cmpq	$0, 8(%rdi)
	je	.L37
	cmpq	$0, 16(%rdi)
	je	.L37
	cmpq	$0, 24(%rdi)
	je	.L37
	testq	%rdx, %rdx
	movq	%r8, %rbx
	sete	%al
	testq	%r8, %r8
	sete	%r8b
	orb	%r8b, %al
	jne	.L37
	cmpq	$4160, %rcx
	ja	.L37
	movq	%rdi, %r15
	movq	%rsi, %rdi
	movq	%rcx, %r14
	movq	%rdx, %r12
	movq	%rsi, %rbp
	call	hia_runtime_statx_native_validate
	testl	%eax, %eax
	jne	.L37
	cmpq	$0, 96(%rbx)
	jne	.L37
	cmpq	$0, 104(%rbx)
	jne	.L37
	cmpq	$0, (%rbx)
	jne	.L37
	cmpq	$0, 64(%rbx)
	jne	.L37
	leaq	480(%rsp), %rax
	pxor	%xmm0, %xmm0
	movq	%rax, (%rsp)
	movq	%rax, %r13
	leaq	496(%rsp), %rax
	movaps	%xmm0, 480(%rsp)
	.p2align 5
	.p2align 4
	.p2align 3
.L38:
	movaps	%xmm0, (%rax)
	leaq	784(%rsp), %rcx
	addq	$32, %rax
	movaps	%xmm0, -16(%rax)
	cmpq	%rcx, %rax
	jne	.L38
	testq	%r14, %r14
	movl	$1, %esi
	movl	$4160, %edx
	movq	%r13, %rdi
	cmovne	%r14, %rsi
	movq	%rbp, 584(%rsp)
	movl	$-1, 600(%rsp)
	movl	$-1, 616(%rsp)
	movl	$-1, 632(%rsp)
	movl	$-1, 648(%rsp)
	movq	%r15, 576(%rsp)
	call	pc_map_grow
	movq	%rax, %rbp
	testq	%rax, %rax
	je	.L153
.L39:
	movq	%rbp, %r15
	movq	(%rsp), %rbp
	xorl	%ebx, %ebx
.L97:
	movslq	120(%rbp), %rdi
	testl	%edi, %edi
	js	.L96
	movl	%ebx, %eax
	pxor	%xmm0, %xmm0
	xorl	%esi, %esi
	xorl	%r10d, %r10d
	salq	$4, %rax
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	%rsi, %rdx
	movaps	%xmm0, 592(%rsp,%rax)
	movl	$3, %eax
	movl	$-1, 120(%rbp)
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L96:
	addl	$1, %ebx
	addq	$16, %rbp
	cmpl	$4, %ebx
	jne	.L97
	movq	480(%rsp), %rdi
	movq	%r15, %rbp
	testq	%rdi, %rdi
	je	.L98
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	496(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L98:
	movq	512(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 480(%rsp)
	movaps	%xmm0, 496(%rsp)
	testq	%rdi, %rdi
	je	.L99
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	528(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L99:
	movq	544(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 512(%rsp)
	movaps	%xmm0, 528(%rsp)
	testq	%rdi, %rdi
	je	.L34
	movq	560(%rsp), %rsi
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
	jmp	.L34
	.p2align 4,,10
	.p2align 3
.L37:
	movl	$4294967295, %ebp
.L34:
	addq	$792, %rsp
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
.L153:
	leaq	512(%rsp), %rax
	movl	$4240, %edx
	movl	$32, %esi
	movq	%rax, %rdi
	movq	%rax, 8(%rsp)
	call	pc_map_grow
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L39
	leaq	544(%rsp), %rax
	movl	$65536, %edx
	movl	$8, %esi
	movq	%rax, %rdi
	movq	%rax, 32(%rsp)
	call	pc_map_grow
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L39
	movq	488(%rsp), %rdx
	movq	%r12, %rcx
	testq	%r14, %r14
	je	.L43
	.p2align 4
	.p2align 4
	.p2align 3
.L42:
	movzbl	(%rcx,%rbp), %eax
	movb	%al, (%rdx,%rbp)
	addq	$1, %rbp
	cmpq	%rbp, %r14
	jne	.L42
.L43:
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$1, %edx
	movq	496(%rsp), %rax
	leaq	-8192(%rax), %rsi
	movq	480(%rsp), %rax
	leaq	4096(%rax), %rdi
	movl	$10, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L39
	movq	%rbx, 40(%rsp)
.L41:
	movq	536(%rsp), %rcx
	movq	568(%rsp), %r9
	movq	%r14, %rsi
	movq	552(%rsp), %rbx
	movq	520(%rsp), %rbp
	movq	%rcx, 16(%rsp)
	movq	488(%rsp), %rdi
	movq	%r9, 24(%rsp)
	movq	%rbx, %r8
	movq	%rbp, %rdx
	call	*(%r15)
	movl	$4294967280, %esi
	movq	16(%rsp), %rcx
	cmpq	%rsi, %rax
	je	.L154
	movl	$4294967248, %ebx
	cmpq	%rbx, %rax
	jne	.L89
	cmpq	$31, %rcx
	jbe	.L59
	movabsq	$3616443635283937096, %rax
	cmpq	%rax, 0(%rbp)
	jne	.L59
	cmpq	$0, 24(%rbp)
	jne	.L59
	movq	8(%rbp), %rax
	movq	16(%rbp), %rsi
	cmpq	$1, %rax
	je	.L155
	cmpq	$2, %rax
	jne	.L59
	movq	8(%rsp), %rdi
	movl	$4240, %edx
	call	pc_map_grow
	movq	%rax, %rbp
.L91:
	testq	%rbp, %rbp
	jne	.L39
	jmp	.L41
.L154:
	cmpq	$65536, 24(%rsp)
	jne	.L59
	leaq	256(%rbx), %rax
	leaq	384(%rbx), %rcx
	leaq	128(%rsp), %rdx
	.p2align 5
	.p2align 4
	.p2align 3
.L47:
	movdqu	(%rax), %xmm0
	addq	$16, %rax
	addq	$16, %rdx
	movaps	%xmm0, -16(%rdx)
	cmpq	%rcx, %rax
	jne	.L47
	movabsq	$3544386062401884232, %rax
	cmpq	%rax, 128(%rsp)
	jne	.L59
	movq	664(%rsp), %rax
	cmpq	$-1, %rax
	je	.L59
	addq	$1, %rax
	cmpq	%rax, 136(%rsp)
	jne	.L59
	leaq	208(%rsp), %rax
	leaq	256(%rsp), %rdx
.L50:
	movq	(%rax), %rbp
	testq	%rbp, %rbp
	jne	.L59
	addq	$8, %rax
	cmpq	%rax, %rdx
	jne	.L50
	movq	176(%rsp), %rax
	cmpq	$65536, %rax
	ja	.L59
	movl	$65536, %edi
	movq	184(%rsp), %rsi
	movq	%rdi, %rdx
	subq	%rax, %rdx
	cmpq	%rsi, %rdx
	jb	.L59
	movq	192(%rsp), %rdx
	cmpq	$65536, %rdx
	ja	.L59
	movq	200(%rsp), %rcx
	subq	%rdx, %rdi
	cmpq	%rcx, %rdi
	jb	.L59
	movq	144(%rsp), %rdi
	subq	$1, %rdi
	cmpq	$6, %rdi
	ja	.L59
	leaq	.L52(%rip), %r8
	movslq	(%r8,%rdi,4), %rdi
	addq	%r8, %rdi
	notrack jmp	*%rdi
	.section	.rodata
	.align 4
	.align 4
.L52:
	.long	.L58-.L52
	.long	.L57-.L52
	.long	.L56-.L52
	.long	.L55-.L52
	.long	.L54-.L52
	.long	.L53-.L52
	.long	.L51-.L52
	.text
	.p2align 4,,10
	.p2align 3
.L155:
	movq	32(%rsp), %rdi
	movl	$65536, %edx
	call	pc_map_grow
	movq	%rax, %rbp
	jmp	.L91
.L57:
	movq	152(%rsp), %r10
	movq	%r13, %rdi
	leaq	64(%r13), %r9
.L64:
	movl	120(%rdi), %r8d
	testl	%r8d, %r8d
	js	.L62
	cmpq	112(%rdi), %r10
	je	.L63
.L62:
	addq	$16, %rdi
	cmpq	%r9, %rdi
	jne	.L64
.L59:
	movl	$4294967295, %ebp
	jmp	.L39
.L89:
	leaq	-144(%rax), %rsi
	movl	$4294901615, %edi
	movq	40(%rsp), %rbx
	cmpq	%rsi, %rdi
	setb	%sil
	cmpq	%rax, %rcx
	setb	%cl
	orb	%sil, %cl
	jne	.L59
	movq	728(%rsp), %rsi
	movq	%rax, 680(%rsp)
	xorl	%eax, %eax
.L93:
	movq	%rax, %rdx
	salq	$4, %rdx
	cmpl	$0, 600(%rsp,%rdx)
	js	.L92
	addq	$1, %rsi
	movl	$1, %ecx
.L92:
	addq	$1, %rax
	cmpq	$4, %rax
	jne	.L93
	testb	%cl, %cl
	je	.L94
	movq	%rsi, 728(%rsp)
.L94:
	leaq	672(%rsp), %rsi
	movl	$28, %ecx
	movq	%rbx, %rdi
	movdqa	512(%rsp), %xmm0
	rep movsl
	movq	%rbp, (%rbx)
	movabsq	$3544424519723664200, %rax
	movups	%xmm0, 64(%rbx)
	movdqa	528(%rsp), %xmm0
	movq	%rbx, 96(%rbx)
	movq	%rax, 104(%rbx)
	xorl	%eax, %eax
	movups	%xmm0, 80(%rbx)
.L95:
	movq	8(%rsp), %rbx
	movb	$0, (%rbx,%rax)
	addq	$1, %rax
	cmpq	$32, %rax
	jne	.L95
	xorl	%ebp, %ebp
	jmp	.L39
.L53:
	movq	152(%rsp), %rbp
	orq	160(%rsp), %rbp
	orq	168(%rsp), %rbp
	jne	.L59
	cmpq	$24576, %rax
	jne	.L59
	leaq	-64(%rsi), %rax
	cmpq	$4096, %rax
	ja	.L59
	cmpq	$32768, %rdx
	jne	.L59
	cmpq	$256, %rcx
	jne	.L59
	movq	576(%rsp), %rax
	leaq	32768(%rbx), %rdx
	leaq	24576(%rbx), %rdi
	movl	$8, %r9d
	leaq	45056(%rbx), %r8
	call	*8(%rax)
	cmpq	$256, %rax
	cmovbe	%rax, %rbp
.L61:
	movq	%rax, 336(%rbx)
	movabsq	$3544385963617636424, %rax
	movq	%rax, 256(%rbx)
	movq	136(%rsp), %rax
	addq	$1, 688(%rsp)
	movq	%rbp, 344(%rbx)
	movq	%rax, 664(%rsp)
	jmp	.L41
.L58:
	orq	%rsi, %rax
	orq	%rdx, %rax
	orq	%rcx, %rax
	orq	152(%rsp), %rax
	orq	160(%rsp), %rax
	orq	168(%rsp), %rax
	movq	%rax, %rbp
	jne	.L59
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$257, %eax
	movw	$47, 256(%rsp)
	leaq	256(%rsp), %rsi
	movl	$524288, %edx
	movq	$-100, %rdi
.L152:
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	%rax, %rsi
	movq	%r13, %rdi
	call	directory_take
	addq	$1, 696(%rsp)
	jmp	.L61
.L51:
	movq	152(%rsp), %rbp
	orq	160(%rsp), %rbp
	orq	168(%rsp), %rbp
	jne	.L59
	cmpq	$24576, %rax
	jne	.L59
	cmpq	$16, %rsi
	jne	.L59
	cmpq	$36864, %rdx
	jne	.L59
	cmpq	$4096, %rcx
	jne	.L59
	movq	576(%rsp), %rax
	leaq	36864(%rbx), %rdx
	leaq	24576(%rbx), %rdi
	movl	$8, %r9d
	leaq	45056(%rbx), %r8
	call	*16(%rax)
	cmpq	$4096, %rax
	cmovbe	%rax, %rbp
	jmp	.L61
.L54:
	movq	152(%rsp), %r10
	movq	%r13, %rdi
	leaq	64(%r13), %r9
.L83:
	movl	120(%rdi), %r8d
	testl	%r8d, %r8d
	js	.L81
	cmpq	112(%rdi), %r10
	je	.L82
.L81:
	addq	$16, %rdi
	cmpq	%r9, %rdi
	jne	.L83
	jmp	.L59
.L56:
	orq	%rsi, %rax
	orq	%rdx, %rax
	orq	%rcx, %rax
	orq	160(%rsp), %rax
	orq	168(%rsp), %rax
	movq	%rax, %rbp
	jne	.L59
	movq	152(%rsp), %rsi
	movq	%r13, %rcx
	xorl	%eax, %eax
.L67:
	movl	120(%rcx), %edx
	testl	%edx, %edx
	js	.L65
	cmpq	112(%rcx), %rsi
	je	.L156
.L65:
	addl	$1, %eax
	addq	$16, %rcx
	cmpl	$4, %eax
	jne	.L67
	movq	$-9, %rax
.L66:
	addq	$1, 720(%rsp)
	jmp	.L61
.L55:
	movq	152(%rsp), %r9
	movq	%r13, %rdi
	leaq	64(%r13), %r8
.L70:
	movl	120(%rdi), %r10d
	testl	%r10d, %r10d
	js	.L68
	cmpq	112(%rdi), %r9
	je	.L69
.L68:
	addq	$16, %rdi
	cmpq	%r8, %rdi
	jne	.L70
	jmp	.L59
.L69:
	orq	%rsi, %rax
	orq	160(%rsp), %rax
	orq	168(%rsp), %rax
	jne	.L59
	cmpq	$20640, %rdx
	jne	.L59
	cmpq	$80, %rcx
	jne	.L59
	movq	576(%rsp), %rdx
	movq	584(%rsp), %rsi
	leaq	256(%rsp), %r12
	movq	24(%rdx), %rdi
.L71:
	movb	$0, (%r12,%rax)
	addq	$1, %rax
	cmpq	$224, %rax
	jne	.L71
	pushq	$224
	movl	%r10d, %ecx
	xorl	%edx, %edx
	xorl	%r9d, %r9d
	pushq	%r12
	xorl	%r8d, %r8d
	call	runtime_statx_metadata_native
	popq	%rdx
	popq	%rcx
	cmpq	$224, %rax
	jne	.L59
	movabsq	$3544423398804441680, %rax
	cmpq	%rax, 256(%rsp)
	jne	.L59
	movq	264(%rsp), %rcx
	cmpq	$1, %rcx
	ja	.L59
	movq	280(%rsp), %rdx
	cmpq	$1, %rdx
	ja	.L59
	movq	456(%rsp), %rax
	orq	464(%rsp), %rax
	orq	472(%rsp), %rax
	jne	.L59
	subq	$1, %rcx
	movq	272(%rsp), %rax
	je	.L157
	testq	%rax, %rax
	jne	.L59
	movq	432(%rsp), %rsi
	movq	448(%rsp), %rcx
	testq	%rdx, %rdx
	je	.L158
	movq	312(%rsp), %rdi
	movq	408(%rsp), %rdx
	shrq	$32, %rsi
	shrq	$32, %rcx
	orq	416(%rsp), %rdx
	orq	424(%rsp), %rdx
	andl	$4294901760, %edi
	orq	%rdi, %rdx
	movl	324(%rsp), %edi
	orq	%rdi, %rdx
	movl	308(%rsp), %edi
	orq	%rdi, %rdx
	movl	348(%rsp), %edi
	orq	%rdi, %rdx
	movl	372(%rsp), %edi
	orq	%rdi, %rdx
	movl	388(%rsp), %edi
	orq	%rdi, %rdx
	movl	404(%rsp), %edi
	orq	%rdi, %rdx
	orq	%rsi, %rdx
	orq	%rcx, %rdx
	jne	.L59
.L77:
	movq	312(%rsp), %rdx
	xorl	%ebp, %ebp
	movdqa	288(%rsp), %xmm0
	movq	304(%rsp), %xmm2
	movq	376(%rsp), %xmm1
	movhps	336(%rsp), %xmm2
	movaps	%xmm2, 80(%rsp)
	movq	%rdx, %rsi
	movd	%edx, %xmm4
	movaps	%xmm0, 48(%rsp)
	movhps	384(%rsp), %xmm1
	shrq	$32, %rsi
	movaps	%xmm1, 96(%rsp)
	movq	392(%rsp), %xmm0
	movhps	400(%rsp), %xmm0
	movq	%rsi, %xmm3
	movaps	%xmm0, 112(%rsp)
	punpcklqdq	%xmm4, %xmm3
	movaps	%xmm3, 64(%rsp)
.L80:
	movzbl	48(%rsp,%rbp), %edx
	movb	%dl, 20640(%rbx,%rbp)
	addq	$1, %rbp
	cmpq	$80, %rbp
	jne	.L80
.L86:
	addq	$1, 704(%rsp)
	jmp	.L61
.L63:
	cmpq	$722944, 160(%rsp)
	jne	.L59
	orq	%rcx, %rdx
	orq	168(%rsp), %rdx
	movq	%rdx, %rbp
	jne	.L59
	cmpq	$16384, %rax
	jne	.L59
	leaq	-1(%rsi), %rax
	cmpq	$4096, %rax
	ja	.L59
	leaq	16384(%rbx), %rdi
	call	pc_cstring
	testl	%eax, %eax
	je	.L59
	movslq	%r8d, %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$257, %eax
	leaq	16384(%rbx), %rsi
	movl	$722944, %edx
	jmp	.L152
.L82:
	cmpq	$256, 160(%rsp)
	jne	.L59
	cmpq	$0, 168(%rsp)
	setne	%dil
	cmpq	$12288, %rax
	setne	%al
	orl	%edi, %eax
	leaq	-1(%rsi), %rdi
	cmpq	$4096, %rdi
	seta	%dil
	orl	%edi, %eax
	cmpq	$20480, %rdx
	setne	%dl
	orb	%dl, %al
	jne	.L59
	cmpq	$80, %rcx
	jne	.L59
	leaq	12288(%rbx), %rdi
	leaq	12288(%rbx), %rdx
	call	pc_cstring
	testl	%eax, %eax
	je	.L59
	xorl	%eax, %eax
	leaq	256(%rsp), %r12
.L85:
	movb	$0, (%r12,%rax)
	addq	$1, %rax
	cmpq	$144, %rax
	jne	.L85
	movslq	%r8d, %rdi
	movq	%rdx, %rsi
	movl	$256, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$262, %eax
	movq	%r12, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L86
	movq	280(%rsp), %rdx
	movdqa	256(%rsp), %xmm0
	movq	272(%rsp), %xmm2
	movq	344(%rsp), %xmm1
	movhps	304(%rsp), %xmm2
	movaps	%xmm2, 80(%rsp)
	movq	%rdx, %rsi
	movd	%edx, %xmm4
	movq	192(%rsp), %rdx
	movaps	%xmm0, 48(%rsp)
	shrq	$32, %rsi
	movq	360(%rsp), %xmm0
	movhps	352(%rsp), %xmm1
	movaps	%xmm1, 96(%rsp)
	movq	%rsi, %xmm3
	movhps	368(%rsp), %xmm0
	addq	%rbx, %rdx
	movaps	%xmm0, 112(%rsp)
	punpcklqdq	%xmm4, %xmm3
	movaps	%xmm3, 64(%rsp)
.L87:
	movzbl	48(%rsp,%rbp), %ecx
	movb	%cl, (%rdx,%rbp)
	addq	$1, %rbp
	cmpq	$80, %rbp
	jne	.L87
	jmp	.L86
.L156:
	addq	$7, %rax
	pxor	%xmm0, %xmm0
	xorl	%esi, %esi
	movslq	%edx, %rdi
	salq	$4, %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movaps	%xmm0, 480(%rsp,%rax)
	movq	%rsi, %rdx
	movl	$-1, 488(%rsp,%rax)
	movl	$3, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L66
.L158:
	orq	%rcx, %rsi
	orq	440(%rsp), %rsi
	je	.L77
	jmp	.L59
.L157:
	leaq	-1(%rax), %rdx
	cmpq	$4094, %rdx
	ja	.L59
	movl	$3, %edx
	jmp	.L74
	.p2align 5
.L160:
	addq	$1, %rdx
	cmpq	$25, %rdx
	je	.L159
.L74:
	movq	(%r12,%rdx,8), %rbp
	testq	%rbp, %rbp
	je	.L160
	jmp	.L59
.L159:
	negq	%rax
	jmp	.L86
	.size	directory_run, .-directory_run
	.p2align 4
	.globl	runtime_pool_profile_directory_run_native
	.type	runtime_pool_profile_directory_run_native, @function
runtime_pool_profile_directory_run_native:
	endbr64
	jmp	directory_run
	.size	runtime_pool_profile_directory_run_native, .-runtime_pool_profile_directory_run_native
	.p2align 4
	.globl	runtime_pool_profile_directory_result_free_native
	.type	runtime_pool_profile_directory_result_free_native, @function
runtime_pool_profile_directory_result_free_native:
	endbr64
	testq	%rdi, %rdi
	je	.L169
	pushq	%rbx
	movq	96(%rdi), %rax
	movq	%rdi, %rbx
	testq	%rax, %rax
	je	.L191
	cmpq	%rdi, %rax
	movl	$4294967295, %eax
	jne	.L162
	movabsq	$3544424519723664200, %rdx
	cmpq	%rdx, 104(%rdi)
	jne	.L162
	movq	64(%rdi), %rdi
	testq	%rdi, %rdi
	je	.L162
	testl	$4095, %edi
	jne	.L162
	movq	80(%rbx), %rsi
	cmpq	$12287, %rsi
	jbe	.L162
	testl	$4095, %esi
	jne	.L162
	movq	%rsi, %rcx
	addq	%rdi, %rcx
	jc	.L162
	movq	88(%rbx), %rcx
	leaq	-8192(%rsi), %rdx
	cmpq	%rcx, %rdx
	jb	.L162
	leaq	-4096(%rsi), %rdx
	movq	72(%rbx), %r8
	subq	%rcx, %rdx
	addq	%rdi, %rdx
	cmpq	%rdx, %r8
	jne	.L162
	cmpq	(%rbx), %r8
	jne	.L162
	cmpq	8(%rbx), %rcx
	jb	.L162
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
.L168:
	movups	%xmm0, (%rbx)
	addq	$32, %rbx
	movups	%xmm0, -16(%rbx)
	cmpq	%rax, %rbx
	jne	.L168
.L165:
	xorl	%eax, %eax
.L162:
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L191:
	movl	$4294967295, %eax
	cmpq	$0, 104(%rdi)
	jne	.L162
	cmpq	$0, (%rdi)
	jne	.L162
	cmpq	$0, 64(%rdi)
	je	.L165
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L169:
	movl	$4294967295, %eax
	ret
	.size	runtime_pool_profile_directory_result_free_native, .-runtime_pool_profile_directory_result_free_native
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
