	.file	"pool_profile_file_native_bridge.c"
	.text
	.p2align 4
	.type	file_take, @function
file_take:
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
	movl	128(%rcx,%rsi), %eax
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
	movq	184(%rcx), %rax
	cmpq	$-4097, %rax
	ja	.L4
	addq	$1, %rax
	pxor	%xmm0, %xmm0
	movq	%rax, 184(%rcx)
	movups	%xmm0, 120(%rcx,%rsi)
	movq	%rax, 120(%rcx,%rsi)
	movl	%edi, 128(%rcx,%rsi)
	ret
	.size	file_take, .-file_take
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
	cmpq	$134217728, %rdx
	movl	$134217728, %eax
	movl	$268435456, %edx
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
	.type	file_run, @function
file_run:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$808, %rsp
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
	cmpq	$0, 32(%rdi)
	je	.L32
	testq	%rdx, %rdx
	movq	%r9, %rbx
	sete	%al
	testq	%r9, %r9
	sete	%r9b
	orb	%r9b, %al
	jne	.L32
	cmpq	$134217728, %rcx
	ja	.L32
	movq	%rdi, %r15
	movq	%rsi, %rdi
	movq	%r8, %r12
	movq	%rcx, %r14
	movq	%rdx, %r13
	movq	%rsi, %rbp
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
	leaq	480(%rsp), %rax
	pxor	%xmm0, %xmm0
	leaq	784(%rsp), %rdx
	movq	%rax, 8(%rsp)
	movq	%rax, 16(%rsp)
	leaq	496(%rsp), %rax
	movaps	%xmm0, 480(%rsp)
	.p2align 4
	.p2align 4
	.p2align 3
.L33:
	movaps	%xmm0, (%rax)
	addq	$32, %rax
	movaps	%xmm0, -16(%rax)
	cmpq	%rdx, %rax
	jne	.L33
	movq	8(%rsp), %rax
	leaq	8(%rax), %rdx
.L34:
	movb	$0, 304(%rax)
	addq	$2, %rax
	movb	$0, 303(%rax)
	cmpq	%rdx, %rax
	jne	.L34
	testq	%r14, %r14
	movl	$1, %esi
	movq	8(%rsp), %rdi
	movl	$134217728, %edx
	cmovne	%r14, %rsi
	movq	%rbp, 584(%rsp)
	movl	$-1, 608(%rsp)
	movl	$-1, 624(%rsp)
	movl	$-1, 640(%rsp)
	movl	$-1, 656(%rsp)
	movq	%r15, 576(%rsp)
	movq	%r12, 592(%rsp)
	call	pc_map_grow
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L35
	movl	$134217728, %edx
	movl	$32, %esi
	leaq	512(%rsp), %rdi
	call	pc_map_grow
	leaq	512(%rsp), %r12
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L35
	leaq	544(%rsp), %rax
	movl	$268435456, %edx
	movl	$8, %esi
	movq	%rax, %rdi
	movq	%rax, 40(%rsp)
	call	pc_map_grow
	movq	%rax, %rbp
	testq	%rax, %rax
	jne	.L35
	movq	488(%rsp), %rdx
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
	movq	%rbx, %r13
	testq	%rax, %rax
	jne	.L35
.L37:
	movq	568(%rsp), %r9
	movq	536(%rsp), %rcx
	movq	%r14, %rsi
	movq	552(%rsp), %rbp
	movq	520(%rsp), %rbx
	movq	%r9, 32(%rsp)
	movq	488(%rsp), %rdi
	movq	%rcx, 24(%rsp)
	movq	%rbp, %r8
	movq	%rbx, %rdx
	call	*(%r15)
	movl	$4294967280, %ecx
	movq	32(%rsp), %r9
	cmpq	%rcx, %rax
	movq	24(%rsp), %rcx
	je	.L160
	movl	$4294967248, %esi
	cmpq	%rsi, %rax
	jne	.L93
	cmpq	$31, %rcx
	jbe	.L88
	movabsq	$3616443635283937096, %rax
	cmpq	%rax, (%rbx)
	jne	.L88
	cmpq	$0, 24(%rbx)
	jne	.L88
	movq	8(%rbx), %rax
	movq	16(%rbx), %rsi
	cmpq	$1, %rax
	je	.L161
	cmpq	$2, %rax
	jne	.L88
	movl	$134217728, %edx
	movq	%r12, %rdi
	call	pc_map_grow
	movq	%rax, %rbp
.L95:
	testq	%rbp, %rbp
	je	.L37
	.p2align 4
	.p2align 3
.L35:
	movq	%rbp, %r15
	movq	16(%rsp), %rbp
	xorl	%ebx, %ebx
.L101:
	movslq	128(%rbp), %rdi
	testl	%edi, %edi
	js	.L100
	movl	%ebx, %eax
	pxor	%xmm0, %xmm0
	xorl	%esi, %esi
	xorl	%r10d, %r10d
	salq	$4, %rax
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movq	%rsi, %rdx
	movups	%xmm0, 600(%rsp,%rax)
	movl	$3, %eax
	movl	$-1, 128(%rbp)
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
.L100:
	addl	$1, %ebx
	addq	$16, %rbp
	cmpl	$4, %ebx
	jne	.L101
	movq	480(%rsp), %rdi
	movq	%r15, %rbp
	testq	%rdi, %rdi
	je	.L102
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
.L102:
	movq	512(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 480(%rsp)
	movaps	%xmm0, 496(%rsp)
	testq	%rdi, %rdi
	je	.L103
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
.L103:
	movq	544(%rsp), %rdi
	pxor	%xmm0, %xmm0
	movaps	%xmm0, 512(%rsp)
	movaps	%xmm0, 528(%rsp)
	testq	%rdi, %rdi
	je	.L29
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
	jmp	.L29
	.p2align 4,,10
	.p2align 3
.L32:
	movl	$4294967295, %ebp
.L29:
	addq	$808, %rsp
	movq	%rbp, %rax
	popq	%rbx
	popq	%rbp
	popq	%r12
	popq	%r13
	popq	%r14
	popq	%r15
	ret
.L160:
	cmpq	$65535, %r9
	jbe	.L88
	leaq	256(%rbp), %rax
	leaq	384(%rbp), %rcx
	leaq	128(%rsp), %rdx
	.p2align 5
	.p2align 4
	.p2align 3
.L43:
	movdqu	(%rax), %xmm0
	addq	$16, %rax
	addq	$16, %rdx
	movaps	%xmm0, -16(%rdx)
	cmpq	%rcx, %rax
	jne	.L43
	movabsq	$3544386062435438664, %rax
	cmpq	%rax, 128(%rsp)
	jne	.L88
	movq	672(%rsp), %rax
	cmpq	$-1, %rax
	je	.L88
	addq	$1, %rax
	cmpq	%rax, 136(%rsp)
	jne	.L88
	leaq	208(%rsp), %rax
	leaq	256(%rsp), %rdx
.L46:
	movq	(%rax), %rbx
	testq	%rbx, %rbx
	jne	.L88
	addq	$8, %rax
	cmpq	%rax, %rdx
	jne	.L46
	movq	176(%rsp), %rax
	cmpq	%rax, %r9
	jb	.L88
	movq	%r9, %rdx
	movq	184(%rsp), %r10
	subq	%rax, %rdx
	cmpq	%r10, %rdx
	jb	.L88
	movq	192(%rsp), %rcx
	cmpq	%rcx, %r9
	jb	.L88
	movq	200(%rsp), %rdx
	subq	%rcx, %r9
	cmpq	%rdx, %r9
	jb	.L88
	movq	144(%rsp), %rsi
	subq	$1, %rsi
	cmpq	$9, %rsi
	ja	.L88
	leaq	.L48(%rip), %rdi
	movslq	(%rdi,%rsi,4), %rsi
	addq	%rdi, %rsi
	notrack jmp	*%rsi
	.section	.rodata
	.align 4
	.align 4
.L48:
	.long	.L57-.L48
	.long	.L56-.L48
	.long	.L55-.L48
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
.L161:
	movq	40(%rsp), %rdi
	movl	$268435456, %edx
	call	pc_map_grow
	movq	%rax, %rbp
	jmp	.L95
.L55:
	movq	8(%rsp), %rsi
	movq	152(%rsp), %r9
	leaq	64(%rsi), %r8
.L67:
	movslq	128(%rsi), %rdi
	testl	%edi, %edi
	js	.L65
	cmpq	120(%rsi), %r9
	je	.L66
.L65:
	addq	$16, %rsi
	cmpq	%rsi, %r8
	jne	.L67
.L88:
	movl	$4294967295, %ebp
	jmp	.L35
.L93:
	leaq	-176(%rax), %rsi
	movl	$4294901583, %edi
	movq	%rbx, %rdx
	movq	%r13, %rbx
	cmpq	%rsi, %rdi
	setb	%sil
	cmpq	%rax, %rcx
	setb	%cl
	orb	%sil, %cl
	jne	.L88
	movq	736(%rsp), %rsi
	movq	%rax, 688(%rsp)
	xorl	%eax, %eax
.L97:
	movq	%rax, %rdi
	salq	$4, %rdi
	cmpl	$0, 608(%rsp,%rdi)
	js	.L96
	addq	$1, %rsi
	movl	$1, %ecx
.L96:
	addq	$1, %rax
	cmpq	$4, %rax
	jne	.L97
	testb	%cl, %cl
	je	.L98
	movq	%rsi, 736(%rsp)
.L98:
	leaq	680(%rsp), %rsi
	movl	$28, %ecx
	movq	%rbx, %rdi
	movdqa	512(%rsp), %xmm0
	rep movsl
	movq	%rdx, (%rbx)
	movabsq	$3544424519723664200, %rax
	movups	%xmm0, 64(%rbx)
	movdqa	528(%rsp), %xmm0
	movq	%rbx, 96(%rbx)
	movq	%rax, 104(%rbx)
	xorl	%eax, %eax
	movups	%xmm0, 80(%rbx)
.L99:
	movb	$0, (%r12,%rax)
	addq	$1, %rax
	cmpq	$32, %rax
	jne	.L99
	xorl	%ebp, %ebp
	jmp	.L35
.L49:
	movq	8(%rsp), %rsi
	movq	152(%rsp), %r9
	leaq	64(%rsi), %r8
.L91:
	movslq	128(%rsi), %rdi
	testl	%edi, %edi
	js	.L89
	cmpq	120(%rsi), %r9
	je	.L90
.L89:
	addq	$16, %rsi
	cmpq	%rsi, %r8
	jne	.L91
	jmp	.L88
.L90:
	orq	%r10, %rax
	orq	168(%rsp), %rax
	orq	160(%rsp), %rax
	jne	.L88
	leaq	-1(%rdx), %rax
	cmpq	$16383, %rax
	seta	%al
	cmpq	$16385, %rcx
	setne	%cl
	orb	%cl, %al
	jne	.L88
	leaq	16385(%rbp), %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	xorl	%eax, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	addq	$1, 704(%rsp)
	testq	%rax, %rax
	js	.L63
	addq	%rax, 712(%rsp)
	movq	%rax, %rbx
.L63:
	movq	%rax, 336(%rbp)
	movabsq	$3544385963651190856, %rax
	movq	%rax, 256(%rbp)
	movq	136(%rsp), %rax
	addq	$1, 696(%rsp)
	movq	%rbx, 344(%rbp)
	movq	%rax, 672(%rsp)
	jmp	.L37
.L50:
	movq	152(%rsp), %rbx
	testq	%rbx, %rbx
	jne	.L88
	movq	160(%rsp), %rdi
	cmpq	$2, %rdi
	ja	.L88
	cmpq	$0, 168(%rsp)
	setne	%sil
	cmpq	$16384, %rax
	setne	%al
	orl	%esi, %eax
	leaq	-1(%r10), %rsi
	cmpq	$16384, %rsi
	seta	%sil
	orl	%esi, %eax
	cmpq	$8448, %rcx
	setne	%cl
	orb	%cl, %al
	jne	.L88
	cmpq	$32, %rdx
	jne	.L88
	movzbl	16384(%rbp), %eax
	cmpq	%rax, %rdi
	jne	.L88
	leaq	8448(%rbp), %rdx
	leaq	16384(%rbp), %rdi
	movq	%r10, %rsi
	movq	576(%rsp), %rax
	movl	$1184, %r9d
	leaq	32832(%rbp), %r8
	movl	$32, %ecx
	call	*16(%rax)
	addq	$1, 720(%rsp)
	cmpq	$32, %rax
	cmovbe	%rax, %rbx
	jmp	.L63
.L51:
	movq	152(%rsp), %rsi
	orq	160(%rsp), %rsi
	orq	168(%rsp), %rsi
	setne	%sil
	cmpq	$40000, %rax
	setne	%al
	orl	%esi, %eax
	leaq	-64(%r10), %rsi
	cmpq	$4096, %rsi
	seta	%sil
	orl	%esi, %eax
	cmpq	$45056, %rcx
	setne	%cl
	orb	%cl, %al
	jne	.L88
	cmpq	$256, %rdx
	jne	.L88
	leaq	45056(%rbp), %rdx
	leaq	40000(%rbp), %rdi
	movq	%r10, %rsi
	movq	576(%rsp), %rax
	movl	$8, %r9d
	leaq	48000(%rbp), %r8
	movl	$256, %ecx
	call	*8(%rax)
	cmpq	$256, %rax
	cmovbe	%rax, %rbx
	jmp	.L63
.L53:
	movq	8(%rsp), %rsi
	movq	152(%rsp), %r9
	leaq	64(%rsi), %r8
.L74:
	movl	128(%rsi), %edi
	testl	%edi, %edi
	js	.L72
	cmpq	120(%rsi), %r9
	je	.L73
.L72:
	addq	$16, %rsi
	cmpq	%r8, %rsi
	jne	.L74
	jmp	.L88
.L57:
	orq	%r10, %rax
	orq	152(%rsp), %rax
	orq	160(%rsp), %rax
	orq	168(%rsp), %rax
	jne	.L88
	cmpq	$8480, %rcx
	setne	%al
	cmpq	$24, %rdx
	setne	%dl
	orb	%dl, %al
	jne	.L88
	xorl	%esi, %esi
	pxor	%xmm0, %xmm0
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$228, %eax
	movl	$1, %edi
	xorl	%edx, %edx
	movq	%rsi, 272(%rsp)
	leaq	48(%rsp), %rsi
	movaps	%xmm0, 256(%rsp)
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	728(%rsp), %rcx
	addq	$1, %rcx
	testq	%rax, %rax
	jne	.L60
	movq	48(%rsp), %rax
	testq	%rax, %rax
	js	.L108
	movq	56(%rsp), %rsi
	cmpq	$999999999, %rsi
	ja	.L108
	movl	$1000000000, %edx
	movq	%rsi, %rdi
	movq	%rcx, 728(%rsp)
	mulq	%rdx
	sarq	$63, %rdi
	addq	%rsi, %rax
	adcq	%rdi, %rdx
	movq	%rax, 256(%rsp)
	xorl	%eax, %eax
	movq	%rdx, 264(%rsp)
	movq	592(%rsp), %rdx
	testq	%rdx, %rdx
	je	.L61
	movq	(%rdx), %rax
.L61:
	movq	%rax, 272(%rsp)
	movq	192(%rsp), %rax
	xorl	%edx, %edx
	addq	%rbp, %rax
.L62:
	movzbl	256(%rsp,%rdx), %ecx
	movb	%cl, (%rax,%rdx)
	addq	$1, %rdx
	cmpq	$24, %rdx
	jne	.L62
	jmp	.L105
.L108:
	movq	$-75, %rax
.L60:
	movq	%rcx, 728(%rsp)
	xorl	%edx, %edx
	movq	%rax, %rbx
.L105:
	movq	%rbx, %rax
	movq	%rdx, %rbx
	jmp	.L63
.L47:
	movq	152(%rsp), %rsi
	orq	160(%rsp), %rsi
	orq	168(%rsp), %rsi
	setne	%sil
	cmpq	$40000, %rax
	setne	%al
	orl	%esi, %eax
	cmpq	$16, %r10
	setne	%sil
	orl	%esi, %eax
	cmpq	$55296, %rcx
	setne	%cl
	orb	%cl, %al
	jne	.L88
	cmpq	$4096, %rdx
	jne	.L88
	movq	576(%rsp), %rax
	leaq	55296(%rbp), %rdx
	leaq	40000(%rbp), %rdi
	movl	$8, %r9d
	leaq	48000(%rbp), %r8
	movl	$4096, %ecx
	movl	$16, %esi
	call	*24(%rax)
	cmpq	$4096, %rax
	cmovbe	%rax, %rbx
	jmp	.L63
.L56:
	orq	%r10, %rax
	orq	%rcx, %rax
	orq	%rdx, %rax
	orq	152(%rsp), %rax
	orq	160(%rsp), %rax
	orq	168(%rsp), %rax
	movq	%rax, %rbx
	jne	.L88
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$257, %eax
	movw	$47, 256(%rsp)
	leaq	256(%rsp), %rsi
	movl	$524288, %edx
	movq	$-100, %rdi
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	8(%rsp), %rdi
	movq	%rax, %rsi
	call	file_take
	jmp	.L63
.L66:
	movq	160(%rsp), %rsi
	movq	%rsi, %r11
	andq	$-65537, %rsi
	cmpq	$657408, %rsi
	jne	.L88
	orq	%rdx, %rcx
	orq	168(%rsp), %rcx
	leaq	-1(%r10), %r8
	jne	.L88
	cmpq	$49152, %rax
	setne	%al
	cmpq	$4096, %r8
	seta	%dl
	orb	%dl, %al
	jne	.L88
	leaq	49152(%rbp), %rsi
	cmpb	$0, 49151(%rbp,%r10)
	jne	.L88
	xorl	%eax, %eax
	jmp	.L68
.L69:
	cmpb	$0, 49151(%rbp,%rax)
	je	.L88
.L68:
	addq	$1, %rax
	cmpq	%r10, %rax
	jb	.L69
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$257, %eax
	movq	%r11, %rdx
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	movq	8(%rsp), %rdi
	movq	%rax, %rsi
	call	file_take
	jmp	.L63
.L52:
	movq	8(%rsp), %rsi
	movq	152(%rsp), %r9
	leaq	64(%rsi), %r8
.L85:
	movslq	128(%rsi), %rdi
	testl	%edi, %edi
	js	.L83
	cmpq	120(%rsi), %r9
	je	.L84
.L83:
	addq	$16, %rsi
	cmpq	%r8, %rsi
	jne	.L85
	jmp	.L88
.L84:
	orq	%r10, %rax
	orq	%rcx, %rax
	orq	%rdx, %rax
	orq	160(%rsp), %rax
	orq	168(%rsp), %rax
	movq	%rax, %rbx
	jne	.L88
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$193, %eax
	movdqa	.LC0(%rip), %xmm0
	leaq	256(%rsp), %rsi
	movq	%rbx, %rdx
	movl	$7959657, 272(%rsp)
	movaps	%xmm0, 256(%rsp)
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L63
.L54:
	orq	%r10, %rax
	orq	%rcx, %rax
	orq	%rdx, %rax
	orq	160(%rsp), %rax
	orq	168(%rsp), %rax
	movq	%rax, %rbx
	jne	.L88
	movq	152(%rsp), %rsi
	movq	8(%rsp), %rcx
	xorl	%eax, %eax
.L71:
	movl	128(%rcx), %edx
	testl	%edx, %edx
	js	.L70
	cmpq	120(%rcx), %rsi
	je	.L162
.L70:
	addl	$1, %eax
	addq	$16, %rcx
	cmpl	$4, %eax
	jne	.L71
	movq	$-9, %rax
	jmp	.L63
.L73:
	orq	%r10, %rax
	orq	168(%rsp), %rax
	orq	160(%rsp), %rax
	jne	.L88
	cmpq	$80, %rdx
	setne	%al
	cmpq	$8320, %rcx
	setne	%dl
	orb	%dl, %al
	jne	.L88
	movq	576(%rsp), %rax
	leaq	256(%rsp), %rcx
	movq	584(%rsp), %rsi
	movq	%rcx, 24(%rsp)
	movq	32(%rax), %rax
.L75:
	movq	24(%rsp), %rcx
	movb	$0, (%rcx,%rbx)
	addq	$1, %rbx
	cmpq	$224, %rbx
	jne	.L75
	pushq	$224
	xorl	%edx, %edx
	xorl	%r9d, %r9d
	xorl	%r8d, %r8d
	pushq	%rcx
	movl	%edi, %ecx
	movq	%rax, %rdi
	call	runtime_statx_metadata_native
	popq	%rdx
	popq	%rcx
	cmpq	$224, %rax
	jne	.L88
	movabsq	$3544423398804441680, %rax
	cmpq	%rax, 256(%rsp)
	jne	.L88
	movq	264(%rsp), %rcx
	cmpq	$1, %rcx
	ja	.L88
	movq	280(%rsp), %rdx
	cmpq	$1, %rdx
	ja	.L88
	movq	456(%rsp), %rax
	orq	464(%rsp), %rax
	orq	472(%rsp), %rax
	jne	.L88
	subq	$1, %rcx
	movq	272(%rsp), %rax
	je	.L163
	testq	%rax, %rax
	jne	.L88
	movq	432(%rsp), %rsi
	movq	448(%rsp), %rcx
	testq	%rdx, %rdx
	je	.L164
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
	jne	.L88
.L81:
	movq	312(%rsp), %rdx
	xorl	%ebx, %ebx
	movdqa	288(%rsp), %xmm0
	movq	304(%rsp), %xmm2
	movq	376(%rsp), %xmm1
	movhps	336(%rsp), %xmm2
	movaps	%xmm2, 80(%rsp)
	movq	%rdx, %rcx
	movd	%edx, %xmm4
	movaps	%xmm0, 48(%rsp)
	movhps	384(%rsp), %xmm1
	shrq	$32, %rcx
	movaps	%xmm1, 96(%rsp)
	movq	392(%rsp), %xmm0
	movhps	400(%rsp), %xmm0
	movq	%rcx, %xmm3
	movaps	%xmm0, 112(%rsp)
	punpcklqdq	%xmm4, %xmm3
	movaps	%xmm3, 64(%rsp)
.L82:
	movzbl	48(%rsp,%rbx), %edx
	movb	%dl, 8320(%rbp,%rbx)
	addq	$1, %rbx
	cmpq	$80, %rbx
	jne	.L82
	jmp	.L63
.L162:
	addq	$7, %rax
	pxor	%xmm0, %xmm0
	xorl	%esi, %esi
	movslq	%edx, %rdi
	salq	$4, %rax
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movups	%xmm0, 488(%rsp,%rax)
	movq	%rsi, %rdx
	movl	$-1, 496(%rsp,%rax)
	movl	$3, %eax
#APP
# 37 "/home/qian-qi/hia-rewrite-20261205-2c241863-pool-profile-capability-v1/capability-images-v3/source/pool_profile_native_support.h" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L63
.L164:
	orq	%rcx, %rsi
	orq	440(%rsp), %rsi
	je	.L81
	jmp	.L88
.L163:
	leaq	-1(%rax), %rdx
	cmpq	$4094, %rdx
	ja	.L88
	movl	$3, %edx
	jmp	.L78
	.p2align 5
.L166:
	addq	$1, %rdx
	cmpq	$25, %rdx
	je	.L165
.L78:
	movq	24(%rsp), %rcx
	movq	(%rcx,%rdx,8), %rbx
	testq	%rbx, %rbx
	je	.L166
	jmp	.L88
.L165:
	negq	%rax
	jmp	.L63
	.size	file_run, .-file_run
	.p2align 4
	.globl	runtime_pool_profile_file_run_native
	.type	runtime_pool_profile_file_run_native, @function
runtime_pool_profile_file_run_native:
	endbr64
	jmp	file_run
	.size	runtime_pool_profile_file_run_native, .-runtime_pool_profile_file_run_native
	.p2align 4
	.globl	runtime_pool_profile_file_result_free_native
	.type	runtime_pool_profile_file_result_free_native, @function
runtime_pool_profile_file_result_free_native:
	endbr64
	testq	%rdi, %rdi
	je	.L175
	pushq	%rbx
	movq	96(%rdi), %rax
	movq	%rdi, %rbx
	testq	%rax, %rax
	je	.L197
	cmpq	%rdi, %rax
	movl	$4294967295, %eax
	jne	.L168
	movabsq	$3544424519723664200, %rdx
	cmpq	%rdx, 104(%rdi)
	jne	.L168
	movq	64(%rdi), %rdi
	testq	%rdi, %rdi
	je	.L168
	testl	$4095, %edi
	jne	.L168
	movq	80(%rbx), %rsi
	cmpq	$12287, %rsi
	jbe	.L168
	testl	$4095, %esi
	jne	.L168
	movq	%rsi, %rcx
	addq	%rdi, %rcx
	jc	.L168
	movq	88(%rbx), %rcx
	leaq	-8192(%rsi), %rdx
	cmpq	%rcx, %rdx
	jb	.L168
	leaq	-4096(%rsi), %rdx
	movq	72(%rbx), %r8
	subq	%rcx, %rdx
	addq	%rdi, %rdx
	cmpq	%rdx, %r8
	jne	.L168
	cmpq	(%rbx), %r8
	jne	.L168
	cmpq	8(%rbx), %rcx
	jb	.L168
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
.L174:
	movups	%xmm0, (%rbx)
	addq	$32, %rbx
	movups	%xmm0, -16(%rbx)
	cmpq	%rax, %rbx
	jne	.L174
.L171:
	xorl	%eax, %eax
.L168:
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L197:
	movl	$4294967295, %eax
	cmpq	$0, 104(%rdi)
	jne	.L168
	cmpq	$0, (%rdi)
	jne	.L168
	cmpq	$0, 64(%rdi)
	je	.L171
	popq	%rbx
	ret
	.p2align 4,,10
	.p2align 3
.L175:
	movl	$4294967295, %eax
	ret
	.size	runtime_pool_profile_file_result_free_native, .-runtime_pool_profile_file_result_free_native
	.section	.rodata.cst16,"aM",@progbits,16
	.align 16
.LC0:
	.quad	8751735916204352883
	.quad	7811883199287616302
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
