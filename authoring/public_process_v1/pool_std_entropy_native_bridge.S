	.file	"pool_std_entropy_native_bridge.c"
	.text
	.p2align 4
	.type	se_map, @function
se_map:
	pushq	%r12
	movl	$34, %r10d
	movq	%rsi, %r12
	xorl	%r9d, %r9d
	pushq	%rbp
	movq	%rdi, %rbp
	xorl	%edi, %edi
	movq	$-1, %r8
	pushq	%rbx
	movl	$9, %eax
	movl	$12288, %esi
	movq	%rdi, %rdx
#APP
# 24 "/home/qq/hia-pool-core-spawn-20261206-2c241863-v1/rng-entropy-source-v5/pool_std_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
	cmpq	$-4096, %rax
	ja	.L5
	movq	%rax, %rbx
	leaq	4096(%rax), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$10, %eax
	movl	$4096, %esi
	movl	$3, %edx
#APP
# 24 "/home/qq/hia-pool-core-spawn-20261206-2c241863-v1/rng-entropy-source-v5/pool_std_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L8
	movq	%rbx, 0(%rbp)
	subq	%r12, %rbx
	leaq	8192(%rbx), %rax
	movq	$12288, 16(%rbp)
	movq	%rax, 8(%rbp)
	movl	$1, %eax
	movq	%r12, 24(%rbp)
	popq	%rbx
	popq	%rbp
	popq	%r12
	ret
	.p2align 4,,10
	.p2align 3
.L8:
	movl	$11, %eax
	movq	%rbx, %rdi
	movl	$12288, %esi
	xorl	%edx, %edx
#APP
# 24 "/home/qq/hia-pool-core-spawn-20261206-2c241863-v1/rng-entropy-source-v5/pool_std_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
.L5:
	popq	%rbx
	xorl	%eax, %eax
	popq	%rbp
	popq	%r12
	ret
	.size	se_map, .-se_map
	.p2align 4
	.type	se_once_finish, @function
se_once_finish:
	movl	16(%rdi), %eax
	testl	%eax, %eax
	je	.L12
	movq	(%rdi), %rdx
	movl	24(%rdx), %eax
	leaq	24(%rdx), %rcx
	andl	$-5, %eax
	cmpl	$1, %eax
	jne	.L12
	movl	8(%rdi), %eax
	testl	%esi, %esi
	je	.L22
	testl	%eax, %eax
	jns	.L12
.L14:
	pushq	%rbx
	movl	$0, 16(%rdi)
	movq	%rcx, %rdi
	xchgl	(%rcx), %esi
	movl	%esi, %ebx
	andl	$4, %esi
	je	.L15
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$202, %eax
	movl	$129, %esi
	movl	$2147483647, %edx
#APP
# 24 "/home/qq/hia-pool-core-spawn-20261206-2c241863-v1/rng-entropy-source-v5/pool_std_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
.L15:
	movl	%ebx, %esi
	xorl	%eax, %eax
	popq	%rbx
	andl	$-5, %esi
	cmpl	$1, %esi
	sete	%al
	ret
	.p2align 4,,10
	.p2align 3
.L22:
	testl	%eax, %eax
	js	.L12
	cmpl	$-1, 28(%rdx)
	je	.L23
.L12:
	xorl	%eax, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L23:
	movl	%eax, 28(%rdx)
	movl	%eax, 12(%rdi)
	movl	$-1, 8(%rdi)
	jmp	.L14
	.size	se_once_finish, .-se_once_finish
	.p2align 4
	.globl	runtime_pool_std_entropy_anchor_validate_native
	.hidden	runtime_pool_std_entropy_anchor_validate_native
	.type	runtime_pool_std_entropy_anchor_validate_native, @function
runtime_pool_std_entropy_anchor_validate_native:
	testq	%rdi, %rdi
	je	.L31
	movq	%rdi, %rdx
	andl	$7, %edx
	jne	.L31
	cmpq	(%rdi), %rdi
	jne	.L31
	movabsq	$3544406871770288200, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L31
	leaq	32(%rdi), %rax
	addq	$64, %rdi
	jmp	.L26
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L33:
	addq	$1, %rax
	cmpq	%rdi, %rax
	je	.L24
.L26:
	cmpb	$0, (%rax)
	je	.L33
.L31:
	movl	$4294967295, %edx
.L24:
	movq	%rdx, %rax
	ret
	.size	runtime_pool_std_entropy_anchor_validate_native, .-runtime_pool_std_entropy_anchor_validate_native
	.p2align 4
	.globl	runtime_pool_std_entropy_anchor_init_native
	.hidden	runtime_pool_std_entropy_anchor_init_native
	.type	runtime_pool_std_entropy_anchor_init_native, @function
runtime_pool_std_entropy_anchor_init_native:
	testq	%rdi, %rdi
	je	.L47
	movq	%rdi, %rcx
	andl	$7, %ecx
	jne	.L47
	movq	(%rdi), %rax
	testq	%rax, %rax
	jne	.L36
	leaq	64(%rdi), %rdx
	movq	%rdi, %rax
	cmpq	$0, 8(%rdi)
	je	.L39
	jmp	.L47
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L52:
	addq	$1, %rax
	cmpq	%rdx, %rax
	je	.L51
.L39:
	cmpb	$0, (%rax)
	je	.L52
.L47:
	movl	$4294967295, %ecx
.L34:
	movq	%rcx, %rax
	ret
	.p2align 4,,10
	.p2align 3
.L36:
	cmpq	%rax, %rdi
	jne	.L47
	movabsq	$3544406871770288200, %rax
	cmpq	%rax, 8(%rdi)
	jne	.L47
	leaq	32(%rdi), %rax
	addq	$64, %rdi
	jmp	.L38
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L53:
	addq	$1, %rax
	cmpq	%rax, %rdi
	je	.L34
.L38:
	cmpb	$0, (%rax)
	je	.L53
	jmp	.L47
	.p2align 4,,10
	.p2align 3
.L51:
	movabsq	$3544406871770288200, %rax
	movq	%rdi, (%rdi)
	movq	%rax, 8(%rdi)
	movabsq	$4294967297, %rax
	movq	%rax, 16(%rdi)
	movabsq	$-4294967293, %rax
	movq	%rax, 24(%rdi)
	jmp	.L34
	.size	runtime_pool_std_entropy_anchor_init_native, .-runtime_pool_std_entropy_anchor_init_native
	.p2align 4
	.globl	runtime_pool_std_entropy_native
	.hidden	runtime_pool_std_entropy_native
	.type	runtime_pool_std_entropy_native, @function
runtime_pool_std_entropy_native:
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%rbp
	pushq	%rbx
	subq	$344, %rsp
	testq	%rdi, %rdi
	je	.L156
	testq	%rsi, %rsi
	je	.L156
	movq	%rsi, %rbx
	andl	$7, %ebx
	jne	.L156
	cmpq	(%rsi), %rsi
	jne	.L156
	movabsq	$3544406871770288200, %rax
	cmpq	%rax, 8(%rsi)
	jne	.L156
	movq	%rcx, %r8
	leaq	32(%rsi), %rax
	leaq	64(%rsi), %rcx
	jmp	.L56
	.p2align 4
	.p2align 4,,10
	.p2align 3
.L278:
	addq	$1, %rax
	cmpq	%rcx, %rax
	je	.L277
.L56:
	cmpb	$0, (%rax)
	je	.L278
	.p2align 4
	.p2align 3
.L156:
	movl	$4294967295, %ebx
.L54:
	addq	$344, %rsp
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
.L277:
	testq	%r8, %r8
	je	.L146
	testq	%rdx, %rdx
	je	.L156
.L146:
	cmpq	$79, %r8
	jbe	.L152
	pxor	%xmm0, %xmm0
	movq	%rsi, 80(%rsp)
	movq	%rdi, %r14
	movl	$64, %esi
	leaq	112(%rsp), %rdi
	movq	%rdx, 8(%rsp)
	leaq	144(%rsp), %rbp
	movq	$-1, 88(%rsp)
	movq	$0, 96(%rsp)
	movaps	%xmm0, 112(%rsp)
	movaps	%xmm0, 128(%rsp)
	movaps	%xmm0, 144(%rsp)
	movaps	%xmm0, 160(%rsp)
	movaps	%xmm0, 176(%rsp)
	movaps	%xmm0, 192(%rsp)
	call	se_map
	testl	%eax, %eax
	jne	.L58
.L273:
	leaq	176(%rsp), %r12
.L272:
	leaq	208(%rsp), %r13
.L60:
	movl	$4294967292, %ebx
.L59:
	movslq	88(%rsp), %rdi
	testl	%edi, %edi
	js	.L94
.L111:
	xorl	%esi, %esi
	movl	$-1, 88(%rsp)
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$3, %eax
	movq	%rsi, %rdx
#APP
# 24 "/home/qq/hia-pool-core-spawn-20261206-2c241863-v1/rng-entropy-source-v5/pool_std_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
.L94:
	movl	96(%rsp), %esi
	testl	%esi, %esi
	jne	.L144
.L112:
	movq	176(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L138
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	192(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 24 "/home/qq/hia-pool-core-spawn-20261206-2c241863-v1/rng-entropy-source-v5/pool_std_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
.L138:
	movq	%r12, %rax
.L139:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%r13, %rax
	jne	.L139
	movq	144(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L140
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	160(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 24 "/home/qq/hia-pool-core-spawn-20261206-2c241863-v1/rng-entropy-source-v5/pool_std_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
.L140:
	movq	%rbp, %rax
.L141:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%r12, %rax
	jne	.L141
	movq	112(%rsp), %rdi
	testq	%rdi, %rdi
	je	.L142
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$11, %eax
	movq	128(%rsp), %rsi
	xorl	%edx, %edx
#APP
# 24 "/home/qq/hia-pool-core-spawn-20261206-2c241863-v1/rng-entropy-source-v5/pool_std_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
.L142:
	leaq	112(%rsp), %rax
.L143:
	movb	$0, (%rax)
	addq	$2, %rax
	movb	$0, -1(%rax)
	cmpq	%rbp, %rax
	jne	.L143
	jmp	.L54
	.p2align 4,,10
	.p2align 3
.L58:
	movl	$80, %esi
	movq	%rbp, %rdi
	call	se_map
	testl	%eax, %eax
	je	.L273
	leaq	176(%rsp), %r12
	movl	$4096, %esi
	movq	%r12, %rdi
	call	se_map
	testl	%eax, %eax
	je	.L272
	movq	120(%rsp), %rax
	xorl	%ecx, %ecx
	movabsq	$3544422264933077064, %rsi
	.p2align 5
	.p2align 4
	.p2align 3
.L61:
	movq	%rsi, %rdx
	addq	$1, %rax
	shrq	%cl, %rdx
	addl	$8, %ecx
	movb	%dl, -1(%rax)
	cmpl	$64, %ecx
	jne	.L61
	movq	120(%rsp), %rax
	xorl	%ecx, %ecx
	addq	$8, %rax
	.p2align 5
	.p2align 4
	.p2align 3
.L62:
	movl	$16, %edx
	addq	$1, %rax
	shrq	%cl, %rdx
	addl	$8, %ecx
	movb	%dl, -1(%rax)
	cmpl	$64, %ecx
	jne	.L62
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
# 24 "/home/qq/hia-pool-core-spawn-20261206-2c241863-v1/rng-entropy-source-v5/pool_std_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
	testq	%rax, %rax
	jne	.L272
	movq	%rbx, 32(%rsp)
	leaq	208(%rsp), %r13
	movq	%r12, 16(%rsp)
	movq	%rbp, %r12
.L121:
	movq	168(%rsp), %rcx
	movq	200(%rsp), %r9
	movq	184(%rsp), %r8
	movq	152(%rsp), %rdx
	movq	136(%rsp), %rsi
	movq	120(%rsp), %rdi
	call	*%r14
	movl	$4294967280, %ecx
	cmpq	%rcx, %rax
	jne	.L63
	movq	184(%rsp), %rbx
	movq	%r13, %rax
	leaq	256(%rbx), %rbp
	movq	%rbp, %rdx
	.p2align 5
	.p2align 4
	.p2align 3
.L64:
	movzbl	(%rdx), %ecx
	addq	$1, %rax
	addq	$1, %rdx
	movb	%cl, -1(%rax)
	leaq	336(%rsp), %rcx
	cmpq	%rax, %rcx
	jne	.L64
	movabsq	$3544429961514471496, %rax
	cmpq	%rax, 208(%rsp)
	jne	.L270
	cmpq	$0, 216(%rsp)
	je	.L270
	movq	248(%rsp), %rax
	orq	256(%rsp), %rax
	orq	264(%rsp), %rax
	jne	.L270
	leaq	80(%r13), %rax
.L68:
	cmpq	$0, (%rax)
	jne	.L270
	addq	$8, %rax
	leaq	336(%rsp), %rdi
	cmpq	%rdi, %rax
	jne	.L68
	movq	224(%rsp), %rax
	leaq	-1(%rax), %rdx
	cmpq	$7, %rdx
	ja	.L270
	cmpq	$2, %rax
	je	.L69
	cmpq	$8, %rax
	je	.L69
	movq	272(%rsp), %rdx
	orq	280(%rsp), %rdx
	movq	%rdx, 40(%rsp)
	jne	.L270
	movq	80(%rsp), %r11
	cmpq	$1, %rax
	je	.L279
	cmpq	$3, %rax
	jne	.L74
	movq	232(%rsp), %rax
	cmpq	$1, %rax
	ja	.L270
	cmpq	$0, 240(%rsp)
	jne	.L270
	testq	%rax, %rax
	je	.L75
	movl	$0, 20(%r11)
.L76:
	xorl	%r10d, %r10d
	xorl	%eax, %eax
	movq	%r10, 24(%rsp)
.L77:
	movabsq	$3544404672747032648, %rdx
	xorl	%ecx, %ecx
.L73:
	movq	%rdx, %rsi
	addq	$1, %rbp
	shrq	%cl, %rsi
	addl	$8, %ecx
	movb	%sil, -1(%rbp)
	cmpl	$64, %ecx
	jne	.L73
	leaq	336(%rbx), %rdx
	xorl	%ecx, %ecx
.L118:
	movq	%rax, %rsi
	addq	$1, %rdx
	shrq	%cl, %rsi
	addl	$8, %ecx
	movb	%sil, -1(%rdx)
	cmpl	$64, %ecx
	jne	.L118
	leaq	344(%rbx), %rax
	xorl	%ecx, %ecx
.L119:
	movq	40(%rsp), %rdx
	addq	$1, %rax
	shrq	%cl, %rdx
	addl	$8, %ecx
	movb	%dl, -1(%rax)
	cmpl	$64, %ecx
	jne	.L119
	addq	$352, %rbx
	xorl	%ecx, %ecx
.L120:
	movq	24(%rsp), %rax
	addq	$1, %rbx
	shrq	%cl, %rax
	addl	$8, %ecx
	movb	%al, -1(%rbx)
	cmpl	$64, %ecx
	jne	.L120
	jmp	.L121
	.p2align 4,,10
	.p2align 3
.L152:
	movl	$4294967294, %ebx
	jmp	.L54
.L269:
	movq	%r12, %rbp
	movq	16(%rsp), %r12
.L109:
	movslq	88(%rsp), %rdi
	movl	$4294967295, %ebx
	testl	%edi, %edi
	jns	.L155
	.p2align 4
	.p2align 3
.L144:
	leaq	80(%rsp), %rdi
	movl	$2, %esi
	call	se_once_finish
	jmp	.L112
.L92:
	cmpq	$-1, 240(%rsp)
	je	.L95
	.p2align 4
	.p2align 3
.L270:
	movq	%r12, %rbp
	movq	16(%rsp), %r12
.L66:
	movl	$4294967295, %ebx
	jmp	.L59
.L63:
	movq	%r12, %rbp
	movq	32(%rsp), %rbx
	movq	16(%rsp), %r12
	cmpq	$80, %rax
	je	.L122
	movl	$4294967292, %edx
	cmpq	%rdx, %rax
	jne	.L66
	jmp	.L60
.L122:
	movq	152(%rsp), %rax
	xorl	%edx, %edx
	xorl	%r10d, %r10d
.L123:
	movzbl	8(%rax,%rdx), %esi
	leal	0(,%rdx,8), %ecx
	addq	$1, %rdx
	salq	%cl, %rsi
	orq	%rsi, %r10
	cmpq	$8, %rdx
	jne	.L123
	xorl	%edx, %edx
	xorl	%r9d, %r9d
.L124:
	movzbl	16(%rax,%rdx), %esi
	leal	0(,%rdx,8), %ecx
	addq	$1, %rdx
	salq	%cl, %rsi
	orq	%rsi, %r9
	cmpq	$8, %rdx
	jne	.L124
	xorl	%edx, %edx
	xorl	%r8d, %r8d
.L125:
	movzbl	24(%rax,%rdx), %esi
	leal	0(,%rdx,8), %ecx
	addq	$1, %rdx
	salq	%cl, %rsi
	orq	%rsi, %r8
	cmpq	$8, %rdx
	jne	.L125
	xorl	%edx, %edx
	xorl	%esi, %esi
.L126:
	movzbl	32(%rax,%rdx), %edi
	leal	0(,%rdx,8), %ecx
	addq	$1, %rdx
	salq	%cl, %rdi
	orq	%rdi, %rsi
	cmpq	$8, %rdx
	jne	.L126
	xorl	%edi, %edi
	xorl	%edx, %edx
.L127:
	movzbl	48(%rax,%rdi), %r11d
	leal	0(,%rdi,8), %ecx
	addq	$1, %rdi
	salq	%cl, %r11
	orq	%r11, %rdx
	cmpq	$8, %rdi
	jne	.L127
	cmpl	$0, 96(%rsp)
	jne	.L109
	movslq	88(%rsp), %rdi
	testl	%edi, %edi
	js	.L280
.L155:
	movl	$4294967295, %ebx
	jmp	.L111
.L279:
	movq	232(%rsp), %rax
	cmpq	$1, %rax
	ja	.L270
	movq	240(%rsp), %rdi
	movq	%rdi, 40(%rsp)
	testq	%rdi, %rdi
	jne	.L270
	testq	%rax, %rax
	je	.L71
	movl	20(%r11), %eax
.L72:
	xorl	%r11d, %r11d
	movq	%r11, 24(%rsp)
	jmp	.L77
.L280:
	movq	%r13, %rcx
	xorl	%edi, %edi
	movq	%r12, %r13
	xorl	%r11d, %r11d
	movq	%rbp, %r12
	movq	%rbx, %rbp
	movq	%r10, %rbx
	movq	%r9, %r10
	movq	%r8, %r9
	movq	%rsi, %r8
	movq	%rdx, %rsi
	movq	%rax, %rdx
	movq	%rcx, %rax
.L128:
	movzbl	(%rdx,%rdi), %ecx
	movq	%rcx, %r14
	leal	0(,%rdi,8), %ecx
	addq	$1, %rdi
	salq	%cl, %r14
	orq	%r14, %r11
	cmpq	$8, %rdi
	jne	.L128
	movabsq	$3544423364444704840, %rcx
	movq	%rax, %rdi
	movq	%rdx, %rax
	movq	%rsi, %rdx
	movq	%r8, %rsi
	movq	%r9, %r8
	movq	%r10, %r9
	movq	%rbx, %r10
	movq	%rbp, %rbx
	movq	%r12, %rbp
	movq	%r13, %r12
	movq	%rdi, %r13
	cmpq	%rcx, %r11
	je	.L281
.L129:
	movl	$4294967295, %ebx
	jmp	.L112
.L69:
	movq	240(%rsp), %rcx
	movq	%rcx, 40(%rsp)
	testq	%rcx, %rcx
	jne	.L270
	movq	272(%rsp), %rsi
	leaq	-1024(%rsi), %rdx
	cmpq	$16, %rdx
	ja	.L270
	movq	280(%rsp), %rdi
	movq	%rdi, 48(%rsp)
	testq	%rdi, %rdi
	je	.L270
	movl	$1040, %edx
	subq	%rsi, %rdx
	cmpq	%rdi, %rdx
	jb	.L270
	cmpq	$2, %rax
	je	.L282
	cmpl	$0, 96(%rsp)
	jne	.L269
	movslq	92(%rsp), %rdi
	testl	%edi, %edi
	js	.L113
	cmpq	%rdi, 232(%rsp)
	je	.L283
.L113:
	movslq	88(%rsp), %rdi
	movq	%r12, %rbp
	movq	16(%rsp), %r12
	testl	%edi, %edi
	jns	.L155
	jmp	.L129
.L282:
	movq	232(%rsp), %rdx
	cmpq	$1, %rdx
	je	.L107
	cmpq	$4, %rdx
	jne	.L270
.L107:
	leaq	(%rbx,%rsi), %rdi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$318, %eax
	movq	48(%rsp), %rsi
#APP
# 24 "/home/qq/hia-pool-core-spawn-20261206-2c241863-v1/rng-entropy-source-v5/pool_std_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
.L115:
	movq	%rax, 24(%rsp)
	cmpq	$-4096, %rax
	jbe	.L116
	movq	$-1, 24(%rsp)
	negq	%rax
	movq	%rax, %rdx
.L117:
	xorl	%ecx, %ecx
	movq	24(%rsp), %rax
	movq	%rdx, 40(%rsp)
	movq	%rcx, 24(%rsp)
	jmp	.L77
.L283:
	movq	40(%rsp), %rax
	movq	48(%rsp), %rdx
	addq	%rbx, %rsi
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
#APP
# 24 "/home/qq/hia-pool-core-spawn-20261206-2c241863-v1/rng-entropy-source-v5/pool_std_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
	jmp	.L115
.L116:
	movq	24(%rsp), %rax
	testq	%rax, %rax
	jle	.L154
	cmpq	%rax, 48(%rsp)
	jb	.L154
	cmpq	%rax, 280(%rsp)
	jb	.L270
	jmp	.L77
.L75:
	movl	$0, 16(%r11)
	jmp	.L76
.L71:
	movl	16(%r11), %eax
	jmp	.L72
.L281:
	cmpq	$1, %r10
	ja	.L129
	cmpq	$4, %r9
	ja	.L129
	cmpq	$4095, %r8
	ja	.L129
	cmpq	$16, %rsi
	ja	.L129
	movq	%r13, %rcx
	xorl	%edi, %edi
	movq	%r12, %r13
	xorl	%r11d, %r11d
	movq	%rbp, %r12
	movq	%rbx, %rbp
	movq	%r10, %rbx
	movq	%r9, %r10
	movq	%r8, %r9
	movq	%rsi, %r8
	movq	%rdx, %rsi
	movq	%rax, %rdx
	movq	%rcx, %rax
.L130:
	movzbl	40(%rdx,%rdi), %ecx
	movq	%rcx, %r14
	leal	0(,%rdi,8), %ecx
	addq	$1, %rdi
	salq	%cl, %r14
	orq	%r14, %r11
	cmpq	$8, %rdi
	jne	.L130
	movq	%rax, %rdi
	movq	%rdx, %rax
	movq	%rsi, %rdx
	movq	%r8, %rsi
	movq	%r9, %r8
	movq	%r10, %r9
	movq	%rbx, %r10
	movq	%rbp, %rbx
	movq	%r12, %rbp
	movq	%r13, %r12
	movq	%rdi, %r13
	cmpq	$16, %r11
	jne	.L129
	xorl	%edi, %edi
.L131:
	movzbl	56(%rax,%rdi), %r11d
	leal	0(,%rdi,8), %ecx
	addq	$1, %rdi
	salq	%cl, %r11
	orq	%r11, %rbx
	cmpq	$8, %rdi
	jne	.L131
	testq	%rbx, %rbx
	jne	.L129
	movq	%r10, %rcx
	xorq	$1, %rcx
	andl	$1, %ecx
	testq	%r9, %r9
	sete	%dil
	cmpb	%dil, %cl
	jne	.L129
	testq	%r9, %r9
	jne	.L132
	orq	%r8, %rdx
	jne	.L129
	cmpq	$16, %rsi
	jne	.L129
.L137:
	leaq	(%rax,%rbx), %rcx
	movq	8(%rsp), %rdi
	movzbl	(%rcx), %ecx
	leaq	(%rdi,%rbx), %rdx
	addq	$1, %rbx
	movb	%cl, (%rdx)
	cmpq	$80, %rbx
	jne	.L137
	jmp	.L59
.L74:
	cmpq	$4, %rax
	je	.L284
	cmpq	$5, %rax
	jne	.L81
	movq	232(%rsp), %rax
	orq	240(%rsp), %rax
	movq	%rax, 24(%rsp)
	jne	.L270
	cmpl	$0, 96(%rsp)
	jne	.L270
	cmpl	$0, 88(%rsp)
	jns	.L270
	movl	24(%r11), %ecx
	leaq	24(%r11), %rdi
	movl	$137, %esi
	movq	%r12, 48(%rsp)
	movq	%r11, %r12
	movq	%r13, 56(%rsp)
	movq	%rbp, %r13
	movq	%rbx, %rbp
	movl	%ecx, %ebx
.L82:
	cmpl	$7, %ebx
	ja	.L258
	cmpl	$4, %ebx
	je	.L258
	movl	%ebx, %edx
	andl	$3, %edx
	je	.L285
	movl	%ebx, %eax
	subl	$2, %edx
	andl	$4, %eax
	cmpl	$1, %edx
	jbe	.L286
	testl	%eax, %eax
	jne	.L86
	addl	$4, %ebx
	movl	$1, %eax
	lock cmpxchgl	%ebx, (%rdi)
	jne	.L287
.L86:
	movl	%ebx, %edx
	jmp	.L88
.L89:
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	movl	$4294967295, %r9d
	movl	$202, %eax
#APP
# 24 "/home/qq/hia-pool-core-spawn-20261206-2c241863-v1/rng-entropy-source-v5/pool_std_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
	cmpq	$-4, %rax
	jne	.L90
.L88:
	movl	(%rdi), %eax
	cmpl	%eax, %ebx
	je	.L89
.L90:
	movl	(%rdi), %ebx
	jmp	.L82
.L284:
	movq	232(%rsp), %rax
	orq	240(%rsp), %rax
	movq	%rax, 24(%rsp)
	jne	.L270
	movl	24(%r11), %eax
	cmpl	$7, %eax
	ja	.L270
	cmpl	$4, %eax
	je	.L270
	testl	%eax, %eax
	jne	.L80
	movq	80(%rsp), %rax
	movslq	28(%rax), %rax
	testl	%eax, %eax
	js	.L270
.L274:
	xorl	%r9d, %r9d
	movl	%eax, 92(%rsp)
	movq	%r9, 40(%rsp)
	jmp	.L77
.L81:
	cmpq	$7, %rax
	movq	232(%rsp), %rax
	jne	.L91
	testq	$-3, %rax
	jne	.L270
	testq	%rax, %rax
	jne	.L92
	movl	88(%rsp), %edx
	testl	%edx, %edx
	js	.L288
	movslq	%edx, %rdi
	cmpq	%rdi, 240(%rsp)
	je	.L95
	movq	%r12, %rbp
	movq	16(%rsp), %r12
	jmp	.L155
.L154:
	xorl	%edx, %edx
	jmp	.L117
.L287:
	movl	%eax, %ebx
	jmp	.L82
.L132:
	cmpq	$1, %r9
	je	.L276
	cmpq	$2, %r9
	je	.L276
	cmpq	$3, %r9
	jne	.L136
	orq	%r8, %rdx
	jne	.L129
	cmpq	$16, %rsi
	je	.L129
	jmp	.L137
.L286:
	leal	1(%rax), %edx
	movl	%ebx, %eax
	lock cmpxchgl	%edx, (%rdi)
	movl	%eax, %ebx
	jne	.L82
	movl	$1, 96(%rsp)
	movq	%rbp, %rbx
	movq	48(%rsp), %r12
	movq	%r13, %rbp
	movq	56(%rsp), %r13
.L80:
	xorl	%r8d, %r8d
	movq	$-1, %rax
	movq	%r8, 24(%rsp)
	jmp	.L77
.L285:
	movq	%r12, %r11
	movq	%rbp, %rbx
	movq	48(%rsp), %r12
	movq	%r13, %rbp
	movslq	28(%r11), %rax
	movq	56(%rsp), %r13
	testl	%eax, %eax
	jns	.L274
	jmp	.L270
.L95:
	leaq	80(%rsp), %rdi
	movl	%eax, %esi
	call	se_once_finish
	testl	%eax, %eax
	jne	.L76
	jmp	.L270
.L288:
	movq	%r12, %rbp
	movl	$4294967295, %ebx
	movq	16(%rsp), %r12
	jmp	.L94
.L258:
	movq	48(%rsp), %rbp
	movq	16(%rsp), %r12
	movq	56(%rsp), %r13
	jmp	.L66
.L91:
	orq	240(%rsp), %rax
	movq	%rax, 24(%rsp)
	jne	.L270
	cmpl	$0, 96(%rsp)
	je	.L270
	cmpl	$0, 88(%rsp)
	jns	.L270
	xorl	%eax, %eax
	leaq	64(%rsp), %rsi
.L98:
	leaq	(%rsi,%rax), %rdx
	addq	$1, %rax
	movb	$0, (%rdx)
	cmpq	$16, %rax
	jne	.L98
	movq	%rsi, %rax
	xorl	%ecx, %ecx
.L99:
	movabsq	$7021803615734293551, %rdi
	addq	$1, %rax
	shrq	%cl, %rdi
	addl	$8, %ecx
	movb	%dil, -1(%rax)
	cmpl	$64, %ecx
	jne	.L99
	leaq	8(%rsi), %rax
	xorl	%ecx, %ecx
.L100:
	movl	$1836016750, %edi
	addq	$1, %rax
	shrq	%cl, %rdi
	addl	$8, %ecx
	movb	%dil, -1(%rax)
	cmpl	$64, %ecx
	jne	.L100
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	movl	$257, %eax
	movq	$-100, %rdi
	movl	$524288, %edx
#APP
# 24 "/home/qq/hia-pool-core-spawn-20261206-2c241863-v1/rng-entropy-source-v5/pool_std_entropy_native_bridge.c" 1
	syscall
# 0 "" 2
#NO_APP
	cmpq	$-4096, %rax
	ja	.L289
	cmpq	$2147483647, %rax
	ja	.L104
	movl	%eax, 88(%rsp)
.L104:
	xorl	%edi, %edi
	movq	%rdi, 40(%rsp)
	jmp	.L77
.L136:
	testq	%r8, %r8
	jne	.L129
	movl	$16, %ecx
	subq	%rsi, %rcx
	cmpq	%rdx, %rcx
	jnb	.L129
	jmp	.L137
.L276:
	testq	%r8, %r8
	sete	%cl
	cmpq	$16, %rsi
	sete	%sil
	orb	%sil, %cl
	jne	.L129
	testq	%rdx, %rdx
	jne	.L129
	jmp	.L137
.L289:
	negq	%rax
	movq	%rax, 40(%rsp)
	movq	$-1, %rax
	jmp	.L77
	.size	runtime_pool_std_entropy_native, .-runtime_pool_std_entropy_native
	.ident	"GCC: (Ubuntu 15.2.0-16ubuntu1) 15.2.0"
	.section	.note.GNU-stack,"",@progbits
