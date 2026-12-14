/* Test-only native actor ABI table; this is not the production SSH actor. */
.intel_syntax noprefix
.section .text
.p2align 5
.global operation_test_actor_table
operation_test_actor_table:
    jmp operation_test_actor_start
    .p2align 5
    jmp operation_test_actor_submit
    .p2align 5
    jmp operation_test_actor_capture
    .p2align 5
    jmp operation_test_actor_release
    .p2align 5
    jmp operation_test_actor_shutdown
    .p2align 5
    jmp operation_test_actor_join
.section .note.GNU-stack,"",@progbits
