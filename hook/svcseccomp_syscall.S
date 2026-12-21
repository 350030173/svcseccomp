// ---------------------------------------------------------------------
// AArch64 直连系统调用，供 seccomp 监控库使用。
//
// 参数顺序与普通 C 调用一致：nr, a0, a1, a2, a3, a4, a5。
// 调用者保存寄存器以外的寄存器不受影响，返回值在 x0；失败时 x0 为 -errno。
// 这些 SVC 只在未被 seccomp 过滤的 supervisor/logger 线程中执行，不会递归。
// ---------------------------------------------------------------------
    .text
    .p2align 2
    .global svcseccomp_raw_syscall6
    .type svcseccomp_raw_syscall6, %function
svcseccomp_raw_syscall6:
    mov x8, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, x6
    svc #0
    ret
    .size svcseccomp_raw_syscall6, .-svcseccomp_raw_syscall6
