#ifndef SVCHOOK_SECCOMP_SYSCALL_GROUPS_H
#define SVCHOOK_SECCOMP_SYSCALL_GROUPS_H

/*
 * seccomp 监控的系统调用白名单（只对下面列出的调用返回 USER_NOTIF）。
 *
 * 调整方法：
 *   1. 增减某个系统调用：在对应 GROUP 里增加/删除/注释一行
 *        X("分类", __NR_xxx)
 *      X 的第一个参数是日志里的分类名，第二个参数可以是 NDK 的 __NR_xxx 宏，
 *      也可以直接写系统调用号（例如 X("同步", 454)）。
 *   2. 整类开关：把下面对应的 SVCHOOK_SECCOMP_ENABLE_xxx 改成 1 或 0。
 *   3. 不需要修改 BPF 过滤器代码：libsvcseccomp.c 会在启动时按本表自动生成。
 *   4. 同一个系统调用号只写一次即可；重复写入会被自动去重，不会重复拦截。
 *
 * 共 10 个分类。是否启用由下面 SVCHOOK_SECCOMP_ENABLE_xxx 的实际值决定；
 * “同步”（futex）调用量极大，通常建议保持 0。
 */

/* 分类总开关（1=启用该分类，0=关闭该分类）
文件、网络、进程、内存、同步、事件、信号、设备、系统、调试
*/
#define SVCHOOK_SECCOMP_ENABLE_FILE 1
#define SVCHOOK_SECCOMP_ENABLE_NET 0
#define SVCHOOK_SECCOMP_ENABLE_PROCESS 0
#define SVCHOOK_SECCOMP_ENABLE_MEMORY 0
#define SVCHOOK_SECCOMP_ENABLE_SYNC 0
#define SVCHOOK_SECCOMP_ENABLE_EVENT 0
#define SVCHOOK_SECCOMP_ENABLE_SIGNAL 0
#define SVCHOOK_SECCOMP_ENABLE_DEVICE 0
#define SVCHOOK_SECCOMP_ENABLE_SYSTEM 0
#define SVCHOOK_SECCOMP_ENABLE_DEBUG 0

/* 文件与路径：open/read/write/stat/目录操作等 */
#define SVCHOOK_SECCOMP_GROUP_FILE(X) \
    X("文件", __NR_openat) \
    X("文件", __NR_openat2) \
    X("文件", __NR_close) \
    X("文件", __NR_close_range) \
    X("文件", __NR_read) \
    X("文件", __NR_write) \
    X("文件", __NR_pread64) \
    X("文件", __NR_pwrite64) \
    X("文件", __NR_readv) \
    X("文件", __NR_writev) \
    X("文件", __NR_preadv) \
    X("文件", __NR_pwritev) \
    X("文件", __NR_preadv2) \
    X("文件", __NR_pwritev2) \
    X("文件", __NR_lseek) \
    X("文件", __NR_newfstatat) \
    X("文件", __NR_fstat) \
    X("文件", __NR_statx) \
    X("文件", __NR_statfs) \
    X("文件", __NR_fstatfs) \
    X("文件", __NR_readlinkat) \
    X("文件", __NR_getdents64) \
    X("文件", __NR_getcwd) \
    X("文件", __NR_chdir) \
    X("文件", __NR_mkdirat) \
    X("文件", __NR_unlinkat) \
    X("文件", __NR_renameat) \
    X("文件", __NR_renameat2) \
    X("文件", __NR_linkat) \
    X("文件", __NR_symlinkat) \
    X("文件", __NR_fchmodat) \
    X("文件", __NR_fchownat) \
    X("文件", __NR_fchmod) \
    X("文件", __NR_fchown) \
    X("文件", __NR_ftruncate) \
    X("文件", __NR_fallocate) \
    X("文件", __NR_fsync) \
    X("文件", __NR_fdatasync) \
    X("文件", __NR_dup) \
    X("文件", __NR_dup3) \
    X("文件", __NR_fcntl) \
    X("文件", __NR_faccessat) \
    X("文件", __NR_faccessat2) \
    X("文件", __NR_umask) \
    X("文件", __NR_sendfile)

/* 网络：socket/连接/收发/选项等 */
#define SVCHOOK_SECCOMP_GROUP_NET(X) \
    X("网络", __NR_socket) \
    X("网络", __NR_socketpair) \
    X("网络", __NR_bind) \
    X("网络", __NR_listen) \
    X("网络", __NR_accept) \
    X("网络", __NR_accept4) \
    X("网络", __NR_connect) \
    X("网络", __NR_getsockname) \
    X("网络", __NR_getpeername) \
    X("网络", __NR_sendto) \
    X("网络", __NR_recvfrom) \
    X("网络", __NR_setsockopt) \
    X("网络", __NR_getsockopt) \
    X("网络", __NR_shutdown) \
    X("网络", __NR_sendmsg) \
    X("网络", __NR_recvmsg) \
    X("网络", __NR_sendmmsg) \
    X("网络", __NR_recvmmsg)

/* 进程与线程：创建/执行/等待/信号/身份/调度等 */
#define SVCHOOK_SECCOMP_GROUP_PROCESS(X) \
    X("进程", __NR_clone) \
    X("进程", __NR_clone3) \
    X("进程", __NR_execve) \
    X("进程", __NR_execveat) \
    X("进程", __NR_exit) \
    X("进程", __NR_exit_group) \
    X("进程", __NR_wait4) \
    X("进程", __NR_waitid) \
    X("进程", __NR_kill) \
    X("进程", __NR_tkill) \
    X("进程", __NR_tgkill) \
    X("进程", __NR_getpid) \
    X("进程", __NR_getppid) \
    X("进程", __NR_gettid) \
    X("进程", __NR_getuid) \
    X("进程", __NR_geteuid) \
    X("进程", __NR_getgid) \
    X("进程", __NR_getegid) \
    X("进程", __NR_getresuid) \
    X("进程", __NR_getresgid) \
    X("进程", __NR_prctl) \
    X("进程", __NR_sched_yield) \
    X("进程", __NR_sched_setaffinity) \
    X("进程", __NR_sched_getaffinity) \
    X("进程", __NR_getrlimit) \
    X("进程", __NR_setrlimit) \
    X("进程", __NR_prlimit64) \
    X("进程", __NR_getrusage) \
    X("进程", __NR_times) \
    X("进程", __NR_set_tid_address) \
    X("进程", __NR_set_robust_list) \
    X("进程", __NR_get_robust_list)

/* 内存：映射/保护/页管理与内存屏障等（高频，可关闭） */
#define SVCHOOK_SECCOMP_GROUP_MEMORY(X) \
    X("内存", __NR_mmap) \
    X("内存", __NR_mprotect) \
    X("内存", __NR_munmap) \
    X("内存", __NR_mremap) \
    X("内存", __NR_brk) \
    X("内存", __NR_madvise) \
    X("内存", __NR_msync) \
    X("内存", __NR_mincore) \
    X("内存", __NR_mlock) \
    X("内存", __NR_munlock) \
    X("内存", __NR_mlockall) \
    X("内存", __NR_munlockall) \
    X("内存", __NR_memfd_create) \
    X("内存", __NR_membarrier)

/* 同步：futex 等待/唤醒（极高频，默认关闭，避免日志被 futex 淹没） */
#define SVCHOOK_SECCOMP_GROUP_SYNC(X) \
    X("同步", __NR_futex)

/* 事件/多路复用：epoll/poll/eventfd/pipe/signalfd/timerfd/inotify */
#define SVCHOOK_SECCOMP_GROUP_EVENT(X) \
    X("事件", __NR_epoll_create1) \
    X("事件", __NR_epoll_ctl) \
    X("事件", __NR_epoll_pwait) \
    X("事件", __NR_epoll_pwait2) \
    X("事件", __NR_eventfd2) \
    X("事件", __NR_pipe2) \
    X("事件", __NR_ppoll) \
    X("事件", __NR_pselect6) \
    X("事件", __NR_signalfd4) \
    X("事件", __NR_timerfd_create) \
    X("事件", __NR_timerfd_settime) \
    X("事件", __NR_timerfd_gettime) \
    X("事件", __NR_inotify_init1) \
    X("事件", __NR_inotify_add_watch) \
    X("事件", __NR_inotify_rm_watch)

/* 信号：动作/屏蔽/返回/信号栈 */
#define SVCHOOK_SECCOMP_GROUP_SIGNAL(X) \
    X("信号", __NR_sigaltstack) \
    X("信号", __NR_rt_sigsuspend) \
    X("信号", __NR_rt_sigaction) \
    X("信号", __NR_rt_sigprocmask) \
    X("信号", __NR_rt_sigpending) \
    X("信号", __NR_rt_sigtimedwait) \
    X("信号", __NR_rt_sigqueueinfo) \
    X("信号", __NR_rt_sigreturn)

/* 设备：ioctl 等设备控制调用 */
#define SVCHOOK_SECCOMP_GROUP_DEVICE(X) \
    X("设备", __NR_ioctl)

/* 系统信息与时间：时间/随机数/内核信息等 */
#define SVCHOOK_SECCOMP_GROUP_SYSTEM(X) \
    X("系统", __NR_clock_settime) \
    X("系统", __NR_clock_gettime) \
    X("系统", __NR_clock_getres) \
    X("系统", __NR_clock_nanosleep) \
    X("系统", __NR_gettimeofday) \
    X("系统", __NR_settimeofday) \
    X("系统", __NR_nanosleep) \
    X("系统", __NR_getrandom) \
    X("系统", __NR_getcpu) \
    X("系统", __NR_uname) \
    X("系统", __NR_sysinfo)

/* 调试与安全：ptrace/跨进程内存/seccomp/bpf/perf 等 */
#define SVCHOOK_SECCOMP_GROUP_DEBUG(X) \
    X("调试", __NR_ptrace) \
    X("调试", __NR_process_vm_readv) \
    X("调试", __NR_process_vm_writev) \
    X("调试", __NR_seccomp) \
    X("调试", __NR_bpf) \
    X("调试", __NR_perf_event_open) \
    X("调试", __NR_syslog) \
    X("调试", __NR_userfaultfd)

/* 各分类的开关展开 */
#if SVCHOOK_SECCOMP_ENABLE_FILE
#define SVCHOOK_SECCOMP_PART_FILE(X) SVCHOOK_SECCOMP_GROUP_FILE(X)
#else
#define SVCHOOK_SECCOMP_PART_FILE(X)
#endif

#if SVCHOOK_SECCOMP_ENABLE_NET
#define SVCHOOK_SECCOMP_PART_NET(X) SVCHOOK_SECCOMP_GROUP_NET(X)
#else
#define SVCHOOK_SECCOMP_PART_NET(X)
#endif

#if SVCHOOK_SECCOMP_ENABLE_PROCESS
#define SVCHOOK_SECCOMP_PART_PROCESS(X) SVCHOOK_SECCOMP_GROUP_PROCESS(X)
#else
#define SVCHOOK_SECCOMP_PART_PROCESS(X)
#endif

#if SVCHOOK_SECCOMP_ENABLE_MEMORY
#define SVCHOOK_SECCOMP_PART_MEMORY(X) SVCHOOK_SECCOMP_GROUP_MEMORY(X)
#else
#define SVCHOOK_SECCOMP_PART_MEMORY(X)
#endif

#if SVCHOOK_SECCOMP_ENABLE_SYNC
#define SVCHOOK_SECCOMP_PART_SYNC(X) SVCHOOK_SECCOMP_GROUP_SYNC(X)
#else
#define SVCHOOK_SECCOMP_PART_SYNC(X)
#endif

#if SVCHOOK_SECCOMP_ENABLE_EVENT
#define SVCHOOK_SECCOMP_PART_EVENT(X) SVCHOOK_SECCOMP_GROUP_EVENT(X)
#else
#define SVCHOOK_SECCOMP_PART_EVENT(X)
#endif

#if SVCHOOK_SECCOMP_ENABLE_SIGNAL
#define SVCHOOK_SECCOMP_PART_SIGNAL(X) SVCHOOK_SECCOMP_GROUP_SIGNAL(X)
#else
#define SVCHOOK_SECCOMP_PART_SIGNAL(X)
#endif

#if SVCHOOK_SECCOMP_ENABLE_DEVICE
#define SVCHOOK_SECCOMP_PART_DEVICE(X) SVCHOOK_SECCOMP_GROUP_DEVICE(X)
#else
#define SVCHOOK_SECCOMP_PART_DEVICE(X)
#endif

#if SVCHOOK_SECCOMP_ENABLE_SYSTEM
#define SVCHOOK_SECCOMP_PART_SYSTEM(X) SVCHOOK_SECCOMP_GROUP_SYSTEM(X)
#else
#define SVCHOOK_SECCOMP_PART_SYSTEM(X)
#endif

#if SVCHOOK_SECCOMP_ENABLE_DEBUG
#define SVCHOOK_SECCOMP_PART_DEBUG(X) SVCHOOK_SECCOMP_GROUP_DEBUG(X)
#else
#define SVCHOOK_SECCOMP_PART_DEBUG(X)
#endif

/* 汇总：修改上面 ENABLE_xxx 或各组内的 X(...) 行即可增删监控项。 */
#define SVCHOOK_SECCOMP_SYSCALL_LIST(X) \
    SVCHOOK_SECCOMP_PART_FILE(X) \
    SVCHOOK_SECCOMP_PART_NET(X) \
    SVCHOOK_SECCOMP_PART_PROCESS(X) \
    SVCHOOK_SECCOMP_PART_MEMORY(X) \
    SVCHOOK_SECCOMP_PART_SYNC(X) \
    SVCHOOK_SECCOMP_PART_EVENT(X) \
    SVCHOOK_SECCOMP_PART_SIGNAL(X) \
    SVCHOOK_SECCOMP_PART_DEVICE(X) \
    SVCHOOK_SECCOMP_PART_SYSTEM(X) \
    SVCHOOK_SECCOMP_PART_DEBUG(X)

#endif /* SVCHOOK_SECCOMP_SYSCALL_GROUPS_H */
