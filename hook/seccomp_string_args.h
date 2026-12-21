#ifndef SVCHOOK_SECCOMP_STRING_ARGS_H
#define SVCHOOK_SECCOMP_STRING_ARGS_H

/*
 * seccomp 白名单中带 C 字符串参数的系统调用表。
 *
 * X(系统调用号, 第一个字符串参数下标, 第二个字符串参数下标)
 *   - 参数下标对应 a0..a5；-1 表示没有第二个字符串参数。
 *   - 当前最多记录两个字符串参数（SVCHOOK_SECCOMP_STR_ARGS = 2）。
 *   - 只登记真正的 C 字符串参数（路径、名称等）；read/write/sendto 等
 *     二进制缓冲区不在此表内，避免把任意数据当字符串打印。
 *   - 修改白名单增加系统调用后，如果它带字符串参数，可在这里补一行。
 */
#ifdef __NR_openat
X(__NR_openat, 1, -1)
#endif
#ifdef __NR_openat2
X(__NR_openat2, 1, -1)
#endif
#ifdef __NR_newfstatat
X(__NR_newfstatat, 1, -1)
#endif
#ifdef __NR_statx
X(__NR_statx, 1, -1)
#endif
#ifdef __NR_statfs
X(__NR_statfs, 0, -1)
#endif
#ifdef __NR_readlinkat
X(__NR_readlinkat, 1, -1)
#endif
#ifdef __NR_chdir
X(__NR_chdir, 0, -1)
#endif
#ifdef __NR_mkdirat
X(__NR_mkdirat, 1, -1)
#endif
#ifdef __NR_unlinkat
X(__NR_unlinkat, 1, -1)
#endif
#ifdef __NR_renameat
X(__NR_renameat, 1, 3)
#endif
#ifdef __NR_renameat2
X(__NR_renameat2, 1, 3)
#endif
#ifdef __NR_linkat
X(__NR_linkat, 1, 3)
#endif
#ifdef __NR_symlinkat
X(__NR_symlinkat, 0, 2)
#endif
#ifdef __NR_fchmodat
X(__NR_fchmodat, 1, -1)
#endif
#ifdef __NR_fchownat
X(__NR_fchownat, 1, -1)
#endif
#ifdef __NR_faccessat
X(__NR_faccessat, 1, -1)
#endif
#ifdef __NR_faccessat2
X(__NR_faccessat2, 1, -1)
#endif
#ifdef __NR_execve
X(__NR_execve, 0, -1)
#endif
#ifdef __NR_execveat
X(__NR_execveat, 1, -1)
#endif
#ifdef __NR_memfd_create
X(__NR_memfd_create, 0, -1)
#endif
#ifdef __NR_inotify_add_watch
X(__NR_inotify_add_watch, 1, -1)
#endif

#endif /* SVCHOOK_SECCOMP_STRING_ARGS_H */
