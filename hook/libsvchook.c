// libsvchook.c — 扫描结果驱动的 AArch64 svc #0 批量 hook 库
//
// 用法（由 注入so.bat 自动完成）：
//   通过 Android 的 wrap.<包名> 属性让 app_process 预加载本库：
//     setprop wrap.<包名> LD_PRELOAD=/data/local/tmp/svc/libsvchook.so
//   目标 APK 的 svc #0 站点由 svcscan.py 扫描后写入 svc_targets_generated.c，并编译进本库。
//
// 实现思路：
//   1. 启动后台线程，周期性读取 /proc/self/maps，找到目标 APK 里的各个 ELF（按文件名匹配，
//      支持被插件框架释放到 /data/data/<包名>/cache 下且已删除的 .so）；
//   2. 用 ELF 文件偏移换算出 svc 站点在当前进程里的内存地址；
//   3. 确认该处仍是 `svc #0` 后，分配一块距离站点 ±128MB 内的跳板页，把站点指令改成
//      `b 跳板`；跳板保存完整寄存器上下文，调用 C 处理函数，再执行真正的 syscall，最后恢复
//      上下文并跳回站点下一条指令；
//   4. 处理函数把系统调用号翻译成名称，连同参数、返回值、tid、来源模块/地址写入 logcat。
//
// 注意：
//   - 仅支持 arm64-v8a；32 位 ARM 的扫描结果只用于报告，不参与 hook。
//   - 只 hook 扫描结果里的 svc 站点，不会改动 libc/libart/系统库的代码；
//   - 依赖 root 设置 wrap 属性；重启手机后 wrap 属性失效，需要重新运行 注入so.bat。
#define _GNU_SOURCE
#include <android/log.h>
#include <asm/unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "svchook_targets.h"
#include "syscall_names_arm64.h"

// 旧版 NDK 头没有的两个新 syscall（仅用于在 switch 里给路径参数解码）。
#ifndef __NR_openat2
#define __NR_openat2 437
#endif
#ifndef __NR_faccessat2
#define __NR_faccessat2 439
#endif

// 旧 NDK 头里可能没有；Linux 4.17+ 支持。用于精确占用 /proc/self/maps 里找到的空洞。
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

// ============================= 常量集中区 =============================
#define SVCHOOK_LOG_TAG "SvcHook"
#define SVCHOOK_VERSION "1.43"

// 保存寄存器用的栈帧大小（与 svchook_trampoline.S 的跳板和 svchook_saved_regs_t 保持一致）。
#define SVCHOOK_FRAME_SIZE 0x310

// 一次执行最多打印多少条系统调用日志，防止热循环刷爆 logcat。
#ifndef SVCHOOK_MAX_CALL_LOGS
#define SVCHOOK_MAX_CALL_LOGS 20000L
#endif

// watcher 轮询间隔：启动初期轮询快一些，之后放慢。
#define SVCHOOK_POLL_FAST_US 20000
#define SVCHOOK_POLL_SLOW_US 200000
#define SVCHOOK_FAST_POLL_SECONDS 10

// /proc/self/maps 读取缓冲和可执行映射条数上限。
#define SVCHOOK_MAPS_BUF_BYTES (2 * 1024 * 1024)
#define SVCHOOK_MAX_MAPS 4096
#define SVCHOOK_MODULE_NAME_MAX 256
#define SVCHOOK_MAP_PATH_MAX 384

// 单条路径字符串最大长度及日志里路径文本缓冲大小。
#define SVCHOOK_PATH_MAX 256
#define SVCHOOK_PATH_TEXT_MAX 640

// AArch64 的 `svc #0` 指令字（小端内存中即 01 00 00 D4）。
#define SVCHOOK_SVC0_A64 0xD4000001u

// AArch64 相对分支 b 的编码：0x14000000 | ((delta >> 2) & 0x03ffffff)。
#define SVCHOOK_BRANCH_OPCODE 0x14000000u
#define SVCHOOK_BRANCH_MASK 0x03ffffffu
#define SVCHOOK_BRANCH_RANGE 0x08000000LL

// 跳板页距离站点的最大范围（留一点余量）以及尝试次数/步长。
#define SVCHOOK_STUB_HINT_STEP 0x100000LL
#define SVCHOOK_STUB_HINT_TRIES 128

// 从 /proc/self/maps 找空洞分配跳板时的候选窗口（±128MB）和候选个数。
#define SVCHOOK_STUB_GAP_RANGE 0x08000000ULL
#define SVCHOOK_STUB_GAP_TRIES_PER_GAP 4

// 跳板页分配失败/挂钩失败时最多打印几次错误日志，避免刷屏。
#define SVCHOOK_MAX_ERROR_LOGS 10

// ============================= 数据结构 =============================
// 与汇编跳板保存顺序严格对应：x0..x30、nzcv、q0..q31、fpcr、fpsr。
typedef struct __attribute__((packed)) {
    uint64_t x[31];
    uint64_t nzcv;
    uint8_t q[32][16];
    uint64_t fpcr;
    uint64_t fpsr;
} svchook_saved_regs_t;

_Static_assert(sizeof(svchook_saved_regs_t) == SVCHOOK_FRAME_SIZE,
               "svchook_saved_regs_t 与汇编栈帧大小不一致");

typedef struct {
    uintptr_t start;
    uintptr_t end;
    uint64_t file_offset;
    uint8_t prot;       // PROT_READ / PROT_WRITE / PROT_EXEC 组合
    uint8_t readable;   // 该映射是否可读
    char name[SVCHOOK_MODULE_NAME_MAX]; // 文件 basename（已去掉 " (deleted)"）
    char path[SVCHOOK_MAP_PATH_MAX];    // 映射文件路径（用于挂钩日志）
} svchook_map_t;

// ============================= 全局状态 =============================
static size_t g_page_size = 4096;
static volatile long g_call_log_count = 0;
static volatile long g_error_log_count = 0;
static volatile long g_hooked_count = 0;
static volatile int g_maps_truncated_logged = 0;
static volatile int g_maps_too_many_logged = 0;
// 跳板汇编会在入口读取本开关：为 0 时直接执行 svc（日志达到上限后的快路径）。
volatile int g_svc_log_enabled = 1;
// 字符串参数开关：由 注入so.bat 通过 SVCHOOK_LOG_STRINGS 环境变量传入；
// 未设置时保持旧行为（开启路径字符串）。为 0 时不读取/不打印 path1/path2。
static int g_log_strings = 1;

// ============================= 底层 syscall =============================
// 注意：直连 syscall 与跳板模板都在 svchook_trampoline.S 里用汇编实现。
// 本库的 svc 不属于目标 APK 的 ELF，所以不会被目标表递归 hook。
extern long svchook_raw_syscall6(long nr, long a0, long a1, long a2,
                                 long a3, long a4, long a5);
extern char svchook_tpl_start[];
extern char svchook_tpl_end[];
extern char svchook_tpl_back_branch[];
extern char svchook_tpl_flag_literal[];
extern char svchook_tpl_meta_literal[];
extern char svchook_tpl_handler_literal[];

// ============================= 日志辅助 =============================
static void svchook_log_error(const char *fmt, long long a, long long b) {
    long n = __sync_fetch_and_add(&g_error_log_count, 1);
    if (n < SVCHOOK_MAX_ERROR_LOGS) {
        __android_log_print(ANDROID_LOG_ERROR, SVCHOOK_LOG_TAG, fmt, a, b);
    }
}

static int svchook_log_allowed(void) {
    long n = __sync_fetch_and_add(&g_call_log_count, 1);
    if (n < SVCHOOK_MAX_CALL_LOGS) {
        return 1;
    }
    if (n == SVCHOOK_MAX_CALL_LOGS) {
        __android_log_print(ANDROID_LOG_WARN, SVCHOOK_LOG_TAG,
                            "调用日志达到上限 %ld 条，后续切到汇编快路径（只执行系统调用、不再打印）",
                            (long)SVCHOOK_MAX_CALL_LOGS);
    }
    // 跳板汇编从此直接执行 svc，不再保存寄存器/调用本函数。
    __atomic_store_n(&g_svc_log_enabled, 0, __ATOMIC_RELEASE);
    return 0;
}

static const char *svchook_syscall_name(long nr) {
    for (int i = 0; i < g_svc_syscall_names_count; i++) {
        if (g_svc_syscall_names[i].nr == nr) {
            return g_svc_syscall_names[i].name;
        }
    }
    return NULL;
}

// 用 process_vm_readv 安全读取目标进程（就是当前进程）里的字符串，避免直接解引用坏指针。
static int svchook_read_user_string(uint64_t addr, char *out, size_t out_size) {
    if (out_size < 2 || addr == 0) {
        if (out_size > 0) out[0] = '\0';
        return 0;
    }
    out[0] = '\0';
#ifdef __NR_process_vm_readv
    struct iovec local_iov;
    struct iovec remote_iov;
    local_iov.iov_base = out;
    local_iov.iov_len = out_size - 1;
    remote_iov.iov_base = (void *)(uintptr_t)addr;
    remote_iov.iov_len = out_size - 1;
    long ret = svchook_raw_syscall6(__NR_process_vm_readv, (long)getpid(),
                                    (long)&local_iov, 1,
                                    (long)&remote_iov, 1, 0);
    if (ret <= 0) {
        out[0] = '\0';
        return 0;
    }
    if ((size_t)ret >= out_size) ret = (long)(out_size - 1);
    out[ret] = '\0';
    return 1;
#else
    (void)addr;
    return 0;
#endif
}

static void svchook_append_path(char *out, size_t cap, const char *label, uint64_t ptr) {
    char buf[SVCHOOK_PATH_MAX];
    if (!svchook_read_user_string(ptr, buf, sizeof(buf))) return;
    size_t used = strlen(out);
    if (used + 1 >= cap) return;
    snprintf(out + used, cap - used, " %s=\"%s\"", label, buf);
}

// 为常见的带路径参数的系统调用解码最多两个路径字符串。
static void svchook_build_path_text(long nr, const uint64_t *args, char *out, size_t cap) {
    out[0] = '\0';
    if (!g_log_strings) return;
    int idx1 = -1;
    int idx2 = -1;
    switch (nr) {
#ifdef __NR_openat
        case __NR_openat:
#endif
        case __NR_openat2:
#ifdef __NR_faccessat
        case __NR_faccessat:
#endif
        case __NR_faccessat2:
#ifdef __NR_readlinkat
        case __NR_readlinkat:
#endif
#ifdef __NR_newfstatat
        case __NR_newfstatat:
#endif
#ifdef __NR_inotify_add_watch
        case __NR_inotify_add_watch:
#endif
#ifdef __NR_statx
        case __NR_statx:
#endif
#ifdef __NR_unlinkat
        case __NR_unlinkat:
#endif
#ifdef __NR_mkdirat
        case __NR_mkdirat:
#endif
#ifdef __NR_mknodat
        case __NR_mknodat:
#endif
#ifdef __NR_fchmodat
        case __NR_fchmodat:
#endif
#ifdef __NR_fchownat
        case __NR_fchownat:
#endif
#ifdef __NR_utimensat
        case __NR_utimensat:
#endif
#ifdef __NR_open_tree
        case __NR_open_tree:
#endif
            idx1 = 1;
            break;
#ifdef __NR_execve
        case __NR_execve:
#endif
#ifdef __NR_chdir
        case __NR_chdir:
#endif
#ifdef __NR_chroot
        case __NR_chroot:
#endif
#ifdef __NR_acct
        case __NR_acct:
#endif
#ifdef __NR_swapon
        case __NR_swapon:
#endif
#ifdef __NR_umount2
        case __NR_umount2:
#endif
#ifdef __NR_setxattr
        case __NR_setxattr:
#endif
#ifdef __NR_lsetxattr
        case __NR_lsetxattr:
#endif
#ifdef __NR_getxattr
        case __NR_getxattr:
#endif
#ifdef __NR_lgetxattr
        case __NR_lgetxattr:
#endif
#ifdef __NR_listxattr
        case __NR_listxattr:
#endif
#ifdef __NR_llistxattr
        case __NR_llistxattr:
#endif
#ifdef __NR_removexattr
        case __NR_removexattr:
#endif
#ifdef __NR_lremovexattr
        case __NR_lremovexattr:
#endif
#ifdef __NR_mount
        case __NR_mount:
#endif
#ifdef __NR_fsopen
        case __NR_fsopen:
#endif
#ifdef __NR_memfd_create
        case __NR_memfd_create:
#endif
            idx1 = 0;
            break;
#ifdef __NR_execveat
        case __NR_execveat:
#endif
            idx1 = 1;
            break;
#ifdef __NR_renameat
        case __NR_renameat:
#endif
#ifdef __NR_renameat2
        case __NR_renameat2:
#endif
#ifdef __NR_linkat
        case __NR_linkat:
#endif
#ifdef __NR_move_mount
        case __NR_move_mount:
#endif
            idx1 = 1;
            idx2 = 3;
            break;
#ifdef __NR_symlinkat
        case __NR_symlinkat:
#endif
            idx1 = 0;
            idx2 = 2;
            break;
#ifdef __NR_pivot_root
        case __NR_pivot_root:
#endif
            idx1 = 0;
            idx2 = 1;
            break;
        default:
            break;
    }
    if (idx1 >= 0) svchook_append_path(out, cap, "path1", args[idx1]);
    if (idx2 >= 0) svchook_append_path(out, cap, "path2", args[idx2]);
}

static void svchook_log_call(const svc_target_site_t *site, long nr, const uint64_t *args,
                             long ret, int has_ret, const char *paths) {
    const char *name = svchook_syscall_name(nr);
    char name_buf[64];
    if (!name) {
        snprintf(name_buf, sizeof(name_buf), "未知系统调用_%ld", nr);
        name = name_buf;
    }
    long tid = svchook_raw_syscall6(__NR_gettid, 0, 0, 0, 0, 0, 0);
    if (has_ret) {
        __android_log_print(
            ANDROID_LOG_INFO, SVCHOOK_LOG_TAG,
            "[调用] tid=%ld so=%s offset=0x%llx syscall=%s(%ld) a0=0x%llx a1=0x%llx a2=0x%llx "
            "a3=0x%llx a4=0x%llx a5=0x%llx ret=%lld(0x%llx)%s",
            tid, site->module_name, (unsigned long long)site->vaddr,
            name, nr,
            (unsigned long long)args[0], (unsigned long long)args[1],
            (unsigned long long)args[2], (unsigned long long)args[3],
            (unsigned long long)args[4], (unsigned long long)args[5],
            (long long)ret, (unsigned long long)ret, paths);
    } else {
        __android_log_print(
            ANDROID_LOG_INFO, SVCHOOK_LOG_TAG,
            "[调用] tid=%ld so=%s offset=0x%llx syscall=%s(%ld) a0=0x%llx a1=0x%llx a2=0x%llx "
            "a3=0x%llx a4=0x%llx a5=0x%llx （尚未返回）%s",
            tid, site->module_name, (unsigned long long)site->vaddr,
            name, nr,
            (unsigned long long)args[0], (unsigned long long)args[1],
            (unsigned long long)args[2], (unsigned long long)args[3],
            (unsigned long long)args[4], (unsigned long long)args[5], paths);
    }
}

static int svchook_is_before_only(long nr) {
#ifdef __NR_exit
    if (nr == __NR_exit) return 1;
#endif
#ifdef __NR_exit_group
    if (nr == __NR_exit_group) return 1;
#endif
#ifdef __NR_execve
    if (nr == __NR_execve) return 1;
#endif
#ifdef __NR_execveat
    if (nr == __NR_execveat) return 1;
#endif
#ifdef __NR_rt_sigreturn
    if (nr == __NR_rt_sigreturn) return 1;
#endif
    return 0;
}

// ============================= 拦截处理函数 =============================
// 跳板通过 `blr` 调用本函数：x0 = 保存的寄存器区指针，x1 = svc 站点描述指针。
__attribute__((noinline, used))
void svchook_handle_syscall(svchook_saved_regs_t *regs, const svc_target_site_t *site) {
    int saved_errno = errno;
    long nr = (long)regs->x[8];

    // 先复制原始参数，因为 ret 会写回 x0，且路径解码要在真正执行前完成。
    uint64_t args[6];
    for (int i = 0; i < 6; i++) {
        args[i] = regs->x[i];
    }

    int want_log = svchook_log_allowed();
    char paths[SVCHOOK_PATH_TEXT_MAX];
    paths[0] = '\0';
    if (want_log) {
        svchook_build_path_text(nr, args, paths, sizeof(paths));
    }

    int before_only = svchook_is_before_only(nr);
    if (before_only) {
        if (want_log) {
            svchook_log_call(site, nr, args, 0, 0, paths);
        }
        long ret = svchook_raw_syscall6(nr, (long)args[0], (long)args[1], (long)args[2],
                                        (long)args[3], (long)args[4], (long)args[5]);
        regs->x[0] = (uint64_t)ret;
        errno = saved_errno;
        return;
    }

    long ret = svchook_raw_syscall6(nr, (long)args[0], (long)args[1], (long)args[2],
                                    (long)args[3], (long)args[4], (long)args[5]);
    regs->x[0] = (uint64_t)ret;
    if (want_log) {
        svchook_log_call(site, nr, args, ret, 1, paths);
    }
    errno = saved_errno;
}

// ============================= /proc/self/maps 解析 =============================
static ssize_t svchook_read_maps_file(char *buf, size_t cap) {
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t total = 0;
    while (total + 1 < cap) {
        ssize_t n = read(fd, buf + total, cap - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    buf[total] = '\0';
    if (total + 1 >= cap && !g_maps_truncated_logged) {
        g_maps_truncated_logged = 1;
        __android_log_print(ANDROID_LOG_WARN, SVCHOOK_LOG_TAG,
                            "/proc/self/maps 超过 %u 字节缓冲，尾部映射可能被截断",
                            (unsigned)cap);
    }
    close(fd);
    return (ssize_t)total;
}

// 跳过当前字段以及其后的空白，用于不依赖 %n 地定位 maps 行尾的路径。
static char *svchook_skip_field(char *p) {
    while (*p && *p != ' ' && *p != '\t') p++;
    while (*p == ' ' || *p == '\t') p++;
    return p;
}

static size_t svchook_parse_maps(char *buf, svchook_map_t *maps, size_t max_maps) {
    size_t count = 0;
    char *p = buf;
    while (p && *p) {
        char *line = p;
        char *nl = strchr(p, '\n');
        if (nl) {
            *nl = '\0';
            p = nl + 1;
        } else {
            p = NULL;
        }

        unsigned long long start = 0, end = 0, file_off = 0, inode = 0;
        unsigned int dev_major = 0, dev_minor = 0;
        char perms[8];
        memset(perms, 0, sizeof(perms));
        int fields = sscanf(line, "%llx-%llx %7s %llx %x:%x %llu",
                            &start, &end, perms, &file_off,
                            &dev_major, &dev_minor, &inode);
        if (fields < 7) continue;
        // perms 形如 r-xp / rwxp / --xp，第 3 个字符是执行位。
        if (perms[2] != 'x') continue;

        // 跳过 start-end、perms、offset、dev、inode 五个字段，得到路径。
        char *path = line;
        for (int i = 0; i < 5; i++) {
            path = svchook_skip_field(path);
        }
        if (!path || *path == '\0') continue;

        // 去掉内核在已删除文件后追加的 " (deleted)"。
        size_t plen = strlen(path);
        static const char deleted_suffix[] = " (deleted)";
        const size_t deleted_len = sizeof(deleted_suffix) - 1;
        if (plen > deleted_len &&
            strcmp(path + plen - deleted_len, deleted_suffix) == 0) {
            plen -= deleted_len;
            path[plen] = '\0';
        }
        const char *base = strrchr(path, '/');
        base = base ? base + 1 : path;
        if (!*base || base[0] == '[') continue;

        size_t blen = strlen(base);
        if (blen == 0 || blen >= sizeof(maps[0].name)) continue;
        if (count >= max_maps) {
            if (!g_maps_too_many_logged) {
                g_maps_too_many_logged = 1;
                __android_log_print(ANDROID_LOG_WARN, SVCHOOK_LOG_TAG,
                                    "可执行映射超过上限 %u 个，多出的映射未处理",
                                    (unsigned)max_maps);
            }
            break;
        }

        svchook_map_t *m = &maps[count];
        memset(m, 0, sizeof(*m));
        m->start = (uintptr_t)start;
        m->end = (uintptr_t)end;
        m->file_offset = (uint64_t)file_off;
        m->prot = 0;
        if (perms[0] == 'r') m->prot |= PROT_READ;
        if (perms[1] == 'w') m->prot |= PROT_WRITE;
        if (perms[2] == 'x') m->prot |= PROT_EXEC;
        m->readable = (perms[0] == 'r') ? 1 : 0;
        memcpy(m->name, base, blen);
        m->name[blen] = '\0';
        size_t path_len = plen < (sizeof(m->path) - 1) ? plen : (sizeof(m->path) - 1);
        memcpy(m->path, path, path_len);
        m->path[path_len] = '\0';
        count++;
    }
    return count;
}

// ============================= 跳板分配与写入 =============================
static int svchook_branch_in_range(uintptr_t from, uintptr_t to) {
    int64_t delta = (int64_t)to - (int64_t)from;
    if (delta >= SVCHOOK_BRANCH_RANGE || delta <= -SVCHOOK_BRANCH_RANGE) return 0;
    if (delta & 3) return 0;
    return 1;
}

static uint32_t svchook_make_branch(uintptr_t from, uintptr_t to) {
    int64_t delta = (int64_t)to - (int64_t)from;
    return SVCHOOK_BRANCH_OPCODE |
           (((uint32_t)(delta >> 2)) & SVCHOOK_BRANCH_MASK);
}

static void *svchook_map_stub_at(uintptr_t hint, int *used_rwx) {
    void *p = mmap((void *)hint, g_page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) {
        *used_rwx = 1;
        return p;
    }
    // 不允许 W+X 的内核/策略：先映射 RW，写完跳板后再 mprotect 成 RX。
    p = mmap((void *)hint, g_page_size, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) {
        *used_rwx = 0;
        return p;
    }
    return MAP_FAILED;
}

// 精确映射到指定地址：只在该地址确实未被占用时成功，不会覆盖已有映射。
static void *svchook_map_stub_fixed(uintptr_t addr, int *used_rwx) {
    void *p = mmap((void *)addr, g_page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p != MAP_FAILED && (uintptr_t)p == addr) {
        *used_rwx = 1;
        return p;
    }
    if (p != MAP_FAILED) munmap(p, g_page_size);

    p = mmap((void *)addr, g_page_size, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p != MAP_FAILED && (uintptr_t)p == addr) {
        *used_rwx = 0;
        return p;
    }
    if (p != MAP_FAILED) munmap(p, g_page_size);
    return MAP_FAILED;
}

// 尝试在 [gap_start, gap_end) 的空洞中找一个页对齐地址放跳板。
// 为了应对“maps 读到空洞但内核仍拒绝”的少见过界，每个空洞试几个相邻页。
static int svchook_try_gap(uintptr_t gap_start, uintptr_t gap_end, uintptr_t site_addr,
                           void **out_stub, int *out_used_rwx) {
    const uintptr_t page = g_page_size;
    if (gap_start < 0x10000) gap_start = 0x10000;
    if (gap_end <= gap_start) return 0;
    uintptr_t cand = (gap_start + page - 1) & ~(page - 1);
    for (int i = 0; i < SVCHOOK_STUB_GAP_TRIES_PER_GAP && cand + page > cand && cand + page <= gap_end; i++) {
        if (svchook_branch_in_range(site_addr, cand)) {
            void *p = svchook_map_stub_fixed(cand, out_used_rwx);
            if (p != MAP_FAILED) {
                *out_stub = p;
                return 1;
            }
        }
        cand += page;
    }
    return 0;
}

// 读取 /proc/self/maps，在站点 ±128MB 的未映射空洞里寻找一页放跳板。
// 直接按 maps 空洞精确映射，避免大库/匿名映射密集时“给 hint 也找不到位置”的问题。
static int svchook_alloc_stub_from_gaps(uintptr_t site_addr, void **out_stub,
                                        int *out_used_rwx) {
    const size_t buf_cap = 1024 * 1024;
    char *buf = (char *)malloc(buf_cap);
    if (!buf) return 0;
    ssize_t len = svchook_read_maps_file(buf, buf_cap);
    if (len <= 0) {
        free(buf);
        return 0;
    }

    uintptr_t lo;
    uintptr_t hi;
    if (site_addr > (uintptr_t)SVCHOOK_STUB_GAP_RANGE) {
        lo = site_addr - (uintptr_t)SVCHOOK_STUB_GAP_RANGE;
    } else {
        lo = 0x10000;
    }
    hi = site_addr + (uintptr_t)SVCHOOK_STUB_GAP_RANGE;
    if (hi < site_addr) hi = (uintptr_t)-1;
    if (lo < 0x10000) lo = 0x10000;

    uintptr_t prev_end = 0;
    int found = 0;
    char *p = buf;
    while (p && *p) {
        char *line = p;
        char *nl = strchr(p, '\n');
        if (nl) {
            *nl = '\0';
            p = nl + 1;
        } else {
            p = NULL;
        }
        unsigned long long ms = 0, me = 0;
        if (sscanf(line, "%llx-%llx", &ms, &me) != 2) continue;
        uintptr_t s = (uintptr_t)ms;
        uintptr_t e = (uintptr_t)me;

        // 处理当前映射之前的空洞。
        uintptr_t gs = prev_end > lo ? prev_end : lo;
        uintptr_t ge = s < hi ? s : hi;
        if (gs < ge && svchook_try_gap(gs, ge, site_addr, out_stub, out_used_rwx)) {
            found = 1;
            break;
        }
        if (e > prev_end) prev_end = e;
        if (s >= hi) break;
    }
    if (!found) {
        uintptr_t gs = prev_end > lo ? prev_end : lo;
        if (gs < hi && svchook_try_gap(gs, hi, site_addr, out_stub, out_used_rwx)) {
            found = 1;
        }
    }
    free(buf);
    return found;
}

// 在站点 ±128MB 内分配一页跳板，把模板复制进去并填好站点指针、处理函数、回跳分支。
static void *svchook_build_stub(uintptr_t site_addr, const svc_target_site_t *site) {
    const size_t tpl_size = (size_t)((uintptr_t)svchook_tpl_end - (uintptr_t)svchook_tpl_start);
    if (tpl_size > g_page_size) {
        svchook_log_error("跳板模板大小 %lld 超过页大小 %lld", (long long)tpl_size,
                          (long long)g_page_size);
        return NULL;
    }

    void *stub = NULL;
    int used_rwx = 0;
    // 优先按 /proc/self/maps 的空洞精确分配；只有旧内核不支持 MAP_FIXED_NOREPLACE
    // 或空洞意外失效时，才退回给 hint / 让内核自选的分配方式。
    svchook_alloc_stub_from_gaps(site_addr, &stub, &used_rwx);
    for (int i = 1; !stub && i <= SVCHOOK_STUB_HINT_TRIES; i++) {
        int64_t step = (i + 1) / 2;
        int64_t delta = (i & 1) ? -(step * SVCHOOK_STUB_HINT_STEP) : (step * SVCHOOK_STUB_HINT_STEP);
        uintptr_t hint = (site_addr & ~(uintptr_t)(g_page_size - 1)) + (uintptr_t)delta;
        hint &= ~(uintptr_t)(g_page_size - 1);
        if (hint < 0x10000) continue;
        void *p = svchook_map_stub_at(hint, &used_rwx);
        if (p == MAP_FAILED) continue;
        if (svchook_branch_in_range(site_addr, (uintptr_t)p)) {
            stub = p;
            break;
        }
        munmap(p, g_page_size);
    }
    // 直接让内核选地址；应用库通常和 mmap 区域相距不远，也可能落在 ±128MB 内。
    if (!stub) {
        for (int i = 0; i < 16; i++) {
            void *p = svchook_map_stub_at(0, &used_rwx);
            if (p == MAP_FAILED) continue;
            if (svchook_branch_in_range(site_addr, (uintptr_t)p)) {
                stub = p;
                break;
            }
            munmap(p, g_page_size);
        }
    }
    if (!stub) {
        svchook_log_error("为 %lld 分配跳板失败", (long long)site_addr, 0);
        return NULL;
    }

    memcpy(stub, svchook_tpl_start, tpl_size);

    // 1) 填入站点描述指针（传给 C 处理函数的第二个参数）。
    uintptr_t meta_off = (uintptr_t)svchook_tpl_meta_literal - (uintptr_t)svchook_tpl_start;
    uint64_t meta_ptr = (uint64_t)(uintptr_t)site;
    memcpy((uint8_t *)stub + meta_off, &meta_ptr, sizeof(meta_ptr));

    // 1.5) 填入日志开关地址（汇编快路径判断用）。
    uintptr_t flag_off = (uintptr_t)svchook_tpl_flag_literal - (uintptr_t)svchook_tpl_start;
    uint64_t flag_ptr = (uint64_t)(uintptr_t)&g_svc_log_enabled;
    memcpy((uint8_t *)stub + flag_off, &flag_ptr, sizeof(flag_ptr));

    // 2) 填入 C 处理函数地址。
    uintptr_t handler_off = (uintptr_t)svchook_tpl_handler_literal - (uintptr_t)svchook_tpl_start;
    uint64_t handler_ptr = (uint64_t)(uintptr_t)&svchook_handle_syscall;
    memcpy((uint8_t *)stub + handler_off, &handler_ptr, sizeof(handler_ptr));

    // 3) 改写跳板末尾的 b .，跳回原 svc 的下一条指令（site + 4）。
    uintptr_t back_off = (uintptr_t)svchook_tpl_back_branch - (uintptr_t)svchook_tpl_start;
    uintptr_t back_addr = (uintptr_t)stub + back_off;
    uintptr_t back_target = site_addr + 4;
    if (!svchook_branch_in_range(back_addr, back_target)) {
        svchook_log_error("跳板回跳超出范围 %lld %lld", (long long)back_addr,
                          (long long)back_target);
        munmap(stub, g_page_size);
        return NULL;
    }
    uint32_t back_branch = svchook_make_branch(back_addr, back_target);
    memcpy((uint8_t *)stub + back_off, &back_branch, sizeof(back_branch));

    __builtin___clear_cache((char *)stub, (char *)stub + (long)tpl_size);

    if (!used_rwx) {
        if (mprotect(stub, g_page_size, PROT_READ | PROT_EXEC) != 0) {
            svchook_log_error("跳板 mprotect(RX) 失败 errno=%lld addr=%lld",
                              (long long)errno, (long long)(uintptr_t)stub);
            munmap(stub, g_page_size);
            return NULL;
        }
    }
    return stub;
}

// ============================= 尝试给一个 svc 站点装钩子 =============================
static void svchook_try_patch(const svchook_map_t *m, const svc_target_site_t *site,
                              uintptr_t addr) {
    if ((addr & 3) != 0) return;
    uintptr_t page = addr & ~(uintptr_t)(g_page_size - 1);
    int changed_prot = 0;
    uint32_t orig_prot = m->prot;

    // 如果映射不可读或本来就不可写，先临时改成 RWX 方便读取/打补丁。
    if (!m->readable || !(orig_prot & PROT_WRITE)) {
        if (mprotect((void *)page, g_page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
            svchook_log_error("mprotect(RWX) 失败 errno=%lld addr=%lld",
                              (long long)errno, (long long)addr);
            return;
        }
        changed_prot = 1;
    }

    uint32_t word = 0;
    memcpy(&word, (const void *)addr, sizeof(word));
    if (word != SVCHOOK_SVC0_A64) {
        if (changed_prot) mprotect((void *)page, g_page_size, orig_prot);
        return;
    }

    void *stub = svchook_build_stub(addr, site);
    if (!stub) {
        if (changed_prot) mprotect((void *)page, g_page_size, orig_prot);
        return;
    }
    if (!svchook_branch_in_range(addr, (uintptr_t)stub)) {
        svchook_log_error("站点到跳板分支超出范围 %lld %lld", (long long)addr,
                          (long long)(uintptr_t)stub);
        if (changed_prot) mprotect((void *)page, g_page_size, orig_prot);
        return;
    }

    // 再确认一次仍是 svc #0，然后写入 b 跳板。
    memcpy(&word, (const void *)addr, sizeof(word));
    if (word != SVCHOOK_SVC0_A64) {
        if (changed_prot) mprotect((void *)page, g_page_size, orig_prot);
        return;
    }
    uint32_t branch = svchook_make_branch(addr, (uintptr_t)stub);
    memcpy((void *)addr, &branch, sizeof(branch));
    __builtin___clear_cache((char *)addr, (char *)addr + 4);

    if (changed_prot) {
        mprotect((void *)page, g_page_size, orig_prot);
    }

    long order = __sync_add_and_fetch(&g_hooked_count, 1);
    __android_log_print(ANDROID_LOG_INFO, SVCHOOK_LOG_TAG,
                        "已挂钩 so=%s offset=0x%llx -> 0x%llx（trampoline=0x%llx，path=%s，第 %ld 个）",
                        site->module_name, (unsigned long long)site->vaddr,
                        (unsigned long long)addr, (unsigned long long)(uintptr_t)stub,
                        m->path, order);
}

static void svchook_scan_and_patch(char *maps_buf, svchook_map_t *maps, size_t max_maps) {
    ssize_t len = svchook_read_maps_file(maps_buf, SVCHOOK_MAPS_BUF_BYTES);
    if (len <= 0) return;
    size_t count = svchook_parse_maps(maps_buf, maps, max_maps);
    for (size_t si = 0; si < g_svc_target_site_count; si++) {
        const svc_target_site_t *site = &g_svc_target_sites[si];
        if (!site->module_name || !site->module_name[0]) continue;
        for (size_t mi = 0; mi < count; mi++) {
            const svchook_map_t *m = &maps[mi];
            if (m->name[0] == '\0') continue;
            if (strcmp(m->name, site->module_name) != 0) continue;
            if (site->file_offset < m->file_offset) continue;
            uint64_t rel = site->file_offset - m->file_offset;
            uint64_t span = (uint64_t)(m->end - m->start);
            if (rel + 4 > span) continue;
            uintptr_t addr = m->start + (uintptr_t)rel;
            svchook_try_patch(m, site, addr);
        }
    }
}

// ============================= 后台监控线程 =============================
static void *svchook_watcher_main(void *arg) {
    (void)arg;
    prctl(PR_SET_NAME, "SvcHookWatch", 0, 0, 0);

    char *maps_buf = (char *)malloc(SVCHOOK_MAPS_BUF_BYTES);
    svchook_map_t *maps = (svchook_map_t *)calloc(SVCHOOK_MAX_MAPS, sizeof(svchook_map_t));
    if (!maps_buf || !maps) {
        __android_log_print(ANDROID_LOG_ERROR, SVCHOOK_LOG_TAG,
                            "分配 maps 缓冲失败，监控线程退出");
        free(maps_buf);
        free(maps);
        return NULL;
    }

    struct timespec start_ts;
    clock_gettime(CLOCK_MONOTONIC, &start_ts);
    for (;;) {
        svchook_scan_and_patch(maps_buf, maps, SVCHOOK_MAX_MAPS);

        struct timespec now_ts;
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        long elapsed = (long)(now_ts.tv_sec - start_ts.tv_sec);
        useconds_t delay = (elapsed < SVCHOOK_FAST_POLL_SECONDS)
                               ? SVCHOOK_POLL_FAST_US
                               : SVCHOOK_POLL_SLOW_US;
        usleep(delay);
    }
    free(maps_buf);
    free(maps);
    return NULL;
}

// ============================= 库入口 =============================
__attribute__((constructor)) static void svchook_on_load(void) {
    long pid = svchook_raw_syscall6(__NR_getpid, 0, 0, 0, 0, 0, 0);
    const char *log_strings = getenv("SVCHOOK_LOG_STRINGS");
    if (log_strings != NULL && log_strings[0] == '0' && log_strings[1] == '\0') {
        g_log_strings = 0;
    }
    __android_log_print(ANDROID_LOG_INFO, SVCHOOK_LOG_TAG,
                        "SvcHook v%s 已预加载：pid=%ld，包名=%s，目标 svc #0 站点=%u 个，字符串参数=%s",
                        SVCHOOK_VERSION, pid, g_svc_target_package,
                        (unsigned)g_svc_target_site_count,
                        g_log_strings ? "开" : "关");

    if (g_svc_target_site_count == 0) {
        __android_log_print(ANDROID_LOG_WARN, SVCHOOK_LOG_TAG,
                            "目标表为空（APK 中未扫描到 AArch64 svc #0），不启动监控");
        return;
    }

    long ps = sysconf(_SC_PAGESIZE);
    if (ps > 0) g_page_size = (size_t)ps;

    pthread_t th;
    if (pthread_create(&th, NULL, svchook_watcher_main, NULL) == 0) {
        pthread_detach(th);
    } else {
        __android_log_print(ANDROID_LOG_ERROR, SVCHOOK_LOG_TAG,
                            "创建监控线程失败 errno=%d", errno);
    }
}
