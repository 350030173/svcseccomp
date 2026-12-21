/*
 * libsvcseccomp.so —— 基于 seccomp USER_NOTIF 的常用系统调用监控库（AArch64）
 *
 * 目标：
 *   1) 安装 seccomp USER_NOTIF 过滤器，只把 seccomp_syscall_groups.h 分类白名单中
 *      的系统调用交给 supervisor；其余系统调用直接 ALLOW，降低拦截开销；
 *   2) 日志中给出触发该次系统调用的指令所在 so（按触发 IP 查 /proc/self/maps 缓存），
 *      因此白名单调用无论来自 libc 内部的 svc，还是任意 APK 内 .so 的裸 svc #0，
 *      都会按实际触发 IP 归属；
 *   3) 高频路径尽量少做工作：supervisor 只负责 RECV -> CONTINUE -> 入队；
 *      开启字符串参数日志时，supervisor 会在 CONTINUE 前读取目标内存中的
 *      字符串并随记录入队；so 归属、映射刷新、日志格式化仍在 logger 线程；
 *   4) supervisor/logger 在安装过滤器之前创建，不受过滤器影响，避免通知递归和死锁。
 *
 * 重要限制：
 *   - USER_NOTIF 只提供系统调用入口信息，无法在不模拟系统调用的情况下拿到返回值，
 *     因此本模式日志只有入口参数和来源 so，不包含 ret；
 *   - 现有线程在安装过滤器时（除主线程外）不会被影响；之后由主线程继承创建的线程
 *     才受过滤器监控；构造时只有主线程时覆盖率才是完整的；
 *   - fork 出的子进程会继承过滤器，但其地址空间/线程归属不属于当前进程，本库只回复
 *     CONTINUE 而不读取或错误归属它的 so；
 *   - 白名单内系统调用仍有内核/用户态往返开销；日志本身有有界队列保护，队列满时
 *     会丢弃日志记录但不会阻塞应用系统调用。
 */

#define _GNU_SOURCE

#include <android/log.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <sched.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "syscall_names_arm64.h"

#ifndef SECCOMP_FILTER_FLAG_NEW_LISTENER
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#endif
#ifndef SECCOMP_RET_USER_NOTIF
#define SECCOMP_RET_USER_NOTIF 0x7fc00000U
#endif
#ifndef SECCOMP_USER_NOTIF_FLAG_CONTINUE
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE (1U << 0)
#endif
#ifndef AUDIT_ARCH_AARCH64
#define AUDIT_ARCH_AARCH64 0xC00000B7U
#endif
#ifndef __NR_seccomp
#define __NR_seccomp 277
#endif
#ifndef __NR_tgkill
#define __NR_tgkill 131
#endif
#ifndef __NR_getpid
#define __NR_getpid 172
#endif
#ifndef __NR_process_vm_readv
#define __NR_process_vm_readv 270
#endif

/* NDK 21 头文件缺少的较新系统调用号，按 Linux AArch64 通用编号补齐。 */
#ifndef __NR_clone3
#define __NR_clone3 435
#endif
#ifndef __NR_close_range
#define __NR_close_range 436
#endif
#ifndef __NR_openat2
#define __NR_openat2 437
#endif
#ifndef __NR_faccessat2
#define __NR_faccessat2 439
#endif
#ifndef __NR_epoll_pwait2
#define __NR_epoll_pwait2 441
#endif
#ifndef BPF_MAXINSNS
#define BPF_MAXINSNS 4096
#endif

/*
 * 监控白名单：分类和具体系统调用都在 seccomp_syscall_groups.h 中配置。
 * 本库只对白名单里的系统调用向内核请求 USER_NOTIF，其余系统调用直接 ALLOW。
 */
#include "seccomp_syscall_groups.h"

#define SVCHOOK_LOG_TAG "SvcHook"
#define SVCHOOK_VERSION "1.43"

/* 通知队列（supervisor 生产、logger 消费），容量必须是 2 的幂。 */
#ifndef SVCHOOK_SECCOMP_QUEUE_CAP
#define SVCHOOK_SECCOMP_QUEUE_CAP 16384u
#endif
#define SVCHOOK_SECCOMP_QUEUE_MASK (SVCHOOK_SECCOMP_QUEUE_CAP - 1u)

/*
 * 每个进程最多写入多少条调用日志；0 表示不限制（默认）。
 * 这是日志量保护，不是过滤范围：达到上限后白名单系统调用仍会被 USER_NOTIF 拦截并 CONTINUE。
 * 调试/压测时可在编译命令加 -DSVCHOOK_SECCOMP_MAX_RECORDS=200 控制日志量。
 */
#ifndef SVCHOOK_SECCOMP_MAX_RECORDS
#define SVCHOOK_SECCOMP_MAX_RECORDS 0u
#endif

/*
 * 调试开关：只在日志中保留指定目标 so 的调用（默认 0 关闭）。
 * 仅用于在巨大的全量日志里核对某个 APK 内 so 的裸 svc 是否被 seccomp 截到。
 */
/* /proc/self/maps 可执行映射缓存上限；Unity/广告 SDK 加载后会多出许多映射。 */
#define SVCHOOK_SECCOMP_MAX_MODULES 1024
#define SVCHOOK_SECCOMP_MAX_RANGES 8192
#define SVCHOOK_SECCOMP_PATH_MAX 384
#define SVCHOOK_SECCOMP_NAME_MAX 256

/*
 * 字符串参数日志：
 *   - 最多记录 2 个参数；当前白名单里最多两个字符串参数（renameat/linkat/symlinkat）。
 *   - 每个字符串最多 255 字节 + NUL；更长时保持截断状态并打省略号。
 *   - 只有 SVCHOOK_LOG_STRINGS=1 时才分配每槽字符串缓冲，关闭时没有这块内存开销。
 */
#define SVCHOOK_SECCOMP_STR_ARGS 2
#define SVCHOOK_SECCOMP_STR_MAX 256

/* 字符串参数读取结果，记录在 svcseccomp_record_t 里交给 logger 打印。 */
enum {
    SVCHOOK_SECCOMP_STR_NONE = 0,
    SVCHOOK_SECCOMP_STR_OK = 1,
    SVCHOOK_SECCOMP_STR_NULL = 2,
    SVCHOOK_SECCOMP_STR_UNREADABLE = 3,
    SVCHOOK_SECCOMP_STR_TRUNCATED = 4,
};

/* 单条日志缓冲区大小。 */
#define SVCHOOK_SECCOMP_LOG_BYTES 3072

/* IP 页缓存槽数，避免每条被监控调用都做一次区间二分查找。 */
#define SVCHOOK_SECCOMP_IP_CACHE_SLOTS 256

/* 新库文件加载后，maps 缓存缺少目标条目的情况下最多多久刷新一次。 */
#define SVCHOOK_SECCOMP_MAPS_REFRESH_MS 20u

/* 当前进程线程 TID 正向缓存；未命中时先用 tgkill 验证，避免每条通知都发系统调用。 */
#define SVCHOOK_SECCOMP_TID_CACHE_SLOTS 256

/* 系统调用名直接索引表覆盖的编号上限（当前表最大编号约 462）。 */
#define SVCHOOK_SECCOMP_NAME_TABLE_MAX 1024

#define SVCHOOK_I(...) \
    __android_log_print(ANDROID_LOG_INFO, SVCHOOK_LOG_TAG, __VA_ARGS__)

_Static_assert((SVCHOOK_SECCOMP_QUEUE_CAP & (SVCHOOK_SECCOMP_QUEUE_CAP - 1u)) == 0u,
               "seccomp 日志队列容量必须是 2 的幂");

/* 与 svcseccomp_syscall.S 中的 ABI 对应。 */
extern long svcseccomp_raw_syscall6(long nr, long a0, long a1, long a2,
                                    long a3, long a4, long a5);

typedef struct {
    uint64_t ip;       /* seccomp_data.instruction_pointer，AArch64 上在 svc 后一条指令 */
    uint64_t args[6];  /* 系统调用入口参数 x0..x5 */
    uint32_t tid;      /* 触发通知的线程 ID */
    int32_t nr;        /* 系统调用号 */
    uint8_t str_status[SVCHOOK_SECCOMP_STR_ARGS]; /* 见 SVCHOOK_SECCOMP_STR_* */
} svcseccomp_record_t;

_Static_assert(sizeof(svcseccomp_record_t) == 72,
               "seccomp 日志记录大小应与缓存布局一致");

/* 主线程与 supervisor 共享 listener fd：-1 尚未安装，-2 安装失败。 */
static int g_listener_fd = -1;
static int g_supervisor_ready;
static int g_logger_ready;

/* 通知记录环形队列。 */
static svcseccomp_record_t g_record_queue[SVCHOOK_SECCOMP_QUEUE_CAP];
static uint32_t g_queue_head; /* supervisor 写 */
static uint32_t g_queue_tail; /* logger 读 */
static uint64_t g_dropped_records;
static uint64_t g_enqueued_records;
static int g_record_cap_notice_printed;

/*
 * 字符串参数日志开关（由环境变量 SVCHOOK_LOG_STRINGS=1 打开）。
 * 字符串缓冲按队列槽存放，和记录共用 head/tail；只有开关打开时才分配。
 */
static int g_log_strings;
static char (*g_record_strings)[SVCHOOK_SECCOMP_STR_ARGS][SVCHOOK_SECCOMP_STR_MAX];

/* 系统调用号 -> 名称直接索引表，在安装过滤器前初始化。 */
static const char *g_syscall_name_by_nr[SVCHOOK_SECCOMP_NAME_TABLE_MAX];

/* 白名单条目：系统调用号 + 分类名；由 seccomp_syscall_groups.h 展开。 */
typedef struct {
    int nr;
    const char *category;
} svcseccomp_monitored_t;

#define SVCHOOK_SECCOMP_LIST_ENTRY(category, nr) { (int)(nr), (category) },
static const svcseccomp_monitored_t g_monitored_syscalls[] = {
    SVCHOOK_SECCOMP_SYSCALL_LIST(SVCHOOK_SECCOMP_LIST_ENTRY)
};
#undef SVCHOOK_SECCOMP_LIST_ENTRY

#define SVCHOOK_SECCOMP_COUNT_ENTRY(category, nr) + 1
enum {
    SVCHOOK_SECCOMP_MONITORED_COUNT =
        0 SVCHOOK_SECCOMP_SYSCALL_LIST(SVCHOOK_SECCOMP_COUNT_ENTRY)
};
#undef SVCHOOK_SECCOMP_COUNT_ENTRY

_Static_assert(SVCHOOK_SECCOMP_MONITORED_COUNT > 0,
               "至少需要在 seccomp_syscall_groups.h 中启用一个系统调用");

/* 去重后的实际 BPF 白名单；category 仅用于日志显示。 */
static int g_filter_syscalls[SVCHOOK_SECCOMP_MONITORED_COUNT];
static int g_filter_syscalls_count;
static const char *g_syscall_category_by_nr[SVCHOOK_SECCOMP_NAME_TABLE_MAX];

/* 当前进程 TID 正向缓存。supervisor 不读取 tracee 内存，不需要额外锁。 */
static uint32_t g_current_tid_cache[SVCHOOK_SECCOMP_TID_CACHE_SLOTS];
static int g_foreign_notice_printed;

/* maps 模块表和可执行区间表，只由 logger 线程访问。 */
typedef struct {
    char path[SVCHOOK_SECCOMP_PATH_MAX];
    char name[SVCHOOK_SECCOMP_NAME_MAX];
} svcseccomp_module_t;

typedef struct {
    uintptr_t start;
    uintptr_t end;
    uint64_t file_offset;
    uint16_t module_index;
} svcseccomp_range_t;

static svcseccomp_module_t g_modules[SVCHOOK_SECCOMP_MAX_MODULES];
static svcseccomp_range_t g_ranges[SVCHOOK_SECCOMP_MAX_RANGES];
static int g_module_count;
static int g_range_count;
static int g_maps_loaded;
static uint64_t g_last_maps_refresh_ms;

/* IP 页 -> 映射区间缓存；每次 maps 刷新后清空。 */
typedef struct {
    uintptr_t page;
    uint16_t range_index;
    uint8_t valid;
} svcseccomp_ip_cache_t;

static svcseccomp_ip_cache_t g_ip_cache[SVCHOOK_SECCOMP_IP_CACHE_SLOTS];

/* ====================================================================== */
/* 时间、名称与小工具                                                     */
/* ====================================================================== */

static uint64_t svcseccomp_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void svcseccomp_init_tables(void) {
    memset(g_syscall_name_by_nr, 0, sizeof(g_syscall_name_by_nr));
    for (int i = 0; i < g_svc_syscall_names_count; i++) {
        long nr = g_svc_syscall_names[i].nr;
        if (nr >= 0 && nr < SVCHOOK_SECCOMP_NAME_TABLE_MAX) {
            g_syscall_name_by_nr[nr] = g_svc_syscall_names[i].name;
        }
    }

    memset(g_syscall_category_by_nr, 0, sizeof(g_syscall_category_by_nr));
    g_filter_syscalls_count = 0;
    size_t count = sizeof(g_monitored_syscalls) / sizeof(g_monitored_syscalls[0]);
    for (size_t i = 0; i < count; i++) {
        int nr = g_monitored_syscalls[i].nr;
        if (nr >= 0 && nr < SVCHOOK_SECCOMP_NAME_TABLE_MAX &&
            g_syscall_category_by_nr[nr] == NULL) {
            g_syscall_category_by_nr[nr] = g_monitored_syscalls[i].category;
        }
        int already = 0;
        for (int j = 0; j < g_filter_syscalls_count; j++) {
            if (g_filter_syscalls[j] == nr) {
                already = 1;
                break;
            }
        }
        if (!already) g_filter_syscalls[g_filter_syscalls_count++] = nr;
    }
}

static const char *svcseccomp_syscall_name(int nr) {
    if (nr >= 0 && nr < SVCHOOK_SECCOMP_NAME_TABLE_MAX) {
        const char *name = g_syscall_name_by_nr[nr];
        if (name != NULL) return name;
    }
    return "unknown";
}

static const char *svcseccomp_syscall_category(int nr) {
    if (nr >= 0 && nr < SVCHOOK_SECCOMP_NAME_TABLE_MAX) {
        const char *category = g_syscall_category_by_nr[nr];
        if (category != NULL) return category;
    }
    return "未知";
}

/* 安装过滤器前读取 /proc/self/status 的 Threads 字段，仅用于诊断覆盖率。 */
static int svcseccomp_existing_thread_count(void) {
    FILE *fp = fopen("/proc/self/status", "r");
    if (fp == NULL) return -1;
    char line[256];
    int count = -1;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (sscanf(line, "Threads: %d", &count) == 1) break;
    }
    fclose(fp);
    return count;
}

/* ====================================================================== */
/* /proc/self/maps 缓存：按触发 IP 找 so basename 与该 so 内的文件偏移        */
/* ====================================================================== */

static void svcseccomp_strip_deleted_suffix(char *path) {
    static const char suffix[] = " (deleted)";
    size_t len = strlen(path);
    size_t slen = sizeof(suffix) - 1u;
    if (len >= slen && strcmp(path + len - slen, suffix) == 0) {
        path[len - slen] = 0;
    }
}

/* 从完整路径中取 basename；[anon]/[vdso] 保留原样。 */
static const char *svcseccomp_basename(const char *path) {
    if (path == NULL || path[0] == 0) return "[anon]";
    const char *slash = strrchr(path, '/');
    if (slash != NULL && slash[1] != 0) return slash + 1;
    return path;
}

/* 返回模块下标；没有空间时返回 -1。 */
static int svcseccomp_get_module_index(const char *path) {
    for (int i = 0; i < g_module_count; i++) {
        if (strcmp(g_modules[i].path, path) == 0) return i;
    }
    if (g_module_count >= SVCHOOK_SECCOMP_MAX_MODULES) return -1;

    int idx = g_module_count++;
    snprintf(g_modules[idx].path, sizeof(g_modules[idx].path), "%s", path);
    snprintf(g_modules[idx].name, sizeof(g_modules[idx].name), "%s",
             svcseccomp_basename(path));
    return idx;
}

/*
 * 重建可执行映射缓存。
 * 只在 logger 线程调用（安装过滤器前后均可），不读取 tracee 内存，
 * 也不调用 dladdr/dl_iterate_phdr，避免与 App 的 loader lock 死锁。
 */
static void svcseccomp_maps_refresh(void) {
    g_module_count = 0;
    g_range_count = 0;
    memset(g_ip_cache, 0, sizeof(g_ip_cache));

    FILE *fp = fopen("/proc/self/maps", "r");
    if (fp != NULL) {
        char line[1024];
        while (fgets(line, sizeof(line), fp) != NULL) {
            unsigned long start = 0;
            unsigned long end = 0;
            unsigned long file_offset = 0;
            char perms[8];
            int consumed = 0;
            int fields = sscanf(line, "%lx-%lx %7s %lx %*s %*s %n",
                                &start, &end, perms, &file_offset, &consumed);
            if (fields < 4 || consumed <= 0 || consumed > (int)strlen(line)) continue;
            /* 只缓存可执行映射，权限字段第三位为 x（r-xp）。 */
            if (strlen(perms) < 3 || perms[2] != 'x') continue;
            if (end <= start) continue;

            char *path = line + consumed;
            while (*path == ' ') path++;
            size_t len = strlen(path);
            while (len > 0 &&
                   (path[len - 1] == '\n' || path[len - 1] == '\r' ||
                    path[len - 1] == ' ')) {
                path[--len] = 0;
            }
            svcseccomp_strip_deleted_suffix(path);
            /*
             * 匿名可执行映射（JIT、libc 内部区域等）的名称往往带不同后缀；
             * 统一合并成一个 [anon] 模块，避免大量不同的匿名名占满模块表。
             */
            if (path[0] == 0 || strncmp(path, "[anon", 5) == 0) {
                strcpy(path, "[anon]");
            }

            if (g_range_count >= SVCHOOK_SECCOMP_MAX_RANGES) break;
            int module_idx = svcseccomp_get_module_index(path);
            if (module_idx < 0) break;

            svcseccomp_range_t *range = &g_ranges[g_range_count++];
            range->start = (uintptr_t)start;
            range->end = (uintptr_t)end;
            range->file_offset = (uint64_t)file_offset;
            range->module_index = (uint16_t)module_idx;
        }
        fclose(fp);
    }

    g_maps_loaded = 1;
    g_last_maps_refresh_ms = svcseccomp_now_ms();
}

/* 在已建立的按地址升序区间表里找 ip 所在区间。 */
static int svcseccomp_find_range(uintptr_t ip) {
    int lo = 0;
    int hi = g_range_count - 1;
    int best = -1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (g_ranges[mid].start <= ip) {
            best = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    if (best >= 0 && ip < g_ranges[best].end) return best;
    return -1;
}

/*
 * 解析触发地址所在模块和文件偏移。
 * seccomp_data.instruction_pointer 在 AArch64 上指向 svc 后一条指令，所以这里先减 4
 * 得到真正的 svc 站点地址，再用它查 maps 和计算偏移。
 */
static void svcseccomp_resolve_site(uintptr_t raw_ip,
                                    const char **out_so,
                                    uint64_t *out_offset) {
    *out_so = "[unknown]";
    *out_offset = 0;

    if (raw_ip < 4) return;
    uintptr_t site_ip = raw_ip - 4;

    if (!g_maps_loaded) svcseccomp_maps_refresh();

    uintptr_t page = site_ip & ~(uintptr_t)0xfffu;
    unsigned int slot = (unsigned int)((page >> 12) &
                                       (SVCHOOK_SECCOMP_IP_CACHE_SLOTS - 1));
    svcseccomp_ip_cache_t *cached = &g_ip_cache[slot];
    int range_idx = -1;
    if (cached->valid && cached->page == page &&
        cached->range_index < g_range_count) {
        range_idx = (int)cached->range_index;
        if (!(site_ip >= g_ranges[range_idx].start &&
              site_ip < g_ranges[range_idx].end)) {
            range_idx = -1;
        }
    }
    if (range_idx < 0) {
        range_idx = svcseccomp_find_range(site_ip);
        if (range_idx < 0) {
            uint64_t now = svcseccomp_now_ms();
            if (now >= g_last_maps_refresh_ms + SVCHOOK_SECCOMP_MAPS_REFRESH_MS) {
                svcseccomp_maps_refresh();
                range_idx = svcseccomp_find_range(site_ip);
            }
        }
        if (range_idx >= 0) {
            cached->page = page;
            cached->range_index = (uint16_t)range_idx;
            cached->valid = 1;
        } else {
            cached->valid = 0;
        }
    }

    if (range_idx < 0) {
        static int unknown_logs;
        if (__atomic_fetch_add(&unknown_logs, 1, __ATOMIC_RELAXED) < 3) {
            SVCHOOK_I("SvcHook v%s seccomp 无法从 maps 归属 IP=0x%llx "
                      "(ranges=%d modules=%d)",
                      SVCHOOK_VERSION, (unsigned long long)site_ip,
                      g_range_count, g_module_count);
        }
        return;
    }
    const svcseccomp_range_t *range = &g_ranges[range_idx];
    const char *name = g_modules[range->module_index].name;
    *out_so = name[0] != 0 ? name : "[anonymous]";
    *out_offset = range->file_offset +
                  (uint64_t)(site_ip - range->start);
}

/* ====================================================================== */
/* supervisor：只做 RECV / CONTINUE / 入队                                 */
/* ====================================================================== */

static long svcseccomp_raw_ioctl(long fd, unsigned long request, void *arg) {
    return svcseccomp_raw_syscall6(__NR_ioctl, fd, (long)request,
                                   (long)arg, 0, 0, 0);
}

/*
 * 回复 CONTINUE，让被拦截的原始系统调用继续执行。
 * 使用裸 ioctl，避免 supervisor 被自己的过滤器再次通知（supervisor 本身未安装过滤器）。
 */
static void svcseccomp_send_continue(int listener_fd, uint64_t id) {
    struct seccomp_notif_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.id = id;
    resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    (void)svcseccomp_raw_ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
}

/* 只查“已确认属于当前进程”的正向缓存，不发起系统调用。 */
static int svcseccomp_tid_in_positive_cache(uint32_t tid) {
    if (tid == 0) return 0;
    unsigned int slot = (unsigned int)(((tid * 2654435761u) >> 24) &
                                       (SVCHOOK_SECCOMP_TID_CACHE_SLOTS - 1));
    return __atomic_load_n(&g_current_tid_cache[slot], __ATOMIC_RELAXED) == tid;
}

/* 确认通知线程属于当前进程；仅对首次遇到的新线程调用 tgkill。 */
static int svcseccomp_tid_is_current(uint32_t tid) {
    if (tid == 0) return 0;
    if (svcseccomp_tid_in_positive_cache(tid)) return 1;

    long pid = svcseccomp_raw_syscall6(__NR_getpid, 0, 0, 0, 0, 0, 0);
    long r = svcseccomp_raw_syscall6(__NR_tgkill, pid, (long)tid, 0, 0, 0, 0);
    if (r != 0) return 0;

    unsigned int slot = (unsigned int)(((tid * 2654435761u) >> 24) &
                                       (SVCHOOK_SECCOMP_TID_CACHE_SLOTS - 1));
    __atomic_store_n(&g_current_tid_cache[slot], tid, __ATOMIC_RELAXED);
    return 1;
}

/*
 * 把 listener fd 复制到较高的 fd 号，避免 App 在启动时关掉 0/1/2/3 等低 fd
 * 时把 listener 一起关掉。复制失败时退回原始 fd。
 */
static int svcseccomp_dup_listener(int low_fd) {
    int high_fd = fcntl(low_fd, F_DUPFD_CLOEXEC, 1000);
    if (high_fd < 0) high_fd = fcntl(low_fd, F_DUPFD_CLOEXEC, 512);
    if (high_fd < 0) high_fd = fcntl(low_fd, F_DUPFD_CLOEXEC, 64);
    if (high_fd < 0) return low_fd;
    close(low_fd);
    return high_fd;
}

/* 查系统调用表：返回字符串参数个数，并给出参数下标（没有则为 -1）。 */
static int svcseccomp_string_arg_indices(int nr, int *arg0, int *arg1) {
    *arg0 = -1;
    *arg1 = -1;
    switch (nr) {
#define X(nr_, index0, index1) case nr_: *arg0 = (index0); *arg1 = (index1); break;
#include "seccomp_string_args.h"
#undef X
        default:
            break;
    }
    return *arg0 >= 0 ? 1 + (*arg1 >= 0) : 0;
}

/*
 * 在 CONTINUE 前读取目标线程内存里的 C 字符串。
 * 用 process_vm_readv 读当前进程，避免坏指针直接解引用导致 supervisor 崩溃。
 * 返回 SVCHOOK_SECCOMP_STR_* 状态；out 始终会被 NUL 结尾。
 */
static int svcseccomp_read_user_string(uint64_t addr, char *out, size_t out_size) {
    if (out_size < 2) return SVCHOOK_SECCOMP_STR_UNREADABLE;
    out[0] = 0;
    if (addr == 0) return SVCHOOK_SECCOMP_STR_NULL;

#ifdef __NR_process_vm_readv
    struct iovec local_iov;
    struct iovec remote_iov;
    local_iov.iov_base = out;
    local_iov.iov_len = out_size - 1;
    remote_iov.iov_base = (void *)(uintptr_t)addr;
    remote_iov.iov_len = out_size - 1;
    long pid = svcseccomp_raw_syscall6(__NR_getpid, 0, 0, 0, 0, 0, 0);
    long ret = svcseccomp_raw_syscall6(__NR_process_vm_readv, pid,
                                       (long)&local_iov, 1,
                                       (long)&remote_iov, 1, 0);
    if (ret <= 0) return SVCHOOK_SECCOMP_STR_UNREADABLE;
    size_t copied = (size_t)ret;
    if (copied >= out_size) copied = out_size - 1;
    out[copied] = 0;
    if (memchr(out, 0, copied) == NULL) {
        return SVCHOOK_SECCOMP_STR_TRUNCATED;
    }
    return SVCHOOK_SECCOMP_STR_OK;
#else
    (void)addr;
    return SVCHOOK_SECCOMP_STR_UNREADABLE;
#endif
}

/* fork 子进程通知只提示一次，避免大量子进程日志刷屏。 */
static void svcseccomp_note_foreign(uint32_t tid) {
    if (!__atomic_exchange_n(&g_foreign_notice_printed, 1, __ATOMIC_RELAXED)) {
        SVCHOOK_I("SvcHook v%s seccomp 检测到 fork 子进程通知(tid=%u)，"
                  "已继续执行但不归入当前进程 so 统计",
                  SVCHOOK_VERSION, tid);
    }
}

static void *svcseccomp_supervisor(void *arg) {
    (void)arg;
    __atomic_store_n(&g_supervisor_ready, 1, __ATOMIC_RELEASE);

    int low_fd;
    for (;;) {
        low_fd = __atomic_load_n(&g_listener_fd, __ATOMIC_ACQUIRE);
        if (low_fd == -2) return NULL;
        if (low_fd >= 0) break;
        sched_yield();
    }

    int listener_fd = svcseccomp_dup_listener(low_fd);
    SVCHOOK_I("SvcHook v%s seccomp 常用系统调用监控已生效: pid=%d tid=%ld "
              "listener_fd=%d (USER_NOTIF，每条白名单系统调用入口；不记录返回值)",
              SVCHOOK_VERSION, (int)getpid(),
              svcseccomp_raw_syscall6(__NR_gettid, 0, 0, 0, 0, 0, 0),
              listener_fd);

    for (;;) {
        struct seccomp_notif req;
        memset(&req, 0, sizeof(req));
        long r = svcseccomp_raw_ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_RECV,
                                      &req);
        if (r < 0) {
            long err = -r;
            if (err == EINTR || err == ENOENT) continue;
            /* 不退出：退出会让应用线程永远等不到回复。限速重试。 */
            static int read_errors;
            if (__atomic_fetch_add(&read_errors, 1, __ATOMIC_RELAXED) < 3) {
                SVCHOOK_I("SvcHook v%s seccomp RECV 失败: ret=%ld",
                          SVCHOOK_VERSION, r);
            }
            struct timespec ts = {0, 1000000L};
            nanosleep(&ts, NULL);
            continue;
        }

        /*
         * 先从通知里复制数据。开启字符串参数时，需要在 CONTINUE 前读取目标
         * 线程内存里的字符串；会员判断先于读取，避免把 fork 子进程的数据
         * 归属到当前进程。关闭字符串参数时保持原来的“先 CONTINUE”快路径。
         * 来源 so 归属和格式化交给 logger 线程。
         */
        svcseccomp_record_t rec;
        memset(&rec, 0, sizeof(rec));
        rec.ip = (uint64_t)req.data.instruction_pointer;
        rec.tid = (uint32_t)req.pid;
        rec.nr = (int32_t)req.data.nr;
        for (int i = 0; i < 6; i++) rec.args[i] = (uint64_t)req.data.args[i];

        int string_index0 = -1;
        int string_index1 = -1;
        int string_count = 0;
        if (g_log_strings && g_record_strings != NULL) {
            string_count = svcseccomp_string_arg_indices((int)rec.nr,
                                                         &string_index0,
                                                         &string_index1);
        }
        char captured[SVCHOOK_SECCOMP_STR_ARGS][SVCHOOK_SECCOMP_STR_MAX];
        uint8_t captured_status[SVCHOOK_SECCOMP_STR_ARGS] = {0};
        int membership_checked = 0;
        int current = 0;

        if (string_count > 0) {
            /* 字符串读取前先确认是当前进程线程；否则只 CONTINUE 不读内存。 */
            current = svcseccomp_tid_in_positive_cache(rec.tid);
            if (!current) current = svcseccomp_tid_is_current(rec.tid);
            membership_checked = 1;
            if (!current) {
                svcseccomp_send_continue(listener_fd, req.id);
                svcseccomp_note_foreign(rec.tid);
                continue;
            }
            if (string_index0 >= 0 && string_index0 < 6) {
                captured_status[0] = (uint8_t)svcseccomp_read_user_string(
                    rec.args[string_index0], captured[0], sizeof(captured[0]));
            }
            if (string_count > 1 && string_index1 >= 0 && string_index1 < 6) {
                captured_status[1] = (uint8_t)svcseccomp_read_user_string(
                    rec.args[string_index1], captured[1], sizeof(captured[1]));
            }
        }

        svcseccomp_send_continue(listener_fd, req.id);

        if (!membership_checked) {
            /* 未开启字符串参数时保持原快路径：先让线程继续，再判断归属。 */
            current = svcseccomp_tid_in_positive_cache(rec.tid);
            if (!current) current = svcseccomp_tid_is_current(rec.tid);
            if (!current) {
                svcseccomp_note_foreign(rec.tid);
                continue;
            }
        }

        uint32_t head = __atomic_load_n(&g_queue_head, __ATOMIC_RELAXED);
        uint32_t tail = __atomic_load_n(&g_queue_tail, __ATOMIC_ACQUIRE);
        if (SVCHOOK_SECCOMP_MAX_RECORDS != 0u &&
            g_enqueued_records >= SVCHOOK_SECCOMP_MAX_RECORDS) {
            if (!__atomic_exchange_n(&g_record_cap_notice_printed, 1,
                                     __ATOMIC_RELAXED)) {
                SVCHOOK_I("SvcHook v%s seccomp 日志达到每进程上限 %u 条，"
                          "后续白名单系统调用仍会过滤并 CONTINUE，但不再写日志",
                          SVCHOOK_VERSION,
                          (unsigned int)SVCHOOK_SECCOMP_MAX_RECORDS);
            }
            continue;
        }
        if ((uint32_t)(head - tail) >= SVCHOOK_SECCOMP_QUEUE_CAP) {
            (void)__atomic_fetch_add(&g_dropped_records, 1, __ATOMIC_RELAXED);
            continue;
        }
        uint32_t slot = head & SVCHOOK_SECCOMP_QUEUE_MASK;
        if (string_count > 0) {
            for (int si = 0; si < SVCHOOK_SECCOMP_STR_ARGS; si++) {
                rec.str_status[si] = captured_status[si];
                if (captured_status[si] == SVCHOOK_SECCOMP_STR_OK ||
                    captured_status[si] == SVCHOOK_SECCOMP_STR_TRUNCATED) {
                    memcpy(g_record_strings[slot][si], captured[si],
                           SVCHOOK_SECCOMP_STR_MAX);
                }
            }
        }
        g_record_queue[slot] = rec;
        g_enqueued_records++;
        __atomic_store_n(&g_queue_head, head + 1u, __ATOMIC_RELEASE);
    }
}

/* ====================================================================== */
/* logger：消费通知队列、映射来源、输出 logcat                              */
/* ====================================================================== */

/* 把任意字符串转成单行日志文本：转义引号/反斜杠/控制字符，非 ASCII 原样保留。 */
static void svcseccomp_escape_string(const char *in, char *out, size_t out_size) {
    if (out_size == 0) return;
    static const char hex_digits[] = "0123456789abcdef";
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p != 0; p++) {
        if (*p == '\\' || *p == '"') {
            if (o + 2 >= out_size) break;
            out[o++] = '\\';
            out[o++] = (char)*p;
        } else if (*p == '\n') {
            if (o + 2 >= out_size) break;
            out[o++] = '\\';
            out[o++] = 'n';
        } else if (*p == '\r') {
            if (o + 2 >= out_size) break;
            out[o++] = '\\';
            out[o++] = 'r';
        } else if (*p == '\t') {
            if (o + 2 >= out_size) break;
            out[o++] = '\\';
            out[o++] = 't';
        } else if (*p < 0x20 || *p == 0x7f) {
            if (o + 4 >= out_size) break;
            out[o++] = '\\';
            out[o++] = 'x';
            out[o++] = hex_digits[(*p >> 4) & 0x0f];
            out[o++] = hex_digits[*p & 0x0f];
        } else {
            if (o + 1 >= out_size) break;
            out[o++] = (char)*p;
        }
    }
    out[o] = 0;
}

static void svcseccomp_log_append(char *buf, size_t cap, size_t *used,
                                  const char *fmt, ...) {
    if (cap == 0 || *used >= cap) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *used, cap - *used, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    size_t add = (size_t)n;
    if (add > cap - 1 - *used) add = cap - 1 - *used;
    *used += add;
    buf[*used] = 0;
}

static void svcseccomp_log_record(const svcseccomp_record_t *rec,
                                  const char strings[SVCHOOK_SECCOMP_STR_ARGS][SVCHOOK_SECCOMP_STR_MAX]) {
    const char *so = "[unknown]";
    uint64_t offset = 0;
    svcseccomp_resolve_site((uintptr_t)rec->ip, &so, &offset);
    const char *category = svcseccomp_syscall_category(rec->nr);

    char buf[SVCHOOK_SECCOMP_LOG_BYTES];
    int n = snprintf(buf, sizeof(buf),
                     "[seccomp] tid=%u nr=%d cat=%s syscall=%s so=%s offset=0x%llx "
                     "a0=0x%llx a1=0x%llx a2=0x%llx a3=0x%llx a4=0x%llx "
                     "a5=0x%llx ip=0x%llx",
                     rec->tid, (int)rec->nr, category,
                     svcseccomp_syscall_name((int)rec->nr), so,
                     (unsigned long long)offset,
                     (unsigned long long)rec->args[0],
                     (unsigned long long)rec->args[1],
                     (unsigned long long)rec->args[2],
                     (unsigned long long)rec->args[3],
                     (unsigned long long)rec->args[4],
                     (unsigned long long)rec->args[5],
                     (unsigned long long)rec->ip);
    if (n > 0) {
        size_t used = (size_t)n;
        if (used >= sizeof(buf)) used = sizeof(buf) - 1;
        if (strings != NULL) {
            int index0 = -1;
            int index1 = -1;
            int count = svcseccomp_string_arg_indices((int)rec->nr,
                                                      &index0, &index1);
            for (int si = 0; si < count; si++) {
                int index = si == 0 ? index0 : index1;
                uint8_t status = rec->str_status[si];
                if (status == SVCHOOK_SECCOMP_STR_NONE) continue;
                if (status == SVCHOOK_SECCOMP_STR_NULL) {
                    svcseccomp_log_append(buf, sizeof(buf), &used,
                                          " str%d=NULL", index);
                } else if (status == SVCHOOK_SECCOMP_STR_UNREADABLE) {
                    svcseccomp_log_append(buf, sizeof(buf), &used,
                                          " str%d=<unreadable>", index);
                } else {
                    char esc[SVCHOOK_SECCOMP_STR_MAX * 4 + 4];
                    svcseccomp_escape_string(strings[si], esc, sizeof(esc));
                    const char *truncated =
                        status == SVCHOOK_SECCOMP_STR_TRUNCATED ? "..." : "";
                    svcseccomp_log_append(buf, sizeof(buf), &used,
                                          " str%d=\"%s%s\"", index, esc,
                                          truncated);
                }
            }
        }
        __android_log_write(ANDROID_LOG_INFO, SVCHOOK_LOG_TAG, buf);
    }
}

static void *svcseccomp_logger(void *arg) {
    (void)arg;
    /* 先建好 maps 缓存再放行主线程安装过滤器；以后缺模块时按需刷新。 */
    svcseccomp_maps_refresh();
    SVCHOOK_I("SvcHook v%s seccomp maps 缓存: modules=%d ranges=%d",
              SVCHOOK_VERSION, g_module_count, g_range_count);
    if (g_range_count > 0) {
        const svcseccomp_range_t *first = &g_ranges[0];
        SVCHOOK_I("SvcHook v%s seccomp maps 首区间: 0x%llx-0x%llx %s",
                  SVCHOOK_VERSION,
                  (unsigned long long)first->start,
                  (unsigned long long)first->end,
                  g_modules[first->module_index].name);
    }
    __atomic_store_n(&g_logger_ready, 1, __ATOMIC_RELEASE);

    uint32_t tail = 0;
    uint64_t reported_drops = 0;
    uint64_t last_drop_report_ms = 0;

    for (;;) {
        uint32_t head = __atomic_load_n(&g_queue_head, __ATOMIC_ACQUIRE);
        while (tail != head) {
            uint32_t slot = tail & SVCHOOK_SECCOMP_QUEUE_MASK;
            svcseccomp_record_t rec = g_record_queue[slot];
            char strings[SVCHOOK_SECCOMP_STR_ARGS][SVCHOOK_SECCOMP_STR_MAX];
            int any_status = rec.str_status[0] || rec.str_status[1];
            if (any_status && g_record_strings != NULL) {
                for (int si = 0; si < SVCHOOK_SECCOMP_STR_ARGS; si++) {
                    if (rec.str_status[si] == SVCHOOK_SECCOMP_STR_OK ||
                        rec.str_status[si] == SVCHOOK_SECCOMP_STR_TRUNCATED) {
                        memcpy(strings[si], g_record_strings[slot][si],
                               SVCHOOK_SECCOMP_STR_MAX);
                    }
                }
            }
            tail++;
            __atomic_store_n(&g_queue_tail, tail, __ATOMIC_RELEASE);
            svcseccomp_log_record(&rec, any_status ? strings : NULL);
        }

        uint64_t dropped = __atomic_load_n(&g_dropped_records,
                                           __ATOMIC_RELAXED);
        if (dropped != reported_drops) {
            uint64_t now = svcseccomp_now_ms();
            if (now >= last_drop_report_ms + 1000u) {
                SVCHOOK_I("SvcHook v%s seccomp 日志队列已满: 累计丢弃 %llu 条"
                          "日志（内核过滤与 CONTINUE 仍在工作）",
                          SVCHOOK_VERSION, (unsigned long long)dropped);
                reported_drops = dropped;
                last_drop_report_ms = now;
            }
        }

        if (tail == head) {
            struct timespec ts = {0, 1000000L}; /* 空闲时 1ms 轮询，控制 CPU */
            nanosleep(&ts, NULL);
        }
    }
}

/* ====================================================================== */
/* 安装入口                                                                */
/* ====================================================================== */

static void svcseccomp_bpf_stmt(struct sock_filter *f, uint16_t code,
                                uint32_t k) {
    f->code = code;
    f->jt = 0;
    f->jf = 0;
    f->k = k;
}

static void svcseccomp_bpf_jump(struct sock_filter *f, uint16_t code,
                                uint32_t k, uint8_t jt, uint8_t jf) {
    f->code = code;
    f->jt = jt;
    f->jf = jf;
    f->k = k;
}

/*
 * 成功安装后不能再从主线程调用任何 libc/log 函数（白名单内的调用会立刻触发
 * USER_NOTIF，而此时 supervisor 还在等 listener fd）。因此 set_fd 之后直接返回。
 *
 * 过滤器按 seccomp_syscall_groups.h 白名单动态生成：每个白名单系统调用两条指令，
 * 是白名单则 USER_NOTIF，否则最后统一 ALLOW。
 */
static void svcseccomp_install_filter(void) {
    struct sock_filter filter[2 * SVCHOOK_SECCOMP_MONITORED_COUNT + 8];
    int n = 0;

    /* 只监控本进程原生 AArch64 系统调用；32 位 compat 调用直接放行。 */
    svcseccomp_bpf_stmt(&filter[n++], BPF_LD | BPF_W | BPF_ABS,
                        (uint32_t)offsetof(struct seccomp_data, arch));
    svcseccomp_bpf_jump(&filter[n++], BPF_JMP | BPF_JEQ | BPF_K,
                        AUDIT_ARCH_AARCH64, 1, 0);
    svcseccomp_bpf_stmt(&filter[n++], BPF_RET | BPF_K,
                        SECCOMP_RET_ALLOW);

    svcseccomp_bpf_stmt(&filter[n++], BPF_LD | BPF_W | BPF_ABS,
                        (uint32_t)offsetof(struct seccomp_data, nr));
    for (int i = 0; i < g_filter_syscalls_count; i++) {
        svcseccomp_bpf_jump(&filter[n++], BPF_JMP | BPF_JEQ | BPF_K,
                            (uint32_t)g_filter_syscalls[i], 0, 1);
        svcseccomp_bpf_stmt(&filter[n++], BPF_RET | BPF_K,
                            SECCOMP_RET_USER_NOTIF);
    }
    svcseccomp_bpf_stmt(&filter[n++], BPF_RET | BPF_K,
                        SECCOMP_RET_ALLOW);

    if (n > BPF_MAXINSNS) {
        SVCHOOK_I("SvcHook v%s seccomp 白名单生成 %d 条 BPF 指令，超过内核上限 %d",
                  SVCHOOK_VERSION, n, BPF_MAXINSNS);
        __atomic_store_n(&g_listener_fd, -2, __ATOMIC_RELEASE);
        return;
    }

    struct sock_fprog prog = {
        .len = (unsigned short)n,
        .filter = filter,
    };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        SVCHOOK_I("SvcHook v%s seccomp PR_SET_NO_NEW_PRIVS 失败 errno=%d",
                  SVCHOOK_VERSION, errno);
        __atomic_store_n(&g_listener_fd, -2, __ATOMIC_RELEASE);
        return;
    }

    /* 使用汇编直连 SVC，避免安装成功后 libc syscall 包装再触发通知。 */
    long fd = svcseccomp_raw_syscall6(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                                      SECCOMP_FILTER_FLAG_NEW_LISTENER,
                                      (long)&prog, 0, 0, 0);
    if (fd < 0) {
        SVCHOOK_I("SvcHook v%s seccomp NEW_LISTENER 失败 ret=%ld",
                  SVCHOOK_VERSION, fd);
        __atomic_store_n(&g_listener_fd, -2, __ATOMIC_RELEASE);
        return;
    }

    __atomic_store_n(&g_listener_fd, (int)fd, __ATOMIC_RELEASE);
    /* 白名单内系统调用后续由 supervisor 的 listener 接管。 */
}

/*
 * 字符串参数日志开关由 注入so.bat 通过 wrap 环境变量传入：
 *   SVCHOOK_LOG_STRINGS=1 打开；其他值或未设置时关闭。
 * 关闭时不分配字符串队列内存，调用路径保持原来的快路径。
 */
static void svcseccomp_init_string_logging(void) {
    g_log_strings = 0;
    const char *flag = getenv("SVCHOOK_LOG_STRINGS");
    if (flag == NULL || flag[0] != '1' || flag[1] != '\0') return;

    g_record_strings = calloc(SVCHOOK_SECCOMP_QUEUE_CAP,
                              sizeof(*g_record_strings));
    if (g_record_strings == NULL) {
        SVCHOOK_I("SvcHook v%s seccomp 字符串参数日志开启失败：内存不足，已关闭",
                  SVCHOOK_VERSION);
        return;
    }
    g_log_strings = 1;
}

__attribute__((constructor)) static void svcseccomp_init(void) {
    /*
     * 本库是被 LD_PRELOAD 注入的；如果不清理该环境变量，App 之后 exec 的子程序
     * （例如 toybox）会再次加载本库并尝试安装第二个 USER_NOTIF 过滤器，导致
     * EBUSY 日志和多余线程。子进程仍会继承已安装的 seccomp 过滤器。
     */
    unsetenv("LD_PRELOAD");

    svcseccomp_init_tables();
    svcseccomp_init_string_logging();

    int existing_threads = svcseccomp_existing_thread_count();
    SVCHOOK_I("SvcHook v%s seccomp 准备安装: pid=%d tid=%ld 现有线程=%d "
              "白名单系统调用=%d 个 字符串参数=%s",
              SVCHOOK_VERSION, (int)getpid(),
              svcseccomp_raw_syscall6(__NR_gettid, 0, 0, 0, 0, 0, 0),
              existing_threads, g_filter_syscalls_count,
              g_log_strings ? "开" : "关");
    if (existing_threads > 1) {
        SVCHOOK_I("SvcHook v%s seccomp 提示: 安装前已存在的非主线程不会被过滤；"
                  "主线程之后创建的新线程会继承过滤器",
                  SVCHOOK_VERSION);
    }

    pthread_t thread;
    if (pthread_create(&thread, NULL, svcseccomp_supervisor, NULL) != 0) {
        SVCHOOK_I("SvcHook v%s seccomp supervisor 线程创建失败",
                  SVCHOOK_VERSION);
        return;
    }
    pthread_detach(thread);

    if (pthread_create(&thread, NULL, svcseccomp_logger, NULL) != 0) {
        SVCHOOK_I("SvcHook v%s seccomp logger 线程创建失败",
                  SVCHOOK_VERSION);
        __atomic_store_n(&g_listener_fd, -2, __ATOMIC_RELEASE);
        return;
    }
    pthread_detach(thread);

    while (!__atomic_load_n(&g_supervisor_ready, __ATOMIC_ACQUIRE)) {
        sched_yield();
    }
    while (!__atomic_load_n(&g_logger_ready, __ATOMIC_ACQUIRE)) {
        sched_yield();
    }

    svcseccomp_install_filter();
    /* 白名单内的系统调用由 supervisor 接管；这里直接返回。 */
}
