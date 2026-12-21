#ifndef SVCHOOK_TARGETS_H
#define SVCHOOK_TARGETS_H

// SvcHook 目标表结构：由 svcscan.py 自动生成的 svc_targets_generated.c 提供数据。
// module_name 对应 /proc/self/maps 里 ELF 的文件名（basename）；
// vaddr 是 ELF 链接视图地址；file_offset 是 ELF 文件内偏移。
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *module_name;
    uint64_t vaddr;
    uint64_t file_offset;
} svc_target_site_t;

extern const svc_target_site_t g_svc_target_sites[];
extern const size_t g_svc_target_site_count;
extern const char g_svc_target_package[];
extern const char g_svc_target_apk_sha256[];
extern const char g_svc_target_apk_name[];

#endif // SVCHOOK_TARGETS_H
