# 监控svc

当前版本：1.43（见根目录 `VERSION`；扫描器、hook 启动日志同步显示）。

运行时提供两种监控模式，由 `注入so.bat` 自动选择：

- **seccomp 模式**（内核支持 `user_notif` 时默认使用）：通过 seccomp USER_NOTIF 只拦截 `hook\seccomp_syscall_groups.h` 中按分类配置的**常用系统调用白名单**；日志给出分类、系统调用名称、参数、触发 IP 和触发指令所在的 `.so`。未列入白名单的系统调用由内核直接放行。
- **旧版模式**（内核不支持 `user_notif` 时回退）：沿用 `libsvchook.so`，按 `svcscan.py` 扫描出的 APK 内 `svc #0` 站点做内联 hook，日志包含返回值。

两个 `.so` 的关系：`编译hook.bat` 会同时编译两个库，但 `注入so.bat` 每次只选一个推送到设备 `/data/local/tmp/svc/libsvchook.so` 并作为唯一 `LD_PRELOAD`，不会同时注入。`libsvcseccomp.so` 不包含 `libsvchook.so` 的代码；`libsvchook.so` 用于内核没有 `user_notif` 时的回退，如果只面向支持 `user_notif` 的内核，可以不使用旧版库。

日志默认实时保存到设备 `/data/local/tmp/svc/svc.txt`，默认不打开实时显示窗口；`注入so.bat` 顶部提供“保存文件”“显示日志”“打印字符串参数”三个开关，并在等待结束后自动拉取一份到电脑根目录 `svc.txt`。

## 目录结构

```
监控svc/
├─ VERSION                          项目版本号（当前 1.43）
├─ svcscan.py                       扫描器：APK 递归解析 + svc 扫描 + 生成 C 目标表/包名信息
├─ 编译hook.bat                     一键脚本：把 APK 拖到它上面 → 扫描 → 写目标表 → 编译两个监控库
├─ 注入so.bat                       一键脚本：按内核能力选择 seccomp/旧版 → 推送 so → 设置 wrap（含字符串开关）→ 启停日志保存/显示 → 启动应用 → 拉取日志快照
├─ 移除so.bat                       停止应用、停止设备端日志写入、清除 wrap 属性
├─ 提取日志.bat                     把设备端 /data/local/tmp/svc/svc.txt 拉到电脑根目录 svc.txt（可随时运行）
├─ 上传.bat / 下载.bat              git 上传/下载辅助脚本
├─ hook/
│  ├─ libsvcseccomp.c               seccomp 监控库源码（主线程安装过滤器、supervisor、logger、maps 缓存）
│  ├─ svcseccomp_syscall.S          seccomp 库的 AArch64 直连系统调用汇编
│  ├─ seccomp_syscall_groups.h      seccomp 系统调用分类/白名单/分类开关（用户主要改这个文件）
│  ├─ seccomp_string_args.h         seccomp 字符串参数表（syscall 号 + 参数字符串下标）
│  ├─ libsvchook.c                  旧版内联 hook 库源码（svc 站点 hook、maps 解析、日志格式化）
│  ├─ svchook_trampoline.S          旧版热点路径汇编（跳板、日志上限后的快路径、直连 syscall）
│  ├─ svchook_log.ps1               PC 侧实时日志窗口：显示 logcat 或跟随设备端 svc.txt
│  ├─ svchook_launch.ps1            启动实时日志窗口的辅助脚本
│  ├─ svc_log_capture.sh            设备端实时日志脚本：用 tee 把 SvcHook logcat 写入 /data/local/tmp/svc/svc.txt
│  ├─ svc_set_wrap.sh               设置 wrap 属性并传入 SVCHOOK_LOG_STRINGS 环境变量
│  ├─ svchook_targets.h             旧版目标表结构声明
│  ├─ syscall_names_arm64.h         AArch64 系统调用号 → 名称对照表
│  ├─ svc_targets_generated.c       由 svcscan.py 自动生成的 svc 目标表（旧版模式使用）
│  ├─ target_info.txt               当前目标信息（PACKAGE、APK SHA256、站点数等）
│  ├─ build_arm64.bat               同时编译 libsvchook.so 与 libsvcseccomp.so（自动寻找 NDK）
│  ├─ libsvchook.so                 旧版编译产物
│  └─ libsvcseccomp.so              seccomp 编译产物
├─ README.md
├─ tmp/                             临时/扫描报告（已被 .gitignore 忽略）
└─ com.PoxelStudios.DudeTheftAuto.apk  测试案例（已被 .gitignore 忽略，不纳入仓库）
```

## 一键使用流程

### 1. 扫描 APK 并编译

把任意 APK **拖到 `编译hook.bat` 上**，或：

```bat
编译hook.bat "D:\path\to\app.apk"
```

脚本会：

1. 调用 `svcscan.py` 递归扫描 APK 内的 ELF、嵌套压缩包和 UnityFS 资产包；
2. 生成 `hook\svc_targets_generated.c` 和 `hook\target_info.txt`；
3. 调用 `hook\build_arm64.bat`，同时编译：
   - `hook\libsvchook.so`：旧版内联 hook；
   - `hook\libsvcseccomp.so`：seccomp 常用系统调用分类监控。

只修改了 seccomp 白名单而没有更换 APK 时，不需要重新扫描 APK，直接运行：

```bat
hook\build_arm64.bat
```

详细扫描报告在 `tmp\scan\last_report.txt` 和 `tmp\scan\last_report.json`。

### 2. 注入并查看日志

确认手机已连接、已解锁、已 root（Magisk），然后运行：

```bat
注入so.bat
```

默认使用 `hook\target_info.txt` 里的包名；也可以手动指定：

```bat
注入so.bat com.example.app
```

脚本会：

1. 自动选择已安装该包名的设备（多台设备时提示输入序列号；也可提前设置 `ANDROID_SERIAL`）；
2. 检查 `/proc/sys/kernel/seccomp/actions_avail` 是否包含 `user_notif`：
   - 支持则选择 `hook\libsvcseccomp.so`；
   - 不支持则退回 `hook\libsvchook.so`；
   - 设置 `SVCHOOK_FORCE_LEGACY=1` 可强制使用旧版；
3. 把选中的库推送到 `/data/local/tmp/svc/libsvchook.so`；
4. 推送 `hook\svc_set_wrap.sh`，设置 `wrap.<包名> = LD_PRELOAD=/data/local/tmp/svc/libsvchook.so SVCHOOK_LOG_STRINGS=<LOG_STRINGS>`；
5. 停止应用、停止上一次的设备端日志写入并清空旧 logcat；
6. 按顶部日志开关准备日志：
   - `SAVE_LOG=1`（默认）：把 `hook\svc_log_capture.sh` 推到设备并启动设备端实时写入，文件为 `/data/local/tmp/svc/svc.txt`；
   - `SHOW_LOG=1`（默认 0）：打开 PowerShell 实时日志窗口；文件保存开启时窗口跟随设备端 `svc.txt`，否则直接显示 logcat；
   - `LOG_STRINGS=1`（默认）：seccomp 日志追加字符串参数 `strN="..."`；legacy 的 `path1/path2` 也受此开关控制；
7. 启动应用并等待约 8 秒；`SAVE_LOG=1` 时自动 `adb pull` 一份到电脑根目录 `svc.txt`，`SHOW_LOG=1` 时在 cmd 窗口打印最近 200 条日志。

设备端日志写入会继续运行（应用不停止、日志不断增长），直到下一次运行 `注入so.bat` 或 `移除so.bat`。`移除so.bat` 会停止应用、停止设备端日志写入并清除 wrap。

关键日志示例：

seccomp 模式：

```text
SvcHook: SvcHook v1.43 seccomp 准备安装: pid=9438 tid=9438 现有线程=1 白名单系统调用=45 个 字符串参数=开
SvcHook: SvcHook v1.43 seccomp 常用系统调用监控已生效: pid=9438 tid=9441 listener_fd=1000 (USER_NOTIF，每条白名单系统调用入口；不记录返回值)
SvcHook: [seccomp] tid=9438 nr=79 cat=文件 syscall=newfstatat so=libmid.so offset=0x5d84b8 a0=... a1=... a2=... a3=... a4=... a5=... ip=... str1="/data/app/.../base.apk"
```

旧版模式：

```text
SvcHook: SvcHook v1.43 已预加载：pid=...，包名=...，目标 svc #0 站点=29 个，字符串参数=开
SvcHook: 已挂钩 so=libmgc-mid.so offset=0xb2d1c -> 0x7b...（trampoline=0x7b...，path=...，第 2 个）
SvcHook: [调用] tid=... so=libmid.so offset=0x5de920 syscall=read(63) a0=... ... ret=4072(0xfe8)
```

日志字段说明：

- `cat=`：seccomp 模式下的系统调用分类（文件、网络、进程、内存、同步、事件、信号、设备、系统、调试）；
- `syscall=`：系统调用名称，`nr=` 是对应编号；
- `so=`：触发该次系统调用的指令所在 `.so` 的 basename；libc 内部发出的调用会显示 `so=libc.so`，APK 内 `.so` 自己写的裸 `svc #0` 会显示该 `.so`；
- `offset=`：触发 `svc` 站点在该 `.so` 文件内的偏移（已按 AArch64 `instruction_pointer` 在 svc 后一条指令做 -4 换算）；`ip=` 是原始通知 IP；
- `str0=`/`str1=`/`str2=`…：seccomp 模式下对应参数下标 `aN` 的 C 字符串；旧版模式沿用 `path1`/`path2`。由 `LOG_STRINGS` 开关控制，最长读取 255 字节，超长会在引号内显示 `...`；空指针显示 `strN=NULL`，读取失败显示 `strN=<unreadable>`；
- seccomp 模式是 USER_NOTIF 入口通知，**不包含 ret 返回值**；旧版模式包含 ret；
- seccomp 模式的 `so=` 是触发指令的直接来源，不做调用栈回溯，因此不能直接显示“哪个 APK so 调用了 libc 的 openat”；
- 日志 tag 是 `SvcHook`。手动查看命令：

```bat
adb -s 设备序列号 logcat -v time -s SvcHook:*
```

### 为什么 seccomp 日志里没有“已挂钩 so=...”列表

- seccomp 模式不扫描、不修改 APK 内的 `svc` 站点，也不按模块打印安装钩子日志；它只在系统调用入口按编号拦截当前白名单中的调用。只有该调用真的执行时，日志才会出现 `so=` 来源。
- 旧版模式的 `已挂钩 so=xxx offset=...` 只表示候选站点下钩成功，不代表这个站点一定执行过；要确认真实调用，请看旧版日志里的 `[调用] so=xxx offset=... syscall=...` 行。
- v1.32 修复了扫描器把 `.gcc_except_table` 等只读数据中的 `svc` 字节误判为站点的问题。修复前旧版会多挂 libmod.so 0x13a54 等 7 个数据区误报；seccomp 模式本来就不会显示它们。当前 AArch64 真实目标为 29 个站点、4 个模块。
- seccomp 模式并非看不到 libmid：实测 seccomp 日志里能出现 `so=libmid.so offset=0x5de920 syscall=read(63)`（当前“文件”分类已启用）。如果界面/文件里找不到，先确认设备端 `svc.txt` 是否停更；旧写入脚本在启动高峰时会卡住，v1.33 已改为 tee 持续写入。

### 字符串参数日志（LOG_STRINGS）

- seccomp 模式在每条日志末尾追加 `str<参数下标>="..."`；例如 `openat` 的路径参数在 `a1`，日志中会显示 `str1="/data/app/.../base.apk"`。
- 当前映射表在 `hook\seccomp_string_args.h`，每个调用最多记录 2 个字符串参数，只登记 C 字符串参数（路径、名称等）；`read/write/sendto` 等二进制缓冲区、`argv/envp` 数组和 `sockaddr_un` 路径不展开。
- 读取发生在 supervisor **回复 CONTINUE 之前**，使用 `process_vm_readv` 读取当前进程目标线程的内存；坏指针不会让监控库崩溃。最长 255 字节，超长在引号内追加 `...`；空指针显示 `strN=NULL`，读取失败显示 `strN=<unreadable>`。
- 开启时每个进程分配约 8MB 字符串队列缓冲（只在 `SVCHOOK_LOG_STRINGS=1` 时分配），并给带字符串参数的系统调用增加内存读取开销；关闭后没有这块内存，调用路径保持原快路径。
- 旧版模式的 `path1`/`path2` 也受同一个开关控制；旧版路径表已支持常见路径参数，并补充了 `memfd_create`、`inotify_add_watch`。
- 开关由 `注入so.bat` 顶部 `LOG_STRINGS` 控制，默认 1；通过 `hook\svc_set_wrap.sh` 写入 wrap 环境变量 `SVCHOOK_LOG_STRINGS`。环境变量也可直接覆盖（`1=开`，`0=关`）。
- 增加带字符串参数的白名单系统调用后，可在 `hook\seccomp_string_args.h` 补一行 `X(__NR_xxx, 参数下标, -1)`；参数下标对应 `a0..a5`。

### 日志保存、显示与字符串参数开关

`注入so.bat` 顶部有三个开关（也可用环境变量覆盖）：

```bat
rem SAVE_LOG：实时保存 SvcHook 日志到设备 /data/local/tmp/svc/svc.txt
set "SAVE_LOG=1"
rem SHOW_LOG：打开实时日志窗口显示日志
set "SHOW_LOG=0"
rem LOG_STRINGS：打印系统调用字符串参数（seccomp 的 strN=、legacy 的 path1/path2）
set "LOG_STRINGS=1"
```

- `SAVE_LOG=1`（默认）：设备端用 `hook\svc_log_capture.sh` 启动 `logcat -v time -s 'SvcHook:*'`，通过单个 `tee` 进程实时写入 `/data/local/tmp/svc/svc.txt`；日志边产生边落盘。旧实现逐行调用外部 `printf`，在 seccomp 启动高峰时会拖住管道导致文件停更，v1.33 已修复。
- 注入等待结束后自动拉取一份到电脑根目录 `svc.txt`；设备端写入不停，后续需要最新日志时运行 `提取日志.bat`。
- `SHOW_LOG=1`：打开 `SvcHook Live Log` 实时窗口；`SAVE_LOG=1` 时窗口跟随设备端 `svc.txt`，`SAVE_LOG=0` 时直接显示 logcat。`SHOW_LOG=0` 时不打开窗口、cmd 也不打印日志，只打印状态和日志路径。
- 三个开关都是 `1=开启`、`0=关闭`；环境变量名分别是 `SVCHOOK_SAVE_LOG`、`SVCHOOK_SHOW_LOG`、`SVCHOOK_LOG_STRINGS`，例如 `set SVCHOOK_SAVE_LOG=0`。三者可以独立使用，也可同时开启。
- `LOG_STRINGS` 的取值会通过新增的 `hook\svc_set_wrap.sh` 写进 `wrap`：`LD_PRELOAD=... SVCHOOK_LOG_STRINGS=...`；库启动日志会打印 `字符串参数=开/关`。
- 设备端日志文件会一直增长，不自动轮转；每次开始新一轮保存会清空旧文件。文件很大时可以先关闭应用/运行 `移除so.bat`，再运行 `提取日志.bat`。
- 想停止实时窗口：直接关闭 `SvcHook Live Log` 窗口。`移除so.bat` 会停止设备端日志写入，但保留设备端文件供再次提取。
- 手动查看设备实时日志或文件：

```bat
adb -s 设备序列号 logcat -v time -s SvcHook:*
adb -s 设备序列号 shell "tail -f /data/local/tmp/svc/svc.txt"
```

## seccomp 常用系统调用白名单（分类开关）

默认模式（内核支持 `user_notif`）使用 `libsvcseccomp.so`，只对白名单内的系统调用请求 `USER_NOTIF`；白名单之外的系统调用直接 `ALLOW`，不会进入 supervisor，也不会显示日志。

配置文件：`hook\seccomp_syscall_groups.h`。

### 分类开关

文件顶部有 10 个分类开关，改成 1 开启、0 关闭：

```c
#define SVCHOOK_SECCOMP_ENABLE_FILE 1       /* 文件与路径 */
#define SVCHOOK_SECCOMP_ENABLE_NET 0        /* 网络 */
#define SVCHOOK_SECCOMP_ENABLE_PROCESS 0    /* 进程与线程 */
#define SVCHOOK_SECCOMP_ENABLE_MEMORY 0     /* 内存 */
#define SVCHOOK_SECCOMP_ENABLE_SYNC 0       /* futex（日志量极大，建议关闭） */
#define SVCHOOK_SECCOMP_ENABLE_EVENT 0      /* epoll/poll/timerfd/inotify 等事件 */
#define SVCHOOK_SECCOMP_ENABLE_SIGNAL 0     /* 信号 */
#define SVCHOOK_SECCOMP_ENABLE_DEVICE 0     /* ioctl */
#define SVCHOOK_SECCOMP_ENABLE_SYSTEM 0     /* 时间/随机数/内核信息 */
#define SVCHOOK_SECCOMP_ENABLE_DEBUG 0      /* ptrace/进程内存/seccomp/bpf 等 */
```

当前 `seccomp_syscall_groups.h` 里只启用了“文件”分类（上面代码块即当前值），启动日志会打印白名单 **45 个**；全部分类开启且“同步”关闭时为 152 个，同步也开启时为 153 个。启动日志始终打印实际数量。打开/关闭分类只需要改对应的 0/1，然后执行：

```bat
hook\build_arm64.bat
注入so.bat
```

### 增减系统调用号

在对应分类的 `GROUP_xxx(X)` 中增加或删除一行即可：

```c
X("文件", __NR_openat)
X("文件", __NR_close)
/* X("文件", __NR_xxx) */       /* 注释掉即可删除 */
X("同步", 454)                  /* 也可以直接写数字 */
```

- 第一个参数是日志里 `cat=` 显示的任意分类名；
- 第二个参数优先使用 NDK 的 `__NR_xxx` 宏；NDK 头文件没有的新编号可以直接写数字；
- 同一调用号重复出现会自动去重；
- 过滤器由 `libsvcseccomp.c` 在启动时按该表自动生成，不需要手动改 BPF；
- 如果新增的系统调用号不在 `hook\syscall_names_arm64.h` 的名称表中，日志会显示 `syscall=unknown`，但仍会显示 `nr=` 编号；
- 修改后只需重新运行 `hook\build_arm64.bat`，不需要重新扫描 APK；之后重新运行 `注入so.bat` 使新库生效。

## 日志量控制与队列

seccomp 模式对每条白名单系统调用都要经历“内核通知 → supervisor → CONTINUE → logger 写 logcat”，因此日志量比旧版内联 hook 大得多：

- 默认关闭 `同步` 分类可避免 `futex` 刷屏；`内存` 中的 `mmap/mprotect`、`事件` 中的 `epoll/poll`、`文件` 中的 `read/write/close` 仍可能产生大量日志；
- 日志通过 `16384` 条记录的环形队列交给 logger 线程处理，队列满时丢弃日志记录但不会阻塞应用系统调用，会从 logger 打印累计丢弃数量；
- 可选的每进程日志总量保护：编译时 `-DSVCHOOK_SECCOMP_MAX_RECORDS=20000`（默认 0 不限制）；达到上限后白名单系统调用仍会被拦截并 CONTINUE，但不再写日志。

## 环境要求

- 手机：Android，arm64-v8a，已 root（Magisk）；验证设备为 Android 13 / 小米 13（内核 5.15，支持 `user_notif`）。内核不支持 `user_notif` 时自动回退旧版模式。
- PC：adb 在 PATH 中。
- Windows PowerShell（系统自带）：`注入so.bat` 通过 `hook\svchook_launch.ps1` 打开窗口，由 `hook\svchook_log.ps1` 运行实时日志。
- Python：`D:\Python313\python.exe`（脚本找不到时会回退到 PATH 中的 `python`）。
- NDK：默认根目录 `D:\SDKAndroidStudio\ndk`，优先使用 `21.4.7075529`，没有时自动取该目录下版本号最大的 NDK；也可以设置环境变量 `SVCHOOK_NDK_DIR` 或 `SVCHOOK_NDK_ROOT`。
- Python 第三方库（标准 ZIP/GZIP 等不需要，以下用于额外压缩格式）：

```bat
D:\Python313\python.exe -m pip install lz4 zstandard py7zr
```

  - `lz4`：UnityFS 的 LZ4/LZ4HC 块、LZ4 帧压缩文件；
  - `zstandard`：ZSTD 压缩文件；
  - `py7zr`：7Z 压缩文件。

缺失这些库时，扫描器会跳过对应格式并在报告中给出警告，不影响 ZIP/APK/GZIP 等主流格式。

## svcscan.py 扫描范围

- 递归解析：APK/ZIP/JAR/APKS、嵌套 ZIP、GZIP、BZIP2、XZ/LZMA、TAR、ZSTD、LZ4 帧、7Z、UnityFS 资产包（LZ4/LZ4HC 块；也尝试 LZMA）；
- 按文件头魔数识别 ELF，**不依赖扩展名**：`.png`、无后缀名、未知后缀的文件只要实际是 ELF/ZIP/压缩包，都会继续解析；
- 支持 AArch64（64 位）和 ARM32（ARM/Thumb）的 `svc #0` 扫描；
- 优先扫描带 `SHF_EXECINSTR` 的可执行节（代码）；只有在没有节表/没有可执行节时，才回退扫描整个可执行 `PT_LOAD` 段。Android ELF 常把 `.rodata`、`.gcc_except_table` 等只读数据也放进 R E 段，v1.32 起不再把其中的 `svc` 字节误报成站点；
- 默认只扫描 `svc #0`；`--all-svc` 可报告所有 `svc` 立即数（旧版 `libsvchook.so` 只安装 `svc #0` 站点）；
- 会尝试从 AndroidManifest.xml 解析包名；
- 自动限制压缩嵌套深度（默认 8 层）和单条目大小（默认 1 GiB），避免压缩炸弹。

直接运行示例：

```bat
D:\Python313\python.exe svcscan.py 目标.apk
D:\Python313\python.exe svcscan.py 目标.apk --c-out hook\svc_targets_generated.c --info-out hook\target_info.txt
D:\Python313\python.exe svcscan.py 目标.apk --max-depth 12 --all-svc
```

常用参数：`--json 路径` 输出 JSON 报告、`--text 路径` 输出文本报告、`--no-unityfs` 跳过 UnityFS、`--quiet` 只输出摘要。完整参数见 `--help`。

## seccomp 监控实现概要

1. `libsvcseccomp.so` 通过 `wrap.<包名>` 的 `LD_PRELOAD` 在 `app_process` 启动时加载；构造函数先创建 supervisor 和 logger 线程，再在主线程安装过滤器（此时两个线程不受过滤器影响）。
2. 过滤器按 `hook\seccomp_syscall_groups.h` 的分类白名单动态生成 BPF：只对白名单系统调用返回 `SECCOMP_RET_USER_NOTIF`，其他调用直接 `ALLOW`。
3. supervisor 收到通知后只做：复制系统调用号/参数/指令指针 → 立刻回复 `SECCOMP_USER_NOTIF_FLAG_CONTINUE` → 将记录写入环形队列。这样被拦截线程恢复得尽可能快。
4. logger 线程负责查 `/proc/self/maps` 缓存（将触发 IP 映射成 `so` basename 和 ELF 偏移）、按系统调用号查名称/分类、格式化日志并写 logcat；映射缓存只在缺失时按间隔刷新，避免每条通知去读 maps。
5. 触发 IP 在 AArch64 上位于 `svc` 后一条指令，库内先减 4 再查 maps 和计算偏移；实测 `libmid.so` 的 0x5d84b8、0x5d8e34、0x5de920 等偏移与扫描表一致。
6. supervisor 的 RECV/SEND 以及安装过滤器使用 `svcseccomp_syscall.S` 中的直连 SYS 指令（汇编）；logger 的格式化、maps 解析等低频重活放在独立线程。
7. 现有线程：构造函数记录“现有线程数”。过滤器安装在主线程，之后由主线程继承创建的线程才会被过滤；实测当前测试应用构造时现有线程=1，因此可以覆盖后续全部应用线程。若其他 App 在构造前已有线程，会打印提醒，那些旧线程不在过滤范围。
8. fork 出的子进程会继承过滤器；本库对不属于当前进程的 PID 通知只回复 CONTINUE，不做来源归属，避免错误读取子进程地址空间。为了避免 exec 子程序再次加载本库并安装第二个 USER_NOTIF 过滤器（会 EBUSY），构造函数会清理 `LD_PRELOAD` 环境变量。
9. seccomp 模式只提供入口信息，不提供返回值；USER_NOTIF 无法在不模拟系统调用的前提下拿到 ret。

## 旧版内联 hook 实现概要

1. `libsvchook.so` 通过 Android 的 `wrap.<包名>` 属性让应用进程在启动时 `LD_PRELOAD` 它；
2. 构造函数启动后台线程，周期性读取 `/proc/self/maps`，按文件名匹配目标 APK 中的 ELF；
3. 用 `ELF 文件偏移 → 运行时映射地址` 的换算找到每个 `svc #0` 站点；
4. 确认该处仍是指令 `svc #0` 后，在站点 ±128MB 内分配一页跳板，把站点 4 字节改成 `b 跳板`；
5. 热点路径在 `hook/svchook_trampoline.S` 中：日志开关关闭时直接执行原始 `svc` 并回跳，否则保存完整寄存器上下文，调用 C 处理函数执行真正的系统调用、记录日志，再恢复上下文并跳回；
6. 启动初期每 20ms 轮询一次，10 秒后每 200ms 轮询；运行期间才加载的插件库也会被自动补挂；
7. 每个进程最多打印 20000 条调用日志，达到上限后跳板切到快路径（不再打印）；
8. 直连 syscall 也由 `svchook_trampoline.S` 的 `svchook_raw_syscall6` 汇编函数完成；C 只负责 maps 解析、路径解码和日志格式化。

## seccomp、stackplz、svchook 与 Dobby 的区别

本项目实际只使用两套实现：**seccomp 模式**和**旧版 svchook 模式**；没有集成 stackplz 或 Dobby。下面把 stackplz、Dobby 作为同类/相邻工具对比，便于判断什么时候该用哪种手段。

### 机制定位

| 方案 | 所在层级/机制 | 本项目使用 | 修改目标代码 | 覆盖范围 | 主要能力 |
|---|---|---|---|---|---|
| **seccomp** | 内核 seccomp 过滤（cBPF）+ `USER_NOTIF`，本项目的 supervisor 在用户态接通知 | 默认模式 | 否 | 当前白名单系统调用（“文件”分类 45 个）；被注入进程及其后续线程 | 入口参数、直接触发 IP→`so`/offset、最多 2 个 C 字符串；无返回值、无调用栈 |
| **svchook** | 用户态指令级 inline hook：把目标 `.so` 的 `svc #0` 改成跳转跳板 | 旧版回退模式 | 是，仅扫描表里的 svc 站点 | 当前 29 个 AArch64 站点、4 个模块；不含 libc 内调用 | 系统调用参数、`path1/path2`、返回值；无调用栈 |
| **stackplz** | 外部 eBPF 探针追踪（tracepoint/uprobe/硬件断点等） | 否，独立工具 | syscall trace 模式不改目标代码；uprobe/硬件断点另算 | 可按包名/PID 选择 syscall，支持已有线程和外部观测 | 参数与结构体、调用栈、寄存器、返回值（syscall 配置可按 enter/exit 读取）、uprobe/硬件断点 |
| **Dobby** | 用户态函数级 inline hook 框架 | 否，通用库 | 是，修改函数入口 prologue 并建跳板 | 需要你指定函数地址/符号；不是系统调用监控器 | 函数参数和返回值；直接 `svc` 不会经过被 hook 的 libc 函数 |

补充：

- seccomp 的 `so=`/`offset=` 不是 seccomp 自动解析的，而是本项目的 logger 用通知里的 `instruction_pointer` 查 `/proc/self/maps` 换算出来的；AArch64 上 IP 位于 `svc` 后一条指令，所以库内减 4。
- 这个 `so` 是**直接执行 `svc` 的指令所在模块**，不是调用栈。应用通过 libc 的 `openat` 打开文件时，日志是 `so=libc.so`，不会自动出现更上层的应用 `.so`；只有 APK 自己写裸 `svc` 时才会显示该 APK 模块。
- svchook 也是直接指令位置的来源，不是调用栈；并且只覆盖扫描表并实际执行到的 svc 站点，libc 内部的 `openat/read/close` 不在它的记录范围。
- Dobby 通常 hook 函数入口，适合拦截“某个 C 函数被谁调用、参数和返回值是什么”；它不安装系统调用过滤器，不提供 seccomp 白名单语义，也不覆盖裸 `svc`。
- stackplz 默认的 syscall trace 只打印系统调用和参数，**不默认打印调用者 `.so` 或调用栈**；需要加 `--stack`。`--mstack` 是不带符号的简易堆栈回溯，排查“哪个 `.so` 调用”时应使用 `--stack`。官方选项见 <https://github.com/SeeFlowerX/stackplz>。

stackplz 是 root 工具，官方说明要求 root 且内核通常为 5.10+（部分 4.1x 内核只有受限的硬件断点能力）；它从外部用 eBPF 观测目标，不需要向目标进程注入本项目的监控库。Dobby 是函数级 inline hook 框架，官方说明见 <https://github.com/jmpews/Dobby>。

### 定位“哪个 .so 调用”的差别

```text
seccomp/svchook 记录：直接执行 svc 的 .so + 地址
stackplz --stack：   调用栈（通常可看到库/符号，具体取决于符号和栈回溯）
Dobby：              被 hook 的函数入口及其调用者，不是 syscall 入口
```

对 stackplz 默认只看到 syscall 的情况，可以尝试：

```bash
./stackplz --name <包名> -s file --stack
```

需要寄存器和更深堆栈时，可按工具版本加入 `--regs`、`--stack-size`（默认 8192 字节，最大 65528）。`--stack` 给出的是调用链，通常足以判断“哪个上层 `.so` 走了这条系统调用”；如果要像本项目 seccomp 一样拿到**系统调用指令本身的精确地址**，需要看寄存器/栈顶的 PC 并按 maps 换算，或保留 seccomp 的 IP 日志。栈回溯遇到 strip 库、JIT 或自定义栈帧时可能不完整；seccomp 的直接 IP 不依赖栈回溯。

### 用户态检测面

三种实现/工具在目标进程内的痕迹不同，但当前项目**没有做隐藏**，目标应用只要检查足够全面都能发现：

- **seccomp（本项目）**：目标代码页不变，纯代码完整性检查通常发现不了；但 `/proc/self/maps` 有监控库，进程有两个额外 supervisor/logger 线程，另外有 seccomp 监听 fd（项目会 dup 到高 fd）、`/proc/self/status` 的 seccomp 过滤器计数、初始环境中的 `LD_PRELOAD` 等可被检查。Linux 上还可在权限允许时通过 ptrace 读取 seccomp BPF。
- **svchook**：每个 svc 站点的 4 字节指令被改成跳转，应用对自己的 `.so` 做内存/磁盘比对或整段哈希即可发现；跳板是匿名可执行页，watcher 线程名是 `SvcHookWatch`，库也出现在 maps 中。只检查 libc 函数入口的简单检测抓不到它，但检查目标 `.so` 代码或全可执行映射会抓到。
- **Dobby**：函数入口 prologue 被改并建立跳板，函数入口校验、代码区哈希、可执行匿名映射检查都可能发现；动态加载时库名/模块也可见，静态链接则仍会留下代码补丁和跳板。
- **stackplz**：syscall trace 基于 eBPF，目标进程没有额外的监控库、seccomp 过滤器或跳板，目标自身的代码完整性/maps/线程/fd 检查通常看不到；但 stackplz 需要 root，目标若检测 root/Magisk 就已经暴露运行环境。uprobe 会在函数处安装断点，硬件断点使用调试寄存器，这三种模式的检测面不同。

### 选型建议

- 需要**精确知道哪个 `.so` 的哪个 svc 地址触发了哪个系统调用**，并做成可自动注入、落盘的监控：用本项目的 seccomp 模式。
- 需要**查看上层调用链、结构体参数或寄存器**：用 stackplz 并开启 `--stack`；它更适合分析，不适合作为本项目这种进程内自动监控库。
- 需要**拦截某个具体函数的参数/返回值**：考虑 Dobby；但它不是 syscall 层监控，直接 `svc` 会绕过。
- 需要**返回值且内核不支持 `user_notif`**：使用本项目旧版 svchook；它只覆盖 APK 内扫描出的 svc 站点。

## 测试案例

测试 APK：`com.PoxelStudios.DudeTheftAuto.apk`（包名 `com.PoxelStudios.DudeTheftAuto`，版本 0.9.1.2，SHA256 `c3d2f9c912d6654b80c52c6bfbe37a45c7d1459036307e7acd7f67c5d42780f4`，与手机已安装的 `base.apk` 一致）。

扫描结果：

- 共扫描到 42 个 ELF（arm64 30 个、arm32 12 个）；
- 含 svc 的 ELF 13 个，svc 站点共 78 个（含 32 位）；
- 其中可用于 AArch64 hook 的 `svc #0` 站点 29 个，分布在 4 个模块：
  `libmid.so`(20)、`libshadowhook.so`(3)、`libmgc-mid.so`(5)、`libnms.so`(1)；
- 这些库来自 `assets/cd`、`assets/dx`、`assets/mgc` 三个无扩展名 ZIP 的内层 `p` 目录，以及 APK 顶层 `lib/arm64-v8a`；
- 另外解析了 `assets/bsk`、其内部 `float` 等多个嵌套压缩包，以及 `assets/bin/Data/*.unity3d` 两个 UnityFS 大型资产包（未在其中发现 ELF）。

真机验证（Android 13，小米 13，内核 5.15，`actions_avail` 含 `user_notif`）：

- seccomp 模式：`注入so.bat` 自动选择 `libsvcseccomp.so`；启动日志确认 `现有线程=1`、过滤器安装成功；当前头文件只开启文件分类时白名单为 45 个，全部分类开启（同步关闭）时为 152 个；应用启动后保持运行；
- 日志中既有 libc 内部的 `mmap/mprotect/openat/read/close/ioctl` 等调用（显示 `so=libc.so`；打开“同步”分类后还会看到 futex），也捕获到 APK 内 `libmid.so` 自己写的裸 `svc` 调用，例如 `newfstatat`(offset 0x5d84b8)、`openat`(0x5d8e34)、`readlinkat`(0x5d95c0)、`close`(0x5d97b8)、`lseek`(0x5daba0)、`read`(0x5de920)，偏移与目标表一致；
- 分类 `cat=` 日志可见：文件、网络、进程、内存、同步（默认关闭）、事件、信号、设备、系统、调试；默认关闭 futex 分类后不再出现大量 futex 日志；`SVCHOOK_SECCOMP_ENABLE_SYNC` 改成 1 后可重新纳入；
- 扫描器误报修复验证：用修复后的扫描器重新扫描同一 APK，AArch64 目标从 36 个/9 个模块变为 29 个/4 个模块；被移除的 7 个站点全部位于 `.gcc_except_table`（非可执行数据）：libmid 0x14e49c、libmod 0x13a54、libdx-mid 0x52314、libdx 0xb658c、libmgc-mid 0x20264、libmgc 0x28208、libapplovin-native-crash-reporter 0x45fc0。
- 旧版模式（`SVCHOOK_FORCE_LEGACY=1`）：v1.43 构建验证了加载并挂钩 29 个目标站点（`SvcHook v1.43 已预加载`），应用保持运行；libmod 的误报站点不再出现。
- 日志开关验证：`SAVE_LOG=1`、`SHOW_LOG=0` 时设备 `/data/local/tmp/svc/svc.txt` 实时增长，等待约 8 秒后自动拉到电脑 `svc.txt`；`提取日志.bat` 在应用运行期间可再次拉取最新内容；`SAVE_LOG=1`、`SHOW_LOG=1` 时实时窗口通过设备端 `tail` 跟随同一文件；`SAVE_LOG=0`、`SHOW_LOG=1` 时窗口直接显示 logcat、PC 不自动拉取；`移除so.bat` 能停止设备端日志写入进程。
- 设备端文件写入修复验证：旧实现下 seccomp 启动后约 0.3 秒 `svc.txt` 停止更新（shell 中 `/system/bin/printf` 是外部命令，逐行 fork 堵住管道）；改为 `tee` 后连续运行 23 秒文件增长到约 21MB，文件内包含 162 条 `so=libmid.so` 及 `offset=0x5de920 syscall=read` 调用，最新时间与 logcat 同步。
- 字符串参数验证（v1.43）：`LOG_STRINGS=1` 时 wrap 中 `SVCHOOK_LOG_STRINGS=1`，seccomp 启动日志显示 `字符串参数=开`，日志出现 `str0="/sys/fs/selinux"`、`str1="/data/app/.../base.apk"` 等；libmid 裸 svc 的 `newfstatat`/`openat`/`readlinkat` 行也带出了路径字符串。`LOG_STRINGS=0` 时启动日志为 `字符串参数=关`，`svc.txt` 中没有 `strN=`；legacy 模式同样受控，启动行显示 `字符串参数=关`。

## 已知限制

- seccomp 模式只监控 `hook\seccomp_syscall_groups.h` 中启用分类的白名单系统调用；白名单外的系统调用不会显示。
- seccomp 模式日志只有入口信息，不含返回值；需要返回值时使用旧版模式，或后续为特定调用增加模拟逻辑。
- `so=` 是触发系统调用的直接指令所在 so；libc 的 `openat/read/close` 会显示 `so=libc.so`，不会回溯到调用 libc 的外层 APK so。
- 过滤器安装在主线程上，安装前已存在的其他线程不会自动纳入；当前测试应用构造时只有 1 个线程。若实际应用构造前已有线程，日志会提示，需要另行处理这些线程。
- fork 子进程的过滤器通知会回复 CONTINUE 但不做来源归属；exec 的子程序不重复加载本库，父进程仍会放行其继承来的过滤器通知。子进程日志不完整。
- 32 位 compat 系统调用不监控（过滤器对非 AArch64 直接放行）。
- `seccomp`、`user_notif` 依赖内核支持；不支持的内核（如 Android 11/4.19）自动回退旧版模式，旧版只监控扫描出的 APK 内 `svc` 站点，不是分类白名单全量监控。
- 白名单包含较多常用调用时日志量仍然很大；已提供分类开关、futex 默认关闭、有界队列和可选的每进程日志上限。需要进一步降低时请关闭“内存/事件/文件”等分类或删减具体调用号。
- 未命中 maps 缓存的匿名/JIT 地址会显示 `so=[unknown]`；从 APK 直接映射（`extractNativeLibs=false`）的原生库在 maps 中可能显示 `base.apk`，无法细分到具体 `.so`。
- 旧版模式限制：只 hook arm64-v8a；按 `.so` basename 匹配；轮询存在时间窗口；修改 `.so` 代码页可能触发完整性自检；每次最多 20000 条调用日志。Python 扫描器对加密压缩包/RAR 等格式有限制。
- 扫描器只扫描 `SHF_EXECINSTR` 代码节；如果某个加壳 `.so` 把真实代码藏在无执行标志的数据节中，可能漏扫（当前目标未发现这种情况；旧版仍保留无节表时回退 PT_LOAD 的能力）。
- 字符串参数只覆盖 `hook\seccomp_string_args.h` 表里的 C 字符串参数，每个调用最多两个、每个最长 255 字节；不解析 `argv/envp` 数组、`sockaddr_un`、`ioctl` 结构等复合参数。未登记字符串参数的白名单调用不会打印字符串。
- `LOG_STRINGS=1` 时 seccomp 库会为每个进程分配约 8MB 字符串队列，并在 CONTINUE 前额外调用 `process_vm_readv` 读取目标线程内存；对带字符串的高频调用有性能开销。
- `wrap` 属性依赖 root，手机重启后会失效，需要重新运行 `注入so.bat`。
- 设备端日志文件 `/data/local/tmp/svc/svc.txt` 会持续增长且不自动轮转；下一轮保存会清空，应用运行很久时文件可能很大。PC 根目录 `svc.txt` 是某个时刻拉取的快照。
- 设备端日志写入进程需要主动停止；`移除so.bat` 会停止它，下一次 `注入so.bat` 也会先停旧进程再开始新写入。

## 其他脚本与环境变量

- `编译hook.bat`、`注入so.bat`、`移除so.bat`、`提取日志.bat` 默认结束时会 `pause`；脚本化调用时可设置 `SVCHOOK_NO_PAUSE=1` 跳过。
- `注入so.bat` 顶部有 `SAVE_LOG`、`SHOW_LOG`、`LOG_STRINGS` 三个开关（默认 `SAVE_LOG=1`、`SHOW_LOG=0`、`LOG_STRINGS=1`）；也可用环境变量 `SVCHOOK_SAVE_LOG`、`SVCHOOK_SHOW_LOG`、`SVCHOOK_LOG_STRINGS` 覆盖。
- `hook\svc_set_wrap.sh` 负责把 `LD_PRELOAD` 和 `SVCHOOK_LOG_STRINGS` 一起写进 wrap 属性；`SVCHOOK_LOG_STRINGS=1` 时 seccomp 日志追加 `strN="..."`，legacy 保留并控制 `path1/path2`。
- `提取日志.bat`：把设备 `/data/local/tmp/svc/svc.txt` 拉到项目根目录 `svc.txt`，可在应用运行期间多次执行。
- 内核不支持 `user_notif` 或需要对照旧版行为时，设置 `SVCHOOK_FORCE_LEGACY=1` 强制使用 `libsvchook.so`。
- 多设备时用 `ANDROID_SERIAL=设备序列号` 指定设备。
- `上传.bat [提交说明]`：`git add -A` → 中文提交说明 → `git commit` → **先推 Gitee，再推 GitHub**。未提供提交说明时会交互式询问，直接回车默认“更新项目代码”。Gitee 失败不会中断，仍会继续尝试 GitHub，最后统一提示哪一端需要重试。
- `下载.bat`：**先从 Gitee 拉取合并，再从 GitHub 拉取合并**。工作区有未提交改动时会直接停止并提示，避免合并冲突；某一端拉取失败时会继续尝试另一端。
- `下载.bat [git地址]`：已有仓库时执行 `git pull --rebase`；当前目录不是 git 仓库时会要求输入 git 地址，初始化 remote 并尝试检出远端默认分支（main/master）。
- `.gitignore` 已排除：`CLAUDE.local.md`、`对话历史记录.txt`、`tmp/`、`__pycache__/`、`svc.txt`、`*.apk`/`*.apks`/`*.xapk`/`*.aab`。测试 APK 因体积过大不纳入仓库。

## 双平台同步（Gitee + GitHub）

仓库同时推送到两个平台：

| 平台 | remote | 地址 |
| --- | --- | --- |
| Gitee | `origin` | https://gitee.com/wesleyxu123/monitor_svc.git |
| GitHub | `github` | https://github.com/350030173/svcseccomp.git |

两个平台的 `main` 分支始终保持同一个提交。

- Gitee 走 HTTPS（使用本机已保存的凭据）；GitHub 走 SSH（使用本机 SSH 密钥，已认证为 `350030173`）。
- 两个脚本都会自动检查远端是否存在，缺失时自动补上，克隆到新机器也能直接用。
- 本仓库体积很小（< 1 MB），无大文件限制问题，无需 Git LFS。
