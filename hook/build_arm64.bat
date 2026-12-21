@echo off
setlocal EnableExtensions
chcp 65001 >nul

rem 编译两个 arm64-v8a 库：
rem   1) libsvchook.so     旧版：按 svcscan.py 的目标表对 APK 内 svc 站点做内联 hook
rem   2) libsvcseccomp.so  新版：seccomp USER_NOTIF，按 seccomp_syscall_groups.h 白名单监控
rem 注入so.bat 会自动根据内核是否支持 user_notif 选择其中一个。
cd /d "%~dp0"

if not exist "libsvchook.c" (
  echo [错误] 找不到 libsvchook.c
  exit /b 1
)
if not exist "svc_targets_generated.c" (
  echo [错误] 找不到 svc_targets_generated.c，请先把目标 APK 拖到项目根目录的 编译hook.bat 上。
  exit /b 1
)
if not exist "libsvcseccomp.c" (
  echo [错误] 找不到 libsvcseccomp.c
  exit /b 1
)
if not exist "svcseccomp_syscall.S" (
  echo [错误] 找不到 svcseccomp_syscall.S
  exit /b 1
)
if not exist "seccomp_syscall_groups.h" (
  echo [错误] 找不到 seccomp_syscall_groups.h
  exit /b 1
)

rem 选择 NDK：优先 NDK 21.4.7075529（与参考项目一致），否则取 NDK 目录下版本号最大的一个。
set "NDK_BASE=%SVCHOOK_NDK_DIR%"
if not defined NDK_BASE set "NDK_BASE=D:\SDKAndroidStudio\ndk"
set "NDK_ROOT="
if defined SVCHOOK_NDK_ROOT if exist "%SVCHOOK_NDK_ROOT%\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android23-clang.cmd" set "NDK_ROOT=%SVCHOOK_NDK_ROOT%"
if not defined NDK_ROOT if exist "%NDK_BASE%\21.4.7075529\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android23-clang.cmd" set "NDK_ROOT=%NDK_BASE%\21.4.7075529"
if not defined NDK_ROOT (
  for /f "delims=" %%D in ('dir /b /ad /o-n "%NDK_BASE%" 2^>nul') do (
    if not defined NDK_ROOT if exist "%NDK_BASE%\%%D\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android23-clang.cmd" set "NDK_ROOT=%NDK_BASE%\%%D"
  )
)
if not defined NDK_ROOT (
  echo [错误] 没有在 "%NDK_BASE%" 下找到可用的 NDK（需要 aarch64-linux-android23-clang.cmd）。
  exit /b 1
)

set "CC=%NDK_ROOT%\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android23-clang.cmd"
echo [编译] 使用 NDK: %NDK_ROOT%

echo [编译] 输出: %CD%\libsvchook.so
call "%CC%" -shared -fPIC -O2 -Wall -Wextra -Wno-unused-function -Wl,-z,now -I. -o "libsvchook.so.new" "libsvchook.c" "svchook_trampoline.S" "svc_targets_generated.c" -llog
if errorlevel 1 (
  if exist "libsvchook.so.new" del /f /q "libsvchook.so.new" >nul 2>nul
  echo [错误] libsvchook.so 编译失败。
  exit /b 1
)
if not exist "libsvchook.so.new" (
  echo [错误] 编译命令返回成功，但没有生成 libsvchook.so.new。
  exit /b 1
)
move /Y "libsvchook.so.new" "libsvchook.so" >nul
if errorlevel 1 (
  echo [错误] 无法替换 libsvchook.so（文件可能正被占用）。
  exit /b 1
)

echo [编译] 输出: %CD%\libsvcseccomp.so
call "%CC%" -shared -fPIC -O2 -Wall -Wextra -Wno-unused-function -Wl,-z,now -I. -o "libsvcseccomp.so.new" "libsvcseccomp.c" "svcseccomp_syscall.S" -llog
if errorlevel 1 (
  if exist "libsvcseccomp.so.new" del /f /q "libsvcseccomp.so.new" >nul 2>nul
  echo [错误] libsvcseccomp.so 编译失败。
  exit /b 1
)
if not exist "libsvcseccomp.so.new" (
  echo [错误] 编译命令返回成功，但没有生成 libsvcseccomp.so.new。
  exit /b 1
)
move /Y "libsvcseccomp.so.new" "libsvcseccomp.so" >nul
if errorlevel 1 (
  echo [错误] 无法替换 libsvcseccomp.so（文件可能正被占用）。
  exit /b 1
)

echo [编译] 成功: libsvchook.so, libsvcseccomp.so
exit /b 0
