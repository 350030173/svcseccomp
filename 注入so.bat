@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

rem ===================== 日志开关（1=开启，0=关闭） =====================
rem SAVE_LOG=1：实时保存 tag 为 SvcHook 的日志到设备 /data/local/tmp/svc/svc.txt；
rem              注入脚本等待结束后会自动拉取一份到电脑根目录 svc.txt。
rem SHOW_LOG=1：打开实时日志窗口显示日志；SAVE_LOG=1 时窗口跟随设备文件显示。
rem LOG_STRINGS=1：打印系统调用参数字符串（seccomp 的 strN=、legacy 的 path1/path2）；
rem               0=关闭，降低日志量和内存/读取开销。
rem 也可以不改这里，直接设置环境变量 SVCHOOK_SAVE_LOG / SVCHOOK_SHOW_LOG / SVCHOOK_LOG_STRINGS 覆盖。
set "SAVE_LOG=1"
set "SHOW_LOG=0"
set "LOG_STRINGS=1"
if defined SVCHOOK_SAVE_LOG set "SAVE_LOG=%SVCHOOK_SAVE_LOG%"
if defined SVCHOOK_SHOW_LOG set "SHOW_LOG=%SVCHOOK_SHOW_LOG%"
if defined SVCHOOK_LOG_STRINGS set "LOG_STRINGS=%SVCHOOK_LOG_STRINGS%"
if not "%LOG_STRINGS%"=="1" set "LOG_STRINGS=0"

rem 用法：注入so.bat [包名]
rem 不填包名时读取 编译hook.bat 生成的 hook\target_info.txt 里的 PACKAGE。
set "PKG=%~1"
if defined PKG goto :pkg_ready
if exist "hook\target_info.txt" for /f "usebackq tokens=1,* delims==" %%A in ("hook\target_info.txt") do if "%%A"=="PACKAGE" set "PKG=%%B"
:pkg_ready
if not defined PKG goto :no_pkg

if not exist "hook\svchook_log.ps1" goto :no_logger_ps1
if not exist "hook\svchook_launch.ps1" goto :no_logger_ps1
if not exist "hook\svc_set_wrap.sh" goto :no_wrap_script
set "ADB_EXE="
for /f "delims=" %%A in ('where adb 2^>nul') do if not defined ADB_EXE set "ADB_EXE=%%A"
if not defined ADB_EXE goto :no_adb

rem 选设备：优先 ANDROID_SERIAL；否则自动找已安装该包名的设备。
set "SERIAL="
if defined ANDROID_SERIAL set "SERIAL=%ANDROID_SERIAL%"
if defined SERIAL goto :serial_ready
set "FOUND=0"
for /f "skip=1 tokens=1,2" %%A in ('adb devices 2^>nul') do (
  if "%%B"=="device" (
    adb -s %%A shell "pm path %PKG%" 2>nul | findstr /b /c:"package:" >nul
    if not errorlevel 1 (
      set /a FOUND+=1
      set "SERIAL=%%A"
    )
  )
)
if "%FOUND%"=="0" goto :no_device
if %FOUND% GTR 1 (
  set "SERIAL="
  set /p "SERIAL=检测到多个设备都安装了 %PKG%，请输入要使用的设备序列号: "
)
:serial_ready
if not defined SERIAL goto :no_device

adb -s %SERIAL% shell "pm path %PKG%" 2>nul | findstr /b /c:"package:" >nul
if errorlevel 1 goto :not_installed

echo [信息] 设备序列号: %SERIAL%
echo [信息] 目标包名: %PKG%

set "DEVDIR=/data/local/tmp/svc"
set "DEVLIB=%DEVDIR%/libsvchook.so"
set "DEVLOG=%DEVDIR%/svc.txt"
set "DEVCAPTURE=%DEVDIR%/svc_log_capture.sh"
set "DEVWRAP=%DEVDIR%/svc_set_wrap.sh"
set "LOGGER=%~dp0hook\svchook_log.ps1"
set "LAUNCHER=%~dp0hook\svchook_launch.ps1"
set "POWERSHELL=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%POWERSHELL%" set "POWERSHELL=powershell"

echo [1/7] 检查 root 并准备 /data/local/tmp/svc ...
adb -s %SERIAL% shell "su -c 'id'" >nul 2>nul
if errorlevel 1 goto :no_root
adb -s %SERIAL% shell "su -c 'mkdir -p %DEVDIR%; chmod 777 %DEVDIR%'" >nul 2>nul
if errorlevel 1 goto :step_fail

rem 选择监控模式：内核支持 user_notif 时优先用 seccomp 常用系统调用白名单；
rem 否则退回旧版 svc 站点内联 hook。可用 SVCHOOK_FORCE_LEGACY=1 强制旧版。
set "MODE=legacy"
set "SOFILE=hook\libsvchook.so"
if defined SVCHOOK_FORCE_LEGACY goto :mode_ready
if not exist "hook\libsvcseccomp.so" goto :mode_ready
adb -s %SERIAL% shell "su -c 'cat /proc/sys/kernel/seccomp/actions_avail'" 2>nul | findstr /i /c:"user_notif" >nul
if errorlevel 1 goto :mode_ready
set "MODE=seccomp"
set "SOFILE=hook\libsvcseccomp.so"
:mode_ready
if not exist "%SOFILE%" goto :no_so
if "%MODE%"=="seccomp" (
  echo [信息] 监控模式: seccomp 常用系统调用白名单（USER_NOTIF）
  echo   系统调用分类/白名单文件: hook\seccomp_syscall_groups.h
) else (
  echo [信息] 监控模式: 旧版 svc 站点内联 hook
  echo   当前内核没有 user_notif 或已强制 legacy，只监控旧版目标表里的 svc 站点。
)

echo [2/7] 推送监控库 (%MODE%) ...
rem 旧文件带 system_lib_file 标签，普通 shell 无法覆盖；先 root 删除再 push。
adb -s %SERIAL% shell "su -c 'rm -f %DEVLIB%'" >nul 2>nul
if errorlevel 1 goto :step_fail
adb -s %SERIAL% push "%SOFILE%" "%DEVLIB%"
if errorlevel 1 goto :step_fail

echo [3/7] 设置库权限与 SELinux 标签 ...
adb -s %SERIAL% shell "su -c 'chmod 755 %DEVLIB%; chcon u:object_r:system_lib_file:s0 %DEVLIB%'"
if errorlevel 1 goto :step_fail

echo [4/7] 设置 wrap 属性（LD_PRELOAD + 字符串参数开关）...
adb -s %SERIAL% push "hook\svc_set_wrap.sh" "%DEVWRAP%" >nul 2>&1
if errorlevel 1 goto :step_fail
adb -s %SERIAL% shell "su -c 'sh %DEVWRAP% %PKG% %DEVLIB% %LOG_STRINGS%'"
if errorlevel 1 goto :step_fail
adb -s %SERIAL% shell "su -c 'getprop wrap.%PKG%'"

echo [5/7] 停止应用、停止旧日志写入并清空旧 logcat ...
adb -s %SERIAL% shell "am force-stop %PKG%" >nul 2>nul
adb -s %SERIAL% shell "pkill -f '^logcat .*SvcHook'" >nul 2>nul
adb -s %SERIAL% logcat -c >nul 2>nul

echo [6/7] 准备日志（保存开关=%SAVE_LOG%，显示开关=%SHOW_LOG%，字符串参数=%LOG_STRINGS%）...
if not "%SAVE_LOG%"=="1" goto :save_log_disabled
if not exist "hook\svc_log_capture.sh" goto :save_log_fail
adb -s %SERIAL% shell "su -c 'rm -f %DEVLOG%'" >nul 2>nul
adb -s %SERIAL% push "hook\svc_log_capture.sh" "%DEVCAPTURE%" >nul 2>&1
if errorlevel 1 goto :save_log_fail
adb -s %SERIAL% shell "sh %DEVCAPTURE% start" >nul 2>&1
if errorlevel 1 goto :save_log_fail
ping -n 3 127.0.0.1 >nul
adb -s %SERIAL% shell "chmod 666 %DEVLOG%" >nul 2>&1
echo   日志保存: 开，设备文件: %DEVLOG%
goto :save_log_ready

:save_log_fail
set "SAVE_LOG=0"
echo [警告] 设备端日志文件写入启动失败，本次不保存日志文件。

:save_log_disabled
if not "%SAVE_LOG%"=="1" echo   日志保存: 关

:save_log_ready
set "LOGSOURCE=logcat"
if "%SAVE_LOG%"=="1" set "LOGSOURCE=file"
if not "%SHOW_LOG%"=="1" goto :show_log_disabled
echo   日志显示: 开
if "%SAVE_LOG%"=="1" echo   实时窗口跟随设备文件: %DEVLOG%
if not "%SAVE_LOG%"=="1" echo   实时窗口直接显示 logcat（未保存文件）。
echo   将打开名为 SvcHook Live Log 的 PowerShell 窗口显示实时日志。
echo   如果上一次的日志窗口还开着，请先关闭它。
"%POWERSHELL%" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%LAUNCHER%" -Serial %SERIAL% -Adb "%ADB_EXE%" -Logger "%LOGGER%" -PowerShell "%POWERSHELL%" -Source "%LOGSOURCE%" -DeviceFile "%DEVLOG%"
if errorlevel 1 echo [警告] 无法打开实时日志窗口，日志仍保存在文件或 logcat 中。
ping -n 3 127.0.0.1 >nul
goto :do_launch

:show_log_disabled
echo   日志显示: 关

:do_launch
echo [7/7] 启动应用并等待约 8 秒 ...
adb -s %SERIAL% shell "monkey -p %PKG% -c android.intent.category.LAUNCHER 1" >nul 2>nul
if errorlevel 1 goto :launch_fail
ping -n 9 127.0.0.1 >nul

if "%SAVE_LOG%"=="1" goto :pull_log
goto :after_pull

:pull_log
"%ADB_EXE%" -s %SERIAL% pull "%DEVLOG%" "%~dp0svc.txt"
if errorlevel 1 echo [警告] 拉取设备日志失败，可稍后运行 提取日志.bat。
echo   设备实时日志: %DEVLOG%
echo   电脑快照: %~dp0svc.txt
echo   设备端日志写入仍在继续；稍后可用 提取日志.bat 拉取最新内容。

:after_pull
if not "%SHOW_LOG%"=="1" goto :skip_console_logs
echo [SvcHook 日志] 最近 200 条（实时窗口继续显示后续日志）...
"%ADB_EXE%" -s %SERIAL% logcat -d -v time -s SvcHook:* -t 200
echo.
goto :console_logs_done

:skip_console_logs
echo   未显示日志（SHOW_LOG=0）。

:console_logs_done
echo 注入完成。请在手机上操作应用/进入游戏。
echo 日志中的 so=xxx.so 字段表示该次系统调用来自哪个 so。
if "%MODE%"=="seccomp" echo seccomp 模式：cat= 是系统调用分类，libc 中发出的调用会显示 so=libc.so。
if not "%MODE%"=="seccomp" echo 旧版模式：只监控扫描到的 APK 内 svc 站点，日志包含 ret= 返回值。
if "%SAVE_LOG%"=="1" echo 日志保存开关=1，文件在设备 %DEVLOG%；运行 提取日志.bat 可随时拉取最新内容。
if "%SAVE_LOG%"=="0" echo 日志保存开关=0，本次未启动设备端日志文件。
if "%SHOW_LOG%"=="1" echo 日志显示开关=1；实时窗口已打开（或尝试打开）。
if "%SHOW_LOG%"=="0" echo 日志显示开关=0；需要实时查看时把 注入so.bat 顶部的 SHOW_LOG 改成 1。
if "%LOG_STRINGS%"=="1" echo 字符串参数开关=1；日志会追加 strN="..."（seccomp）或 path1/path2（legacy）。
if "%LOG_STRINGS%"=="0" echo 字符串参数开关=0；本次日志不读取/不打印字符串参数。
echo 开关位置：注入so.bat 顶部 SAVE_LOG / SHOW_LOG / LOG_STRINGS（1=开，0=关）。
echo 使用完毕后运行 移除so.bat 可清除 wrap 属性、停止应用并停止设备端日志写入。
goto :done

:no_pkg
echo [错误] 没有指定包名，也没有找到 hook\target_info.txt。
echo 请先把 APK 拖到 编译hook.bat 上，或运行：注入so.bat 包名
goto :fail

:no_so
echo [错误] 找不到可用的监控库（hook\libsvchook.so 或 hook\libsvcseccomp.so），请先运行 编译hook.bat。
goto :fail

:no_logger_ps1
echo [错误] 找不到 hook\svchook_log.ps1 或 hook\svchook_launch.ps1，请确认项目文件完整。
goto :fail

:no_wrap_script
echo [错误] 找不到 hook\svc_set_wrap.sh，请确认项目文件完整。
goto :fail

:no_adb
echo [错误] PATH 中找不到 adb。
goto :fail

:no_device
echo [错误] 没有找到已安装 %PKG% 且状态为 device 的手机。
echo 请检查 USB 连接/授权弹窗，或先设置环境变量 ANDROID_SERIAL=设备序列号 再运行。
goto :fail

:not_installed
echo [错误] 设备 %SERIAL% 上没有安装 %PKG%。
goto :fail

:no_root
echo [错误] 设备 %SERIAL% 上没有可用的 root（su -c id 失败）。
goto :fail

:launch_fail
echo [错误] 启动应用失败，请确认包名正确、应用已安装且手机已解锁。
goto :fail

:step_fail
echo [错误] 上一步 adb/su 命令失败。
goto :fail

:fail
if not defined SVCHOOK_NO_PAUSE pause
exit /b 1

:done
if not defined SVCHOOK_NO_PAUSE pause
exit /b 0
