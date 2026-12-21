@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

rem 用法：移除so.bat [包名]
rem 不填包名时读取 hook\target_info.txt 里的 PACKAGE。
set "PKG=%~1"
if defined PKG goto :pkg_ready
if exist "hook\target_info.txt" for /f "usebackq tokens=1,* delims==" %%A in ("hook\target_info.txt") do if "%%A"=="PACKAGE" set "PKG=%%B"
:pkg_ready
if not defined PKG goto :no_pkg

where adb >nul 2>nul
if errorlevel 1 goto :no_adb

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

adb -s %SERIAL% shell "su -c 'id'" >nul 2>nul
if errorlevel 1 goto :no_root

echo [信息] 设备序列号: %SERIAL%
echo [信息] 目标包名: %PKG%

echo [1/4] 停止应用 ...
adb -s %SERIAL% shell "am force-stop %PKG%" >nul 2>nul
ping -n 2 127.0.0.1 >nul

echo [2/4] 停止设备端 SvcHook 日志写入 ...
adb -s %SERIAL% shell "pkill -f '^logcat .*SvcHook'" >nul 2>nul

echo [3/4] 清除 wrap.%PKG% 属性 ...
adb -s %SERIAL% shell "su -c 'resetprop --delete wrap.%PKG%'" >nul 2>nul
rem 某些 Magisk 版本在属性已不存在时 resetprop 会返回非 0；以 getprop 实际结果为准。
set "WRAPLEFT="
for /f "delims=" %%A in ('adb -s %SERIAL% shell "su -c 'getprop wrap.%PKG%'" 2^>nul') do set "WRAPLEFT=%%A"
if defined WRAPLEFT goto :reset_fail

echo [4/4] 当前 wrap 属性值（应为空）:
adb -s %SERIAL% shell "su -c 'getprop wrap.%PKG%'"
echo.
echo 已完成移除。下次启动应用时不会预加载 libsvchook.so。
echo 已推送到 /data/local/tmp/svc/libsvchook.so 的文件保留，方便下次注入复用。
echo 设备端日志文件保留: /data/local/tmp/svc/svc.txt
echo 运行 提取日志.bat 可把最新日志拉取到电脑 svc.txt。
echo 如果 SvcHook Live Log 窗口还开着，请手动关闭它。
goto :done

:no_pkg
echo [错误] 没有指定包名，也没有找到 hook\target_info.txt。
echo 请运行：移除so.bat 包名
goto :fail

:no_adb
echo [错误] PATH 中找不到 adb。
goto :fail

:no_device
echo [错误] 没有找到已安装 %PKG% 且状态为 device 的手机。
echo 请检查 USB 连接/授权弹窗，或先设置环境变量 ANDROID_SERIAL=设备序列号 再运行。
goto :fail

:no_root
echo [错误] 设备 %SERIAL% 上没有可用的 root（su -c id 失败）。
goto :fail

:reset_fail
echo [错误] resetprop --delete 执行失败；设备上可能没有 Magisk resetprop。
goto :fail

:fail
if not defined SVCHOOK_NO_PAUSE pause
exit /b 1

:done
if not defined SVCHOOK_NO_PAUSE pause
exit /b 0
